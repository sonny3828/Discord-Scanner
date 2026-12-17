"""Persistent SQLite alert history and fast in-memory message deduplication."""

from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import aiosqlite
except ImportError:  # pragma: no cover - allows offline CLI --history via sqlite3
    aiosqlite = None  # type: ignore[assignment]

logger = logging.getLogger("scanner.history")

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    guild_id INTEGER,
    channel_id INTEGER NOT NULL,
    message_id INTEGER NOT NULL,
    author_id INTEGER NOT NULL,
    author_name TEXT NOT NULL,
    matched_terms TEXT NOT NULL,
    excerpt TEXT NOT NULL,
    jump_url TEXT NOT NULL,
    ntfy_status TEXT NOT NULL,
    webhook_status TEXT NOT NULL,
    process_ms REAL NOT NULL,
    ntfy_ms REAL NOT NULL,
    webhook_ms REAL NOT NULL,
    total_ms REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_message_id ON alerts(message_id);

CREATE TABLE IF NOT EXISTS notified_messages (
    message_id INTEGER PRIMARY KEY,
    notified_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_notified_at ON notified_messages(notified_at DESC);
"""


class DeduplicationCache:
    """Bounded O(1) in-memory cache of recently notified Discord message IDs."""

    def __init__(self, max_size: int = 50_000) -> None:
        self._max_size = max(100, max_size)
        self._ids: OrderedDict[int, None] = OrderedDict()

    def __contains__(self, message_id: int) -> bool:
        return message_id in self._ids

    def __len__(self) -> int:
        return len(self._ids)

    def add(self, message_id: int) -> None:
        if message_id in self._ids:
            self._ids.move_to_end(message_id)
            return
        self._ids[message_id] = None
        if len(self._ids) > self._max_size:
            self._ids.popitem(last=False)

    def bulk_load(self, message_ids: list[int]) -> None:
        for mid in message_ids:
            self.add(mid)


class HistoryStore:
    """Non-blocking SQLite store (WAL mode) + O(1) in-memory deduplication."""

    def __init__(self, db_path: Path, dedup_cache_size: int = 50_000) -> None:
        self.db_path = db_path
        self.dedup_cache_size = dedup_cache_size
        self.dedup = DeduplicationCache(max_size=dedup_cache_size)
        self._conn: Any = None
        self._write_lock = asyncio.Lock()
        self._pending_tasks: set[asyncio.Task[Any]] = set()
        self._writes_since_prune: int = 0

    async def init(self) -> int:
        """Initialize SQLite schema (WAL mode) and preload recent message IDs into RAM."""
        if aiosqlite is None:
            raise RuntimeError("Le paquet 'aiosqlite' est requis pour exécuter le watcher.")

        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(str(self.db_path))
        self._conn.row_factory = aiosqlite.Row
        await self._conn.execute("PRAGMA journal_mode=WAL;")
        await self._conn.execute("PRAGMA synchronous=NORMAL;")
        await self._conn.execute("PRAGMA temp_store=MEMORY;")
        await self._conn.executescript(_SCHEMA_SQL)
        await self._conn.commit()

        # Preload most recent message_ids into fast RAM dedup cache
        cursor = await self._conn.execute(
            """
            SELECT message_id FROM notified_messages
            ORDER BY notified_at DESC
            LIMIT ?
            """,
            (self.dedup_cache_size,),
        )
        rows = await cursor.fetchall()
        await cursor.close()

        # Reverse so newest stay at the MRU end of OrderedDict
        loaded_ids = [int(row["message_id"]) for row in reversed(rows)]
        self.dedup.bulk_load(loaded_ids)
        return len(loaded_ids)

    async def close(self) -> None:
        """Wait briefly for in-flight background writes, then close SQLite cleanly."""
        if self._pending_tasks:
            await asyncio.gather(*list(self._pending_tasks), return_exceptions=True)
            self._pending_tasks.clear()
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    def is_notified(self, message_id: int) -> bool:
        """O(1) synchronous check against in-memory dedup cache."""
        return message_id in self.dedup

    def mark_notified_memory(self, message_id: int) -> None:
        """Immediately record message_id in RAM before awaiting I/O to block edit races."""
        self.dedup.add(message_id)

    def record_alert_background(
        self,
        *,
        rule_name: str,
        guild_id: int | None,
        channel_id: int,
        message_id: int,
        author_id: int,
        author_name: str,
        matched_terms: list[str],
        excerpt: str,
        jump_url: str,
        ntfy_status: str,
        webhook_status: str,
        process_ms: float,
        ntfy_ms: float,
        webhook_ms: float,
        total_ms: float,
    ) -> None:
        """Fire-and-forget SQLite persistence so DB I/O never delays alerts."""
        task = asyncio.create_task(
            self._record_alert_async(
                rule_name=rule_name,
                guild_id=guild_id,
                channel_id=channel_id,
                message_id=message_id,
                author_id=author_id,
                author_name=author_name,
                matched_terms=matched_terms,
                excerpt=excerpt,
                jump_url=jump_url,
                ntfy_status=ntfy_status,
                webhook_status=webhook_status,
                process_ms=process_ms,
                ntfy_ms=ntfy_ms,
                webhook_ms=webhook_ms,
                total_ms=total_ms,
            )
        )
        self._pending_tasks.add(task)
        task.add_done_callback(self._pending_tasks.discard)

    async def _record_alert_async(
        self,
        *,
        rule_name: str,
        guild_id: int | None,
        channel_id: int,
        message_id: int,
        author_id: int,
        author_name: str,
        matched_terms: list[str],
        excerpt: str,
        jump_url: str,
        ntfy_status: str,
        webhook_status: str,
        process_ms: float,
        ntfy_ms: float,
        webhook_ms: float,
        total_ms: float,
    ) -> None:
        if self._conn is None:
            return
        now_iso = datetime.now(timezone.utc).isoformat()
        terms_json = json.dumps(matched_terms, ensure_ascii=False)
        clipped_excerpt = excerpt[:1200]

        try:
            async with self._write_lock:
                await self._conn.execute(
                    "INSERT OR IGNORE INTO notified_messages (message_id, notified_at) VALUES (?, ?)",
                    (message_id, now_iso),
                )
                await self._conn.execute(
                    """
                    INSERT INTO alerts (
                        timestamp, rule_name, guild_id, channel_id, message_id,
                        author_id, author_name, matched_terms, excerpt, jump_url,
                        ntfy_status, webhook_status, process_ms, ntfy_ms, webhook_ms, total_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        now_iso,
                        rule_name,
                        guild_id,
                        channel_id,
                        message_id,
                        author_id,
                        author_name,
                        terms_json,
                        clipped_excerpt,
                        jump_url,
                        ntfy_status,
                        webhook_status,
                        round(process_ms, 3),
                        round(ntfy_ms, 3),
                        round(webhook_ms, 3),
                        round(total_ms, 3),
                    ),
                )

                self._writes_since_prune += 1
                if self._writes_since_prune >= 500:
                    self._writes_since_prune = 0
                    keep_limit = self.dedup_cache_size * 2
                    await self._conn.execute(
                        """
                        DELETE FROM notified_messages
                        WHERE message_id NOT IN (
                            SELECT message_id FROM notified_messages
                            ORDER BY notified_at DESC
                            LIMIT ?
                        )
                        """,
                        (keep_limit,),
                    )

                await self._conn.commit()
        except Exception as exc:
            logger.error("Erreur écriture historique SQLite : %s", exc)

    async def get_recent_alerts(self, limit: int = 20) -> list[dict[str, Any]]:
        """Fetch the N most recent alerts asynchronously."""
        if self._conn is None:
            return []
        cursor = await self._conn.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT ?",
            (max(1, limit),),
        )
        rows = await cursor.fetchall()
        await cursor.close()
        return [dict(row) for row in rows]


def read_recent_alerts_sync(db_path: Path, limit: int = 20) -> list[dict[str, Any]]:
    """Lightweight synchronous reader for CLI `--history` inspection."""
    if not db_path.exists():
        return []
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='alerts'"
        )
        if cur.fetchone() is None:
            return []
        rows = conn.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT ?",
            (max(1, limit),),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()
