#!/usr/bin/env python3
"""Read-only, ultra-low-latency Discord keyword watcher with ntfy & Discord Webhook alerts.

STRICT READ-ONLY GUARANTEE:
This client NEVER sends Discord messages, NEVER reacts, NEVER updates presence/status,
and NEVER performs write API requests through the user account. All outbound Discord
notifications and service logs are delivered exclusively via HTTP Webhooks.
"""

from __future__ import annotations

import argparse
import asyncio
import inspect
import json
import logging
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any

from config import (
    AppConfig,
    RulesValidationError,
    load_rules_file,
    mask_token,
    mask_topic,
    mask_webhook_url,
    setup_logging,
)
from history import HistoryStore, read_recent_alerts_sync
from matcher import ExtractedMessage, RuleEngine, RuleMatch, extract_message_content

logger = logging.getLogger("scanner.watcher")


def _file_fingerprint(path: Path) -> tuple[int, int] | None:
    """Return (mtime_ns, size) for reliable change detection including atomic saves."""
    try:
        st = os.stat(path)
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def _resolve_channel_name(channel: Any) -> str:
    name = getattr(channel, "name", None)
    parent = getattr(channel, "parent", None)
    parent_name = getattr(parent, "name", None) if parent else None
    if parent_name and name:
        return f"{parent_name}/{name}"
    if name:
        return str(name)
    return str(getattr(channel, "id", "unknown"))


def _resolve_author_name(author: Any) -> str:
    display = getattr(author, "display_name", None)
    username = getattr(author, "name", None)
    if display and username and display != username:
        return f"{display} (@{username})"
    if display:
        return str(display)
    if username:
        return str(username)
    return str(getattr(author, "id", "unknown"))


def _build_client_class() -> type:
    """Import discord.py-self lazily so offline CLI commands work without it."""
    try:
        import discord
    except ImportError as exc:
        raise RuntimeError(
            "Le paquet 'discord.py-self' est requis pour exécuter le watcher. "
            "Installez les dépendances avec : pip install -r requirements.txt"
        ) from exc

    from notifier import AlertPayload, Notifier

    class ReadOnlyDiscordWatcher(discord.Client):
        """Strictly read-only Discord user client optimized for minimal alert latency."""

        def __init__(
            self,
            *,
            config: AppConfig,
            engine: RuleEngine,
            notifier: Notifier,
            history: HistoryStore,
        ) -> None:
            # Filter optional kwargs dynamically for compatibility across discord.py-self versions.
            # Never pass status/activity to remain 100% read-only and passive.
            init_params = inspect.signature(discord.Client.__init__).parameters
            kwargs: dict[str, Any] = {}
            if "chunk_guilds_at_startup" in init_params:
                kwargs["chunk_guilds_at_startup"] = False
            if "max_messages" in init_params:
                kwargs["max_messages"] = 5000
            super().__init__(**kwargs)

            self.config = config
            self.engine = engine
            self.notifier = notifier
            self.history = history

            self._initial_ready_done = False
            self._shutting_down = False
            self._disconnect_timer: asyncio.Task[None] | None = None
            self._disconnect_alert_sent = False
            self._disconnected_at: float | None = None
            self._reload_task: asyncio.Task[None] | None = None
            self._last_rules_fp: tuple[int, int] | None = _file_fingerprint(config.rules_path)
            self._last_failed_fp: tuple[int, int] | None = None
            self._dispatch_tasks: set[asyncio.Task[Any]] = set()

        def start_background_tasks(self) -> None:
            if self._reload_task is None or self._reload_task.done():
                self._reload_task = asyncio.create_task(self._rules_reload_loop(), name="rules-hot-reload")

        async def stop_background_tasks(self) -> None:
            self._shutting_down = True
            self._cancel_disconnect_timer()

            if self._reload_task is not None and not self._reload_task.done():
                self._reload_task.cancel()
                try:
                    await self._reload_task
                except asyncio.CancelledError:
                    pass
                self._reload_task = None

            if self._dispatch_tasks:
                await asyncio.gather(*list(self._dispatch_tasks), return_exceptions=True)
                self._dispatch_tasks.clear()

        def _cancel_disconnect_timer(self) -> None:
            if self._disconnect_timer is not None and not self._disconnect_timer.done():
                self._disconnect_timer.cancel()
            self._disconnect_timer = None

        async def _notify_recovered_if_needed(self) -> None:
            if not self._disconnect_alert_sent:
                return
            downtime = (time.monotonic() - self._disconnected_at) if self._disconnected_at else 0.0
            self._disconnect_alert_sent = False
            self._disconnected_at = None
            logger.info("Gateway Discord reconnectée après %.1fs.", downtime)
            await self.notifier.send_health_alert(
                title="Connexion Gateway rétablie",
                message=f"Le watcher est de nouveau connecté à Discord après {downtime:.1f} s d'interruption.",
                level="ok",
                send_ntfy=True,
                send_webhook=True,
                priority=3,
                tags=["white_check_mark"],
            )

        async def on_ready(self) -> None:
            self._cancel_disconnect_timer()
            user_label = _resolve_author_name(self.user) if self.user else "inconnu"

            if not self._initial_ready_done:
                self._initial_ready_done = True
                self.start_background_tasks()
                summary = (
                    f"Compte connecté (lecture seule) : {user_label}\n"
                    f"Règles actives : {self.engine.active_rule_count}/{self.engine.total_rule_count}\n"
                    f"Salons / forums surveillés : {len(self.engine.watched_channel_ids)}\n"
                    f"Cache déduplication RAM : {len(self.history.dedup)} messages chargés"
                )
                logger.info(
                    "Watcher prêt (lecture seule) | règles=%d/%d | salons=%d | ntfy=%s | webhook=%s",
                    self.engine.active_rule_count,
                    self.engine.total_rule_count,
                    len(self.engine.watched_channel_ids),
                    mask_topic(self.config.ntfy_topic),
                    mask_webhook_url(self.config.discord_alert_webhook_url),
                )
                asyncio.create_task(
                    self.notifier.send_health_alert(
                        title="Démarrage réussi",
                        message=summary,
                        level="ok",
                        send_ntfy=True,
                        send_webhook=True,
                        priority=3,
                        tags=["rocket"],
                    )
                )
            else:
                logger.info("Événement on_ready reçu (session rafraîchie).")
                asyncio.create_task(self._notify_recovered_if_needed())

        async def on_resumed(self) -> None:
            self._cancel_disconnect_timer()
            if self._disconnect_alert_sent:
                asyncio.create_task(self._notify_recovered_if_needed())
            else:
                self._disconnected_at = None
                logger.info("Session Gateway Discord reprise.")

        async def on_disconnect(self) -> None:
            if self._shutting_down or not self._initial_ready_done:
                return
            if self._disconnected_at is None:
                self._disconnected_at = time.monotonic()
            if self._disconnect_timer is None or self._disconnect_timer.done():
                logger.warning(
                    "Déconnexion Gateway détectée. Alerte santé si non rétablie sous %.0fs.",
                    self.config.disconnect_alert_seconds,
                )
                self._disconnect_timer = asyncio.create_task(
                    self._disconnect_watchdog(),
                    name="gateway-disconnect-watchdog",
                )

        async def _disconnect_watchdog(self) -> None:
            delay = self.config.disconnect_alert_seconds
            try:
                await asyncio.sleep(delay)
            except asyncio.CancelledError:
                return
            if self._shutting_down:
                return

            self._disconnect_alert_sent = True
            logger.error("Gateway Discord déconnectée depuis plus de %.0fs !", delay)
            await self.notifier.send_health_alert(
                title="Déconnexion prolongée de Discord",
                message=(
                    f"La Gateway Discord est déconnectée depuis plus de {delay:.0f} secondes "
                    "sans reconnexion réussie."
                ),
                level="error",
                send_ntfy=True,
                send_webhook=True,
                priority=4,
                tags=["warning", "electric_plug"],
            )

        async def on_message(self, message: Any) -> None:
            self._handle_message(message, source="message")

        async def on_message_edit(self, _before: Any, after: Any) -> None:
            self._handle_message(after, source="edit")

        def _handle_message(self, message: Any, *, source: str) -> None:
            """Hot path: synchronous O(1) filters + immediate async dispatch on match."""
            t_start = time.perf_counter()

            channel = getattr(message, "channel", None)
            if channel is None:
                return

            # 1. O(1) channel / thread-parent lookup before touching message text
            channel_id = getattr(channel, "id", None)
            if channel_id is None:
                return
            parent_id = getattr(channel, "parent_id", None)
            candidate_rules = self.engine.get_candidate_rules(channel_id, parent_id)
            if not candidate_rules:
                return

            # 2. O(1) RAM deduplication (prevents duplicate alerts across edits & restarts)
            message_id = getattr(message, "id", None)
            if message_id is None or self.history.is_notified(message_id):
                return

            # 3. Fast author filtering before text extraction & normalization
            author = getattr(message, "author", None)
            author_id = getattr(author, "id", 0) if author is not None else 0
            is_bot = bool(getattr(author, "bot", False)) if author is not None else False
            self_user_id = self.user.id if self.user is not None else None

            eligible_rules = [
                rule
                for rule in candidate_rules
                if rule.author_allowed(author_id, is_bot, self_user_id)
            ]
            if not eligible_rules:
                return

            # 4. Extract all available text (content, embeds, snapshots, attachments, components)
            extracted = extract_message_content(message)
            if not extracted.normalized_text:
                return

            # 5. Evaluate pre-compiled rules
            matches = self.engine.evaluate_rules(eligible_rules, extracted.normalized_text)
            if not matches:
                return

            # 6. Mark notified synchronously BEFORE yielding to event loop (eliminates edit races)
            self.history.mark_notified_memory(message_id)
            process_ms = (time.perf_counter() - t_start) * 1000.0

            # 7. Launch parallel alert dispatches immediately
            for rule_match in matches:
                task = asyncio.create_task(
                    self._dispatch_and_record(
                        rule_match=rule_match,
                        message=message,
                        extracted=extracted,
                        process_ms=process_ms,
                        source=source,
                    )
                )
                self._dispatch_tasks.add(task)
                task.add_done_callback(self._dispatch_tasks.discard)

        async def _dispatch_and_record(
            self,
            *,
            rule_match: RuleMatch,
            message: Any,
            extracted: ExtractedMessage,
            process_ms: float,
            source: str,
        ) -> None:
            channel = message.channel
            guild = getattr(message, "guild", None)
            author = getattr(message, "author", None)

            guild_id = getattr(guild, "id", None)
            guild_name = getattr(guild, "name", "") or ""
            channel_id = channel.id
            channel_name = _resolve_channel_name(channel)
            message_id = message.id
            author_id = getattr(author, "id", 0) if author is not None else 0
            author_name = _resolve_author_name(author) if author is not None else "inconnu"
            jump_url = getattr(message, "jump_url", "") or ""

            payload = AlertPayload(
                rule=rule_match.rule.config,
                matched_terms=rule_match.matched_terms,
                guild_id=guild_id,
                guild_name=guild_name,
                channel_id=channel_id,
                channel_name=channel_name,
                message_id=message_id,
                author_id=author_id,
                author_name=author_name,
                excerpt=extracted.raw_text,
                jump_url=jump_url,
                image_url=extracted.image_url,
                process_ms=process_ms,
            )

            # Dispatch ntfy and Discord alert webhook in parallel
            dispatch_res = await self.notifier.dispatch_alert(payload)
            total_ms = process_ms + dispatch_res.total_dispatch_ms

            logger.info(
                "ALERTE (%s) | règle=%r | #%s | auteur=%s | mots=%s | "
                "traitement=%.2fms | ntfy=%s (%.1fms) | webhook=%s (%.1fms) | total=%.1fms",
                source,
                payload.rule.name,
                channel_name,
                author_name,
                rule_match.matched_terms,
                process_ms,
                dispatch_res.ntfy.summary(),
                dispatch_res.ntfy.latency_ms,
                dispatch_res.webhook.summary(),
                dispatch_res.webhook.latency_ms,
                total_ms,
            )

            # Persist alert + dedup record in background task (never delays alerts)
            self.history.record_alert_background(
                rule_name=payload.rule.name,
                guild_id=guild_id,
                channel_id=channel_id,
                message_id=message_id,
                author_id=author_id,
                author_name=author_name,
                matched_terms=rule_match.matched_terms,
                excerpt=extracted.raw_text,
                jump_url=jump_url,
                ntfy_status=dispatch_res.ntfy.summary(),
                webhook_status=dispatch_res.webhook.summary(),
                process_ms=process_ms,
                ntfy_ms=dispatch_res.ntfy.latency_ms,
                webhook_ms=dispatch_res.webhook.latency_ms,
                total_ms=total_ms,
            )

        async def _rules_reload_loop(self) -> None:
            """Hot-reload rules.json automatically on file modification without disconnecting."""
            interval = self.config.rules_poll_interval
            rules_path = self.config.rules_path
            logger.info("Hot-reload actif sur %s (intervalle %.1fs).", rules_path, interval)

            while not self._shutting_down:
                try:
                    await asyncio.sleep(interval)
                except asyncio.CancelledError:
                    return

                fp = _file_fingerprint(rules_path)
                if fp is None:
                    if self._last_failed_fp != (-1, -1):
                        self._last_failed_fp = (-1, -1)
                        err_msg = f"Le fichier {rules_path} est introuvable. Ancienne configuration conservée."
                        logger.error(err_msg)
                        await self.notifier.send_health_alert(
                            title="Erreur Hot-Reload rules.json",
                            message=err_msg,
                            level="error",
                            send_ntfy=True,
                            send_webhook=True,
                            priority=4,
                            tags=["warning"],
                        )
                    continue

                if fp == self._last_rules_fp or fp == self._last_failed_fp:
                    continue

                try:
                    t0 = time.perf_counter()
                    new_rules = load_rules_file(rules_path)
                    new_engine = RuleEngine(new_rules)
                    compile_ms = (time.perf_counter() - t0) * 1000.0

                    # Atomic swap in single-threaded asyncio
                    self.engine = new_engine
                    self._last_rules_fp = fp
                    self._last_failed_fp = None

                    msg = (
                        f"`{rules_path.name}` rechargé à chaud en {compile_ms:.2f} ms.\n"
                        f"Règles actives : {new_engine.active_rule_count}/{new_engine.total_rule_count} | "
                        f"Salons surveillés : {len(new_engine.watched_channel_ids)}"
                    )
                    logger.info(
                        "Hot-reload réussi (%s) en %.2fms | règles=%d/%d | salons=%d",
                        rules_path,
                        compile_ms,
                        new_engine.active_rule_count,
                        new_engine.total_rule_count,
                        len(new_engine.watched_channel_ids),
                    )
                    await self.notifier.send_health_alert(
                        title="Hot-Reload rules.json réussi",
                        message=msg,
                        level="info",
                        send_ntfy=False,
                        send_webhook=True,
                    )
                except RulesValidationError as exc:
                    self._last_failed_fp = fp
                    err_msg = (
                        f"Impossible de recharger `{rules_path.name}` : {exc}\n"
                        "L'ancienne configuration reste active."
                    )
                    logger.error("Échec hot-reload (%s) — ancienne config conservée : %s", rules_path, exc)
                    await self.notifier.send_health_alert(
                        title="Erreur Hot-Reload rules.json",
                        message=err_msg,
                        level="error",
                        send_ntfy=True,
                        send_webhook=True,
                        priority=4,
                        tags=["warning"],
                    )
                except Exception as exc:
                    self._last_failed_fp = fp
                    logger.error("Erreur inattendue lors du hot-reload : %s", exc)
                    await self.notifier.send_health_alert(
                        title="Erreur Hot-Reload rules.json",
                        message=f"Erreur inattendue : {exc}\nL'ancienne configuration reste active.",
                        level="error",
                        send_ntfy=True,
                        send_webhook=True,
                        priority=4,
                        tags=["warning"],
                    )

    return ReadOnlyDiscordWatcher


# ---------------------------------------------------------------------------
# CLI subcommands
# ---------------------------------------------------------------------------


def _cmd_validate_rules(config: AppConfig) -> int:
    try:
        t0 = time.perf_counter()
        rules = load_rules_file(config.rules_path)
        engine = RuleEngine(rules)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
    except RulesValidationError as exc:
        print(f"[ERREUR] Validation échouée : {exc}", file=sys.stderr)
        return 1

    print(
        f"[OK] {config.rules_path} valide (compilé en {elapsed_ms:.2f} ms) : "
        f"{engine.active_rule_count} règle(s) active(s) / {engine.total_rule_count} au total, "
        f"{len(engine.watched_channel_ids)} salon(s)/forum(s) surveillé(s)."
    )
    for r in rules:
        state = "ON " if r.enabled else "OFF"
        conds = []
        if r.any_keywords:
            conds.append(f"any={len(r.any_keywords)}")
        if r.all_keywords:
            conds.append(f"all={len(r.all_keywords)}")
        if r.keyword_groups:
            conds.append(f"groups={len(r.keyword_groups)}")
        if r.regex:
            conds.append(f"regex={len(r.regex)}")
        if r.exclude_keywords:
            conds.append(f"excl={len(r.exclude_keywords)}")
        extras = []
        if r.whole_words:
            extras.append("whole_words")
        if r.ntfy_topic:
            extras.append(f"topic={mask_topic(r.ntfy_topic)}")
        if r.discord_webhook_url:
            extras.append(f"webhook={mask_webhook_url(r.discord_webhook_url)}")
        extra_str = f" | {', '.join(extras)}" if extras else ""
        print(
            f"  - [{state}] {r.name} | salons={len(r.channel_ids)} | "
            f"prio={r.ntfy_priority} | {', '.join(conds)}{extra_str}"
        )
    return 0


def _cmd_history(config: AppConfig, limit: int) -> int:
    rows = read_recent_alerts_sync(config.db_path, limit=limit)
    if not rows:
        print(f"Aucune alerte enregistrée dans {config.db_path}.")
        return 0

    print(f"Dernières {len(rows)} alerte(s) ({config.db_path}) :")
    print("-" * 96)
    for row in rows:
        try:
            terms = ", ".join(json.loads(row["matched_terms"]))
        except Exception:
            terms = str(row["matched_terms"])
        excerpt = str(row["excerpt"]).replace("\n", " ")
        if len(excerpt) > 100:
            excerpt = excerpt[:99].rstrip() + "…"
        print(
            f"#{row['id']} | {row['timestamp']} | [{row['rule_name']}] | "
            f"auteur={row['author_name']} | mots=[{terms}]"
        )
        print(
            f"    ntfy={row['ntfy_status']} ({row['ntfy_ms']:.1f}ms) | "
            f"webhook={row['webhook_status']} ({row['webhook_ms']:.1f}ms) | "
            f"proc={row['process_ms']:.2f}ms | total={row['total_ms']:.1f}ms"
        )
        print(f"    extrait : {excerpt}")
        if row["jump_url"]:
            print(f"    lien    : {row['jump_url']}")
    print("-" * 96)
    return 0


async def _cmd_test_ntfy(config: AppConfig) -> int:
    from notifier import Notifier

    notifier = Notifier(config)
    await notifier.start()
    try:
        print(f"Test ntfy -> serveur={config.ntfy_server}, topic={mask_topic(config.ntfy_topic)}, token={mask_token(config.ntfy_token)}")
        res = await notifier.test_ntfy()
        if res.ok:
            print(f"[OK] ntfy envoyé avec succès : {res.summary()} en {res.latency_ms:.1f} ms")
            return 0
        print(f"[ERREUR] Échec ntfy : {res.summary()} ({res.latency_ms:.1f} ms)", file=sys.stderr)
        return 1
    finally:
        await notifier.close()


async def _cmd_test_webhook(config: AppConfig) -> int:
    from notifier import Notifier

    notifier = Notifier(config)
    await notifier.start()
    try:
        print(
            f"Test Webhooks -> alertes={mask_webhook_url(config.discord_alert_webhook_url)}, "
            f"logs={mask_webhook_url(config.effective_log_webhook_url)}"
        )
        results = await notifier.test_webhooks()
        exit_code = 0
        for label, res in results:
            if res.ok:
                print(f"[OK] {label} : {res.summary()} en {res.latency_ms:.1f} ms")
            else:
                print(f"[ERREUR] {label} : {res.summary()} ({res.latency_ms:.1f} ms)", file=sys.stderr)
                exit_code = 1
        return exit_code
    finally:
        await notifier.close()


async def _run_watcher(config: AppConfig) -> int:
    try:
        import discord
    except ImportError:
        print(
            "[ERREUR] Le paquet 'discord.py-self' est introuvable. "
            "Installez les dépendances avec : pip install -r requirements.txt",
            file=sys.stderr,
        )
        return 1

    from notifier import Notifier

    setup_logging(config.log_level)

    logger.info(
        "Initialisation Discord-Scanner | token=%s | ntfy=%s (topic=%s, token=%s) | "
        "alert_webhook=%s | log_webhook=%s | rules=%s | db=%s",
        mask_token(config.discord_token),
        config.ntfy_server,
        mask_topic(config.ntfy_topic),
        mask_token(config.ntfy_token),
        mask_webhook_url(config.discord_alert_webhook_url),
        mask_webhook_url(config.effective_log_webhook_url),
        config.rules_path,
        config.db_path,
    )

    try:
        rules = load_rules_file(config.rules_path)
        engine = RuleEngine(rules)
    except RulesValidationError as exc:
        logger.critical("Impossible de charger %s : %s", config.rules_path, exc)
        return 1

    notifier = Notifier(config)
    await notifier.start()

    if not config.discord_token:
        err_msg = "DISCORD_TOKEN manquant dans .env — démarrage annulé."
        logger.critical(err_msg)
        await notifier.send_health_alert(
            title="Erreur d'authentification (token manquant)",
            message=err_msg,
            level="critical",
            send_ntfy=True,
            send_webhook=True,
            priority=5,
            tags=["rotating_light"],
        )
        await notifier.close()
        return 2

    history = HistoryStore(config.db_path, dedup_cache_size=config.dedup_cache_size)
    loaded_count = await history.init()
    logger.info("Base SQLite initialisée (%s) — %d message(s) en cache de déduplication.", config.db_path, loaded_count)

    client_cls = _build_client_class()
    client = client_cls(config=config, engine=engine, notifier=notifier, history=history)

    loop = asyncio.get_running_loop()
    stop_event = asyncio.Event()

    def _request_shutdown(sig_name: str) -> None:
        if not stop_event.is_set():
            logger.info("Signal %s reçu — arrêt propre en cours…", sig_name)
            stop_event.set()
            asyncio.create_task(client.close())

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _request_shutdown, sig.name)
        except NotImplementedError:
            # Windows event loops do not support add_signal_handler
            pass

    exit_code = 0
    try:
        await client.start(config.discord_token)
    except discord.LoginFailure:
        exit_code = 2
        err_msg = "Échec d'authentification Discord : token invalide ou révoqué."
        logger.critical(err_msg)
        await notifier.send_health_alert(
            title="Erreur d'authentification Discord",
            message=err_msg,
            level="critical",
            send_ntfy=True,
            send_webhook=True,
            priority=5,
            tags=["rotating_light", "key"],
        )
    except (KeyboardInterrupt, asyncio.CancelledError):
        logger.info("Arrêt demandé par l'utilisateur.")
    except Exception as exc:
        exit_code = 1
        logger.exception("Erreur fatale du watcher : %s", exc)
        await notifier.send_health_alert(
            title="Arrêt inattendu du watcher",
            message=f"Erreur fatale : {type(exc).__name__}: {exc}",
            level="critical",
            send_ntfy=True,
            send_webhook=True,
            priority=5,
            tags=["rotating_light"],
        )
    finally:
        await client.stop_background_tasks()
        if not client.is_closed():
            await client.close()
        await history.close()
        await notifier.close()
        logger.info("Discord-Scanner arrêté proprement.")

    return exit_code


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="watcher.py",
        description="Surveillance Discord lecture seule ultra-basse latence avec alertes ntfy + Webhooks Discord.",
    )
    parser.add_argument(
        "--rules",
        type=Path,
        default=None,
        help="Chemin alternatif vers rules.json (surcharge RULES_PATH).",
    )
    parser.add_argument(
        "--env",
        type=Path,
        default=None,
        help="Chemin alternatif vers le fichier .env.",
    )
    parser.add_argument(
        "--history",
        nargs="?",
        const=20,
        type=int,
        metavar="N",
        help="Afficher les N dernières alertes enregistrées dans SQLite (défaut : 20).",
    )
    parser.add_argument(
        "--test-ntfy",
        action="store_true",
        help="Envoyer une notification de test vers ntfy et mesurer la latence.",
    )
    parser.add_argument(
        "--test-webhook",
        action="store_true",
        help="Envoyer un embed de test vers le(s) Webhook(s) Discord configuré(s).",
    )
    parser.add_argument(
        "--validate-rules",
        action="store_true",
        help="Valider la syntaxe et compiler rules.json sans se connecter à Discord.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    config = AppConfig.from_env(env_path=args.env, rules_path_override=args.rules)

    if args.validate_rules:
        return _cmd_validate_rules(config)
    if args.history is not None:
        return _cmd_history(config, limit=max(1, args.history))
    if args.test_ntfy:
        return asyncio.run(_cmd_test_ntfy(config))
    if args.test_webhook:
        return asyncio.run(_cmd_test_webhook(config))

    try:
        return asyncio.run(_run_watcher(config))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
