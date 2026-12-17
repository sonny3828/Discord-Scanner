"""Ultra-low-latency parallel notification dispatcher (ntfy + Discord Webhooks)."""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import aiohttp

from config import AppConfig, RuleConfig, mask_topic, mask_webhook_url

logger = logging.getLogger("scanner.notifier")

_NTFY_BODY_MAX_CHARS = 800
_NTFY_TITLE_MAX_CHARS = 220
_EMBED_DESC_MAX_CHARS = 1800
_DARK_EMBED_COLOR = 0x2B2D31
_LEVEL_COLORS = {
    "ok": 0x2ECC71,
    "info": 0x5865F2,
    "warn": 0xF39C12,
    "error": 0xE74C3C,
    "critical": 0xED4245,
}


def truncate_text(text: str, max_len: int) -> str:
    """Cleanly truncate text to max_len characters with an ellipsis if needed."""
    cleaned = text.strip()
    if len(cleaned) <= max_len:
        return cleaned
    if max_len <= 1:
        return cleaned[:max_len]
    cut = cleaned[: max_len - 1].rstrip()
    return f"{cut}…"


@dataclass(frozen=True, slots=True)
class AlertPayload:
    """Structured alert data prepared immediately upon rule match."""

    rule: RuleConfig
    matched_terms: list[str]
    guild_id: int | None
    guild_name: str
    channel_id: int
    channel_name: str
    message_id: int
    author_id: int
    author_name: str
    excerpt: str
    jump_url: str
    image_url: str | None
    process_ms: float


@dataclass(frozen=True, slots=True)
class DeliveryResult:
    """Outcome and measured latency of a single notification HTTP request."""

    channel: str
    ok: bool
    status_code: int | None
    latency_ms: float
    error: str | None = None
    skipped: bool = False

    def summary(self) -> str:
        if self.skipped:
            return "skipped"
        if self.ok:
            return f"ok ({self.status_code})"
        if self.status_code is not None:
            return f"error ({self.status_code})"
        return f"error ({self.error or 'unknown'})"


@dataclass(frozen=True, slots=True)
class AlertDispatchResult:
    """Combined results of parallel ntfy + Discord webhook delivery."""

    ntfy: DeliveryResult
    webhook: DeliveryResult
    total_dispatch_ms: float


class Notifier:
    """Persistent-session async notifier for ntfy and Discord HTTP Webhooks."""

    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self._session: aiohttp.ClientSession | None = None
        self._ntfy_failures: int = 0
        self._webhook_failures: int = 0
        self._last_failure_alert_ts: dict[str, float] = {}
        self._failure_alert_cooldown: float = 300.0

    async def start(self) -> None:
        """Create a persistent aiohttp session with keep-alive and DNS caching."""
        if self._session is not None and not self._session.closed:
            return
        connector = aiohttp.TCPConnector(
            limit=20,
            keepalive_timeout=60,
            ttl_dns_cache=300,
            enable_cleanup_closed=True,
        )
        timeout = aiohttp.ClientTimeout(
            total=self.config.http_timeout_seconds,
            connect=min(4.0, self.config.http_timeout_seconds),
        )
        self._session = aiohttp.ClientSession(
            connector=connector,
            timeout=timeout,
            headers={"User-Agent": "Discord-Scanner/1.0"},
        )

    async def close(self) -> None:
        """Close the persistent aiohttp session cleanly."""
        if self._session is not None and not self._session.closed:
            await self._session.close()
        self._session = None

    def _require_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            raise RuntimeError("Notifier session not started. Call await notifier.start() first.")
        return self._session

    async def dispatch_alert(self, payload: AlertPayload) -> AlertDispatchResult:
        """Immediately trigger ntfy and Discord alert webhook in parallel."""
        t0 = time.perf_counter()
        ntfy_task = asyncio.create_task(self.send_ntfy_alert(payload))
        webhook_task = asyncio.create_task(self.send_discord_alert(payload))
        ntfy_res, webhook_res = await asyncio.gather(ntfy_task, webhook_task)
        total_ms = (time.perf_counter() - t0) * 1000.0

        # Track consecutive delivery failures without blocking the hot path
        self._handle_delivery_health(ntfy_res, webhook_res)

        return AlertDispatchResult(
            ntfy=ntfy_res,
            webhook=webhook_res,
            total_dispatch_ms=total_ms,
        )

    def _handle_delivery_health(self, ntfy_res: DeliveryResult, webhook_res: DeliveryResult) -> None:
        threshold = self.config.failure_alert_threshold
        now = time.monotonic()

        if not ntfy_res.skipped:
            if ntfy_res.ok:
                self._ntfy_failures = 0
            else:
                self._ntfy_failures += 1
                if self._ntfy_failures >= threshold:
                    last = self._last_failure_alert_ts.get("ntfy", 0.0)
                    if now - last >= self._failure_alert_cooldown:
                        self._last_failure_alert_ts["ntfy"] = now
                        asyncio.create_task(
                            self.send_health_alert(
                                title="Échecs répétés d'envoi ntfy",
                                message=(
                                    f"{self._ntfy_failures} échecs consécutifs vers ntfy "
                                    f"(dernier statut : {ntfy_res.summary()})."
                                ),
                                level="error",
                                send_ntfy=False,
                                send_webhook=True,
                            )
                        )

        if not webhook_res.skipped:
            if webhook_res.ok:
                self._webhook_failures = 0
            else:
                self._webhook_failures += 1
                if self._webhook_failures >= threshold:
                    last = self._last_failure_alert_ts.get("webhook", 0.0)
                    if now - last >= self._failure_alert_cooldown:
                        self._last_failure_alert_ts["webhook"] = now
                        asyncio.create_task(
                            self.send_health_alert(
                                title="Échecs répétés du Webhook Discord",
                                message=(
                                    f"{self._webhook_failures} échecs consécutifs sur le Webhook d'alerte "
                                    f"(dernier statut : {webhook_res.summary()})."
                                ),
                                level="error",
                                send_ntfy=True,
                                send_webhook=False,
                                priority=4,
                                tags=["warning"],
                            )
                        )

    async def send_ntfy_alert(self, payload: AlertPayload) -> DeliveryResult:
        """Send an alert to ntfy using its UTF-8 JSON publish endpoint."""
        topic = payload.rule.ntfy_topic or self.config.ntfy_topic
        if not topic:
            return DeliveryResult(channel="ntfy", ok=True, status_code=None, latency_ms=0.0, skipped=True)

        matched_summary = ", ".join(payload.matched_terms[:5])
        if len(payload.matched_terms) > 5:
            matched_summary += f" (+{len(payload.matched_terms) - 5})"

        title = truncate_text(
            f"[{payload.rule.name}] #{payload.channel_name} — {matched_summary}",
            _NTFY_TITLE_MAX_CHARS,
        )
        body_raw = f"{payload.author_name}\n{payload.excerpt}" if payload.excerpt else payload.author_name
        body = truncate_text(body_raw, _NTFY_BODY_MAX_CHARS)

        body_json: dict[str, Any] = {
            "topic": topic,
            "title": title,
            "message": body,
            "priority": payload.rule.ntfy_priority,
            "click": payload.jump_url,
        }
        if payload.rule.ntfy_tags:
            body_json["tags"] = list(payload.rule.ntfy_tags)
        if payload.image_url and payload.image_url.startswith(("http://", "https://")):
            body_json["attach"] = payload.image_url

        return await self._post_ntfy(body_json, topic)

    async def _post_ntfy(self, body_json: dict[str, Any], topic: str) -> DeliveryResult:
        session = self._require_session()
        url = f"{self.config.ntfy_server.rstrip('/')}/"
        headers: dict[str, str] = {"Content-Type": "application/json; charset=utf-8"}
        if self.config.ntfy_token:
            headers["Authorization"] = f"Bearer {self.config.ntfy_token}"

        t0 = time.perf_counter()
        try:
            async with session.post(url, json=body_json, headers=headers) as resp:
                latency_ms = (time.perf_counter() - t0) * 1000.0
                if 200 <= resp.status < 300:
                    return DeliveryResult(channel="ntfy", ok=True, status_code=resp.status, latency_ms=latency_ms)
                err_text = (await resp.text())[:180]
                logger.error(
                    "Échec envoi ntfy (topic=%s, HTTP %s, %.1f ms): %s",
                    mask_topic(topic),
                    resp.status,
                    latency_ms,
                    err_text,
                )
                return DeliveryResult(
                    channel="ntfy",
                    ok=False,
                    status_code=resp.status,
                    latency_ms=latency_ms,
                    error=f"HTTP {resp.status}",
                )
        except asyncio.TimeoutError:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            logger.error("Timeout envoi ntfy (topic=%s, %.1f ms)", mask_topic(topic), latency_ms)
            return DeliveryResult(channel="ntfy", ok=False, status_code=None, latency_ms=latency_ms, error="timeout")
        except aiohttp.ClientError as exc:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            logger.error("Erreur réseau ntfy (topic=%s, %.1f ms): %s", mask_topic(topic), latency_ms, type(exc).__name__)
            return DeliveryResult(
                channel="ntfy",
                ok=False,
                status_code=None,
                latency_ms=latency_ms,
                error=type(exc).__name__,
            )

    async def send_discord_alert(self, payload: AlertPayload) -> DeliveryResult:
        """Send a clean dark embed alert via Discord HTTP Webhook."""
        webhook_url = payload.rule.discord_webhook_url or self.config.discord_alert_webhook_url
        if not webhook_url:
            return DeliveryResult(channel="webhook", ok=True, status_code=None, latency_ms=0.0, skipped=True)

        excerpt_clean = truncate_text(payload.excerpt or "(aucun texte)", _EMBED_DESC_MAX_CHARS)
        description = f"{excerpt_clean}\n\n[Ouvrir le message original]({payload.jump_url})"
        matched_display = ", ".join(f"`{term}`" for term in payload.matched_terms[:12])
        if len(payload.matched_terms) > 12:
            matched_display += f" (+{len(payload.matched_terms) - 12})"

        channel_label = f"#{payload.channel_name}"
        if payload.guild_name:
            channel_label = f"{channel_label}\n*{payload.guild_name}*"

        embed: dict[str, Any] = {
            "title": truncate_text(f"[{payload.rule.name}] #{payload.channel_name}", 256),
            "url": payload.jump_url,
            "description": description,
            "color": _DARK_EMBED_COLOR,
            "fields": [
                {
                    "name": "Auteur",
                    "value": f"{payload.author_name}\n`{payload.author_id}`",
                    "inline": True,
                },
                {
                    "name": "Salon",
                    "value": channel_label,
                    "inline": True,
                },
                {
                    "name": "Mots / règles détectés",
                    "value": truncate_text(matched_display, 1024),
                    "inline": False,
                },
            ],
            "footer": {
                "text": f"Traitement : {payload.process_ms:.2f} ms • Message ID : {payload.message_id}",
            },
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        if payload.image_url and payload.image_url.startswith(("http://", "https://")):
            embed["image"] = {"url": payload.image_url}

        body: dict[str, Any] = {"embeds": [embed]}
        if payload.rule.ping_role_or_user:
            body["content"] = payload.rule.ping_role_or_user
            body["allowed_mentions"] = {"parse": ["users", "roles", "everyone"]}

        return await self._post_webhook(webhook_url, body, channel_name="webhook")

    async def _post_webhook(
        self,
        webhook_url: str,
        body: dict[str, Any],
        channel_name: str = "webhook",
    ) -> DeliveryResult:
        session = self._require_session()
        t0 = time.perf_counter()
        try:
            async with session.post(webhook_url, json=body) as resp:
                latency_ms = (time.perf_counter() - t0) * 1000.0
                if 200 <= resp.status < 300:
                    return DeliveryResult(
                        channel=channel_name,
                        ok=True,
                        status_code=resp.status,
                        latency_ms=latency_ms,
                    )
                err_text = (await resp.text())[:180]
                logger.error(
                    "Échec %s (url=%s, HTTP %s, %.1f ms): %s",
                    channel_name,
                    mask_webhook_url(webhook_url),
                    resp.status,
                    latency_ms,
                    err_text,
                )
                return DeliveryResult(
                    channel=channel_name,
                    ok=False,
                    status_code=resp.status,
                    latency_ms=latency_ms,
                    error=f"HTTP {resp.status}",
                )
        except asyncio.TimeoutError:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            logger.error("Timeout %s (url=%s, %.1f ms)", channel_name, mask_webhook_url(webhook_url), latency_ms)
            return DeliveryResult(
                channel=channel_name,
                ok=False,
                status_code=None,
                latency_ms=latency_ms,
                error="timeout",
            )
        except aiohttp.ClientError as exc:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            logger.error(
                "Erreur réseau %s (url=%s, %.1f ms): %s",
                channel_name,
                mask_webhook_url(webhook_url),
                latency_ms,
                type(exc).__name__,
            )
            return DeliveryResult(
                channel=channel_name,
                ok=False,
                status_code=None,
                latency_ms=latency_ms,
                error=type(exc).__name__,
            )

    async def send_health_alert(
        self,
        title: str,
        message: str,
        *,
        level: str = "info",
        send_ntfy: bool = True,
        send_webhook: bool = True,
        priority: int = 3,
        tags: list[str] | None = None,
    ) -> tuple[DeliveryResult | None, DeliveryResult | None]:
        """Send a service health or lifecycle notification to ntfy and/or Discord log webhook."""
        tasks: list[asyncio.Task[DeliveryResult]] = []
        ntfy_idx: int | None = None
        hook_idx: int | None = None

        if send_ntfy and self.config.ntfy_topic:
            ntfy_body: dict[str, Any] = {
                "topic": self.config.ntfy_topic,
                "title": truncate_text(f"[Discord-Scanner] {title}", _NTFY_TITLE_MAX_CHARS),
                "message": truncate_text(message, _NTFY_BODY_MAX_CHARS),
                "priority": priority,
            }
            if tags:
                ntfy_body["tags"] = tags
            ntfy_idx = len(tasks)
            tasks.append(asyncio.create_task(self._post_ntfy(ntfy_body, self.config.ntfy_topic)))

        log_webhook = self.config.effective_log_webhook_url
        if send_webhook and log_webhook:
            embed = {
                "title": truncate_text(title, 256),
                "description": truncate_text(message, _EMBED_DESC_MAX_CHARS),
                "color": _LEVEL_COLORS.get(level, _DARK_EMBED_COLOR),
                "footer": {"text": f"Discord-Scanner • Santé ({level.upper()})"},
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            hook_idx = len(tasks)
            tasks.append(asyncio.create_task(self._post_webhook(log_webhook, {"embeds": [embed]}, "log_webhook")))

        if not tasks:
            return None, None

        results = await asyncio.gather(*tasks, return_exceptions=False)
        ntfy_res = results[ntfy_idx] if ntfy_idx is not None else None
        hook_res = results[hook_idx] if hook_idx is not None else None
        return ntfy_res, hook_res

    async def test_ntfy(self) -> DeliveryResult:
        """Send a test notification to verify ntfy connectivity and latency."""
        if not self.config.ntfy_topic:
            return DeliveryResult(
                channel="ntfy",
                ok=False,
                status_code=None,
                latency_ms=0.0,
                error="NTFY_TOPIC non configuré dans .env",
            )
        body: dict[str, Any] = {
            "topic": self.config.ntfy_topic,
            "title": "[Discord-Scanner] Test ntfy",
            "message": "Notification de test envoyée avec succès depuis Discord-Scanner.",
            "priority": 3,
            "tags": ["white_check_mark"],
        }
        return await self._post_ntfy(body, self.config.ntfy_topic)

    async def test_webhooks(self) -> list[tuple[str, DeliveryResult]]:
        """Send test embeds to configured Discord alert and log webhooks."""
        results: list[tuple[str, DeliveryResult]] = []
        now_iso = datetime.now(timezone.utc).isoformat()

        alert_url = self.config.discord_alert_webhook_url
        if alert_url:
            embed = {
                "title": "[Test] Webhook d'alertes Discord-Scanner",
                "description": "Le Webhook d'alertes répond correctement.",
                "color": _DARK_EMBED_COLOR,
                "footer": {"text": "Discord-Scanner • Test CLI"},
                "timestamp": now_iso,
            }
            res = await self._post_webhook(alert_url, {"embeds": [embed]}, "alert_webhook")
            results.append(("alert_webhook", res))
        else:
            results.append(
                (
                    "alert_webhook",
                    DeliveryResult(
                        channel="alert_webhook",
                        ok=False,
                        status_code=None,
                        latency_ms=0.0,
                        error="DISCORD_ALERT_WEBHOOK_URL non configuré",
                    ),
                )
            )

        log_url = self.config.discord_log_webhook_url
        if log_url and log_url != alert_url:
            embed = {
                "title": "[Test] Webhook de logs Discord-Scanner",
                "description": "Le Webhook de logs et d'alertes de santé répond correctement.",
                "color": _LEVEL_COLORS["ok"],
                "footer": {"text": "Discord-Scanner • Test CLI"},
                "timestamp": now_iso,
            }
            res = await self._post_webhook(log_url, {"embeds": [embed]}, "log_webhook")
            results.append(("log_webhook", res))

        return results
