"""Configuration loading, validation, and secret-safe logging helpers."""

from __future__ import annotations

import json
import logging
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - allows offline validation without python-dotenv
    def load_dotenv(*_args: Any, **_kwargs: Any) -> bool:
        return False


class RulesValidationError(ValueError):
    """Raised when rules.json contains invalid JSON or invalid rule definitions."""


def mask_token(token: str | None) -> str:
    """Never expose any character of authentication tokens in logs."""
    return "<configuré>" if (token and token.strip()) else "<non défini>"


def mask_topic(topic: str | None) -> str:
    """Mask an ntfy topic so the full topic name is never written to stdout."""
    if not topic:
        return "<non défini>"
    cleaned = topic.strip()
    if len(cleaned) <= 4:
        return "***"
    if len(cleaned) <= 8:
        return f"{cleaned[:1]}***{cleaned[-1:]}"
    return f"{cleaned[:2]}***{cleaned[-2:]}"


def mask_webhook_url(url: str | None) -> str:
    """Mask a Discord webhook URL so its ID and token are never fully logged."""
    if not url:
        return "<non défini>"
    cleaned = url.strip()
    try:
        parsed = urlparse(cleaned)
        if not parsed.scheme or not parsed.netloc:
            return "<url invalide>"
        parts = [p for p in parsed.path.split("/") if p]
        # Typical Discord webhook: /api/webhooks/<id>/<token>
        if len(parts) >= 2 and "webhooks" in parts:
            idx = parts.index("webhooks")
            if idx + 1 < len(parts):
                wid = parts[idx + 1]
                masked_id = f"{wid[:4]}***{wid[-2:]}" if len(wid) > 6 else "***"
                return f"{parsed.scheme}://{parsed.netloc}/api/webhooks/{masked_id}/***"
        return f"{parsed.scheme}://{parsed.netloc}/***"
    except Exception:
        return "<webhook masqué>"


def setup_logging(level_name: str = "INFO") -> None:
    """Configure concise millisecond-precision stdout logging."""
    level = getattr(logging, level_name.upper(), logging.INFO)
    handler = logging.StreamHandler(sys.stdout)
    formatter = logging.Formatter(
        fmt="%(asctime)s.%(msecs)03d | %(levelname)-7s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    handler.setFormatter(formatter)

    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(level)
    root.addHandler(handler)

    # Keep third-party libraries quiet to avoid leaking internals or noise.
    for noisy in ("discord", "discord.client", "discord.gateway", "discord.http", "aiohttp", "aiosqlite"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


@dataclass(frozen=True, slots=True)
class AppConfig:
    """Runtime configuration loaded from environment variables (.env)."""

    discord_token: str
    ntfy_server: str = "https://ntfy.sh"
    ntfy_topic: str = ""
    ntfy_token: str = ""
    discord_alert_webhook_url: str = ""
    discord_log_webhook_url: str = ""
    rules_path: Path = Path("rules.json")
    db_path: Path = Path("data/history.db")
    rules_poll_interval: float = 2.0
    disconnect_alert_seconds: float = 30.0
    dedup_cache_size: int = 50_000
    http_timeout_seconds: float = 10.0
    failure_alert_threshold: int = 3
    log_level: str = "INFO"

    @property
    def effective_log_webhook_url(self) -> str:
        """Return log webhook URL, falling back to alert webhook URL if unset."""
        return self.discord_log_webhook_url or self.discord_alert_webhook_url

    @classmethod
    def from_env(
        cls,
        env_path: Path | None = None,
        rules_path_override: Path | None = None,
    ) -> AppConfig:
        """Load configuration from .env and environment variables."""
        if env_path is not None:
            load_dotenv(dotenv_path=env_path, override=False)
        else:
            load_dotenv(override=False)

        def _env_str(key: str, default: str = "") -> str:
            return os.getenv(key, default).strip()

        def _env_float(key: str, default: float, minimum: float = 0.1) -> float:
            raw = os.getenv(key)
            if raw is None or not raw.strip():
                return default
            try:
                val = float(raw.strip())
                return max(minimum, val)
            except ValueError:
                return default

        def _env_int(key: str, default: int, minimum: int = 1) -> int:
            raw = os.getenv(key)
            if raw is None or not raw.strip():
                return default
            try:
                val = int(raw.strip())
                return max(minimum, val)
            except ValueError:
                return default

        rules_path = rules_path_override or Path(_env_str("RULES_PATH", "rules.json"))
        ntfy_server = _env_str("NTFY_SERVER", "https://ntfy.sh").rstrip("/") or "https://ntfy.sh"

        return cls(
            discord_token=_env_str("DISCORD_TOKEN"),
            ntfy_server=ntfy_server,
            ntfy_topic=_env_str("NTFY_TOPIC"),
            ntfy_token=_env_str("NTFY_TOKEN"),
            discord_alert_webhook_url=_env_str("DISCORD_ALERT_WEBHOOK_URL"),
            discord_log_webhook_url=_env_str("DISCORD_LOG_WEBHOOK_URL"),
            rules_path=rules_path,
            db_path=Path(_env_str("DB_PATH", "data/history.db")),
            rules_poll_interval=_env_float("RULES_POLL_INTERVAL", 2.0, minimum=0.2),
            disconnect_alert_seconds=_env_float("DISCONNECT_ALERT_SECONDS", 30.0, minimum=5.0),
            dedup_cache_size=_env_int("DEDUP_CACHE_SIZE", 50_000, minimum=100),
            http_timeout_seconds=_env_float("HTTP_TIMEOUT_SECONDS", 10.0, minimum=1.0),
            failure_alert_threshold=_env_int("FAILURE_ALERT_THRESHOLD", 3, minimum=1),
            log_level=_env_str("LOG_LEVEL", "INFO").upper(),
        )


@dataclass(frozen=True, slots=True)
class RuleConfig:
    """Validated declarative definition of a single matching rule."""

    name: str
    enabled: bool = True
    channel_ids: tuple[int, ...] = ()
    allowed_author_ids: frozenset[int] = field(default_factory=frozenset)
    ignored_author_ids: frozenset[int] = field(default_factory=frozenset)
    scan_bots: bool = True
    ignore_self: bool = True
    any_keywords: tuple[str, ...] = ()
    all_keywords: tuple[str, ...] = ()
    keyword_groups: tuple[tuple[str, ...], ...] = ()
    regex: tuple[str, ...] = ()
    exclude_keywords: tuple[str, ...] = ()
    whole_words: bool = False
    ntfy_priority: int = 5
    ntfy_tags: tuple[str, ...] = ()
    ntfy_topic: str | None = None
    discord_webhook_url: str | None = None
    ping_role_or_user: str | None = None


def _parse_id_list(raw: Any, field_name: str, rule_label: str, required: bool = False) -> list[int]:
    if raw is None:
        if required:
            raise RulesValidationError(f"{rule_label}: '{field_name}' est obligatoire.")
        return []
    if not isinstance(raw, list):
        raise RulesValidationError(f"{rule_label}: '{field_name}' doit être une liste d'IDs.")
    ids: list[int] = []
    for item in raw:
        if isinstance(item, bool):
            raise RulesValidationError(f"{rule_label}: ID invalide dans '{field_name}': {item!r}")
        if isinstance(item, int):
            val = item
        elif isinstance(item, str) and item.strip().isdigit():
            val = int(item.strip())
        else:
            raise RulesValidationError(
                f"{rule_label}: ID Discord invalide dans '{field_name}': {item!r} (entier positif attendu)."
            )
        if val <= 0:
            raise RulesValidationError(f"{rule_label}: ID Discord invalide dans '{field_name}': {val}")
        ids.append(val)
    if required and not ids:
        raise RulesValidationError(f"{rule_label}: '{field_name}' doit contenir au moins un ID de salon.")
    return ids


def _parse_str_list(raw: Any, field_name: str, rule_label: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise RulesValidationError(f"{rule_label}: '{field_name}' doit être une liste de chaînes.")
    result: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise RulesValidationError(
                f"{rule_label}: chaque élément de '{field_name}' doit être une chaîne non vide."
            )
        result.append(item.strip())
    return tuple(result)


def _parse_keyword_groups(raw: Any, rule_label: str) -> tuple[tuple[str, ...], ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise RulesValidationError(f"{rule_label}: 'keyword_groups' doit être une liste de listes.")
    groups: list[tuple[str, ...]] = []
    for g_idx, group in enumerate(raw):
        if not isinstance(group, list) or not group:
            raise RulesValidationError(
                f"{rule_label}: 'keyword_groups[{g_idx}]' doit être une liste non vide de chaînes."
            )
        cleaned: list[str] = []
        for item in group:
            if not isinstance(item, str) or not item.strip():
                raise RulesValidationError(
                    f"{rule_label}: 'keyword_groups[{g_idx}]' contient un élément vide ou non textuel."
                )
            cleaned.append(item.strip())
        groups.append(tuple(cleaned))
    return tuple(groups)


def _parse_bool(raw: Any, field_name: str, rule_label: str, default: bool) -> bool:
    if raw is None:
        return default
    if not isinstance(raw, bool):
        raise RulesValidationError(f"{rule_label}: '{field_name}' doit être un booléen (true/false).")
    return raw


def _parse_optional_str(raw: Any, field_name: str, rule_label: str) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise RulesValidationError(f"{rule_label}: '{field_name}' doit être une chaîne ou null.")
    cleaned = raw.strip()
    return cleaned if cleaned else None


def parse_rules_data(data: Any) -> list[RuleConfig]:
    """Validate parsed JSON data and return a list of RuleConfig instances."""
    if isinstance(data, dict):
        if "rules" not in data:
            raise RulesValidationError("Le fichier JSON objet doit contenir une clé 'rules'.")
        raw_rules = data["rules"]
    elif isinstance(data, list):
        raw_rules = data
    else:
        raise RulesValidationError("Le fichier rules.json doit contenir un objet {'rules': [...]} ou une liste.")

    if not isinstance(raw_rules, list):
        raise RulesValidationError("'rules' doit être une liste d'objets de règles.")

    rules: list[RuleConfig] = []
    seen_names: set[str] = set()

    for idx, entry in enumerate(raw_rules):
        if not isinstance(entry, dict):
            raise RulesValidationError(f"Règle #{idx + 1}: doit être un objet JSON.")

        raw_name = entry.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise RulesValidationError(f"Règle #{idx + 1}: 'name' est obligatoire et doit être une chaîne non vide.")
        name = raw_name.strip()
        rule_label = f"Règle #{idx + 1} ({name!r})"

        if name in seen_names:
            raise RulesValidationError(f"{rule_label}: nom de règle en double.")
        seen_names.add(name)

        enabled = _parse_bool(entry.get("enabled"), "enabled", rule_label, default=True)
        channel_ids = tuple(dict.fromkeys(_parse_id_list(entry.get("channel_ids"), "channel_ids", rule_label, required=True)))
        allowed_author_ids = frozenset(_parse_id_list(entry.get("allowed_author_ids"), "allowed_author_ids", rule_label))
        ignored_author_ids = frozenset(_parse_id_list(entry.get("ignored_author_ids"), "ignored_author_ids", rule_label))
        scan_bots = _parse_bool(entry.get("scan_bots"), "scan_bots", rule_label, default=True)
        ignore_self = _parse_bool(entry.get("ignore_self"), "ignore_self", rule_label, default=True)

        any_keywords = _parse_str_list(entry.get("any_keywords"), "any_keywords", rule_label)
        all_keywords = _parse_str_list(entry.get("all_keywords"), "all_keywords", rule_label)
        keyword_groups = _parse_keyword_groups(entry.get("keyword_groups"), rule_label)
        regex_patterns = _parse_str_list(entry.get("regex"), "regex", rule_label)
        exclude_keywords = _parse_str_list(entry.get("exclude_keywords"), "exclude_keywords", rule_label)
        whole_words = _parse_bool(entry.get("whole_words"), "whole_words", rule_label, default=False)

        if not (any_keywords or all_keywords or keyword_groups or regex_patterns):
            raise RulesValidationError(
                f"{rule_label}: au moins une condition positive est requise "
                f"('any_keywords', 'all_keywords', 'keyword_groups' ou 'regex')."
            )

        for pattern in regex_patterns:
            try:
                re.compile(pattern, re.IGNORECASE | re.UNICODE)
            except re.error as exc:
                raise RulesValidationError(
                    f"{rule_label}: regex invalide {pattern!r} -> {exc}"
                ) from exc

        raw_priority = entry.get("ntfy_priority", 5)
        if isinstance(raw_priority, bool) or not isinstance(raw_priority, int) or not (1 <= raw_priority <= 5):
            raise RulesValidationError(f"{rule_label}: 'ntfy_priority' doit être un entier entre 1 et 5.")

        ntfy_tags = _parse_str_list(entry.get("ntfy_tags"), "ntfy_tags", rule_label)
        ntfy_topic = _parse_optional_str(entry.get("ntfy_topic"), "ntfy_topic", rule_label)
        discord_webhook_url = _parse_optional_str(entry.get("discord_webhook_url"), "discord_webhook_url", rule_label)
        if discord_webhook_url is not None and not (
            discord_webhook_url.startswith("https://") or discord_webhook_url.startswith("http://")
        ):
            raise RulesValidationError(
                f"{rule_label}: 'discord_webhook_url' doit commencer par http:// ou https://."
            )
        ping_role_or_user = _parse_optional_str(entry.get("ping_role_or_user"), "ping_role_or_user", rule_label)

        rules.append(
            RuleConfig(
                name=name,
                enabled=enabled,
                channel_ids=channel_ids,
                allowed_author_ids=allowed_author_ids,
                ignored_author_ids=ignored_author_ids,
                scan_bots=scan_bots,
                ignore_self=ignore_self,
                any_keywords=any_keywords,
                all_keywords=all_keywords,
                keyword_groups=keyword_groups,
                regex=regex_patterns,
                exclude_keywords=exclude_keywords,
                whole_words=whole_words,
                ntfy_priority=raw_priority,
                ntfy_tags=ntfy_tags,
                ntfy_topic=ntfy_topic,
                discord_webhook_url=discord_webhook_url,
                ping_role_or_user=ping_role_or_user,
            )
        )

    return rules


def load_rules_file(path: Path) -> list[RuleConfig]:
    """Read and validate rules from a JSON file on disk."""
    try:
        raw_text = path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise RulesValidationError(f"Fichier de règles introuvable : {path}") from exc
    except OSError as exc:
        raise RulesValidationError(f"Impossible de lire {path} : {exc}") from exc

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise RulesValidationError(
            f"Erreur de syntaxe JSON dans {path} (ligne {exc.lineno}, colonne {exc.colno}) : {exc.msg}"
        ) from exc

    return parse_rules_data(data)
