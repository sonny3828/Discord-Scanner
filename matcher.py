"""Low-latency text normalization, full Discord content extraction, and pre-compiled rule matching."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Iterable

from config import RuleConfig

# Strip Discord markdown tokens (**, *, __, ~~, `, ||) while preserving single underscores in URLs/identifiers.
_MARKDOWN_RE = re.compile(r"\*\*|\*|__|~~|`|\|\|")
_WHITESPACE_RE = re.compile(r"\s+")
_IMAGE_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".avif")


def normalize_text(text: str) -> str:
    """Normalize text for reliable, fast keyword matching.

    - Strips Discord markdown formatting (**, *, __, ~~, `, ||)
    - Removes accents via Unicode NFKD decomposition
    - Lowercases text
    - Collapses repeated whitespace into single spaces
    """
    if not text:
        return ""
    cleaned = _MARKDOWN_RE.sub("", text)
    if cleaned.isascii():
        lowered = cleaned.lower()
    else:
        decomposed = unicodedata.normalize("NFKD", cleaned)
        lowered = "".join(ch for ch in decomposed if not unicodedata.combining(ch)).lower()
    return _WHITESPACE_RE.sub(" ", lowered).strip()


def _is_image_attachment(attachment: Any) -> bool:
    content_type = getattr(attachment, "content_type", None)
    if isinstance(content_type, str) and content_type.lower().startswith("image/"):
        return True
    filename = getattr(attachment, "filename", None)
    if isinstance(filename, str) and filename.lower().endswith(_IMAGE_EXTENSIONS):
        return True
    return False


def _extract_component_labels(components: Iterable[Any], parts: list[str]) -> None:
    """Recursively extract labels/placeholders from Discord UI components (buttons, selects, action rows)."""
    for comp in components:
        label = getattr(comp, "label", None)
        if isinstance(label, str) and label.strip():
            parts.append(label.strip())

        placeholder = getattr(comp, "placeholder", None)
        if isinstance(placeholder, str) and placeholder.strip():
            parts.append(placeholder.strip())

        options = getattr(comp, "options", None)
        if options:
            for opt in options:
                opt_label = getattr(opt, "label", None)
                if isinstance(opt_label, str) and opt_label.strip():
                    parts.append(opt_label.strip())

        children = getattr(comp, "children", None)
        if children:
            _extract_component_labels(children, parts)

        nested = getattr(comp, "components", None)
        if nested:
            _extract_component_labels(nested, parts)


def _extract_embeds(embeds: Iterable[Any], parts: list[str]) -> str | None:
    """Extract all text fields from embeds and return the first image/thumbnail URL found."""
    first_image: str | None = None

    for embed in embeds:
        author = getattr(embed, "author", None)
        author_name = getattr(author, "name", None) if author else None
        if isinstance(author_name, str) and author_name.strip():
            parts.append(author_name.strip())

        title = getattr(embed, "title", None)
        if isinstance(title, str) and title.strip():
            parts.append(title.strip())

        description = getattr(embed, "description", None)
        if isinstance(description, str) and description.strip():
            parts.append(description.strip())

        fields = getattr(embed, "fields", None)
        if fields:
            for fld in fields:
                fname = getattr(fld, "name", None)
                fval = getattr(fld, "value", None)
                name_str = fname.strip() if isinstance(fname, str) else ""
                val_str = fval.strip() if isinstance(fval, str) else ""
                if name_str and val_str:
                    parts.append(f"{name_str}: {val_str}")
                elif name_str:
                    parts.append(name_str)
                elif val_str:
                    parts.append(val_str)

        footer = getattr(embed, "footer", None)
        footer_text = getattr(footer, "text", None) if footer else None
        if isinstance(footer_text, str) and footer_text.strip():
            parts.append(footer_text.strip())

        url = getattr(embed, "url", None)
        if isinstance(url, str) and url.strip():
            parts.append(url.strip())

        if first_image is None:
            image = getattr(embed, "image", None)
            image_url = getattr(image, "url", None) if image else None
            if isinstance(image_url, str) and image_url.startswith(("http://", "https://")):
                first_image = image_url
            else:
                thumb = getattr(embed, "thumbnail", None)
                thumb_url = getattr(thumb, "url", None) if thumb else None
                if isinstance(thumb_url, str) and thumb_url.startswith(("http://", "https://")):
                    first_image = thumb_url

    return first_image


def _extract_attachments(attachments: Iterable[Any], parts: list[str]) -> str | None:
    """Extract attachment filenames and return the first image attachment URL if present."""
    first_image: str | None = None
    for att in attachments:
        filename = getattr(att, "filename", None)
        if isinstance(filename, str) and filename.strip():
            parts.append(filename.strip())
        if first_image is None and _is_image_attachment(att):
            url = getattr(att, "url", None) or getattr(att, "proxy_url", None)
            if isinstance(url, str) and url.startswith(("http://", "https://")):
                first_image = url
    return first_image


@dataclass(frozen=True, slots=True)
class ExtractedMessage:
    """Aggregated text and media extracted from a Discord message."""

    raw_text: str
    normalized_text: str
    image_url: str | None


def extract_message_content(message: Any) -> ExtractedMessage:
    """Extract all searchable text and the first image URL from a Discord message.

    Covers:
    - message.content
    - embeds (title, description, author.name, footer.text, url, fields[].name/value)
    - forwarded messages (message_snapshots)
    - attachment filenames (and image attachment URLs)
    - component labels (buttons, select placeholders/options)
    """
    parts: list[str] = []
    first_image: str | None = None

    content = getattr(message, "content", None)
    if isinstance(content, str) and content.strip():
        parts.append(content.strip())

    embeds = getattr(message, "embeds", None)
    if embeds:
        embed_img = _extract_embeds(embeds, parts)
        if first_image is None and embed_img:
            first_image = embed_img

    attachments = getattr(message, "attachments", None)
    if attachments:
        att_img = _extract_attachments(attachments, parts)
        if first_image is None and att_img:
            first_image = att_img

    components = getattr(message, "components", None)
    if components:
        _extract_component_labels(components, parts)

    # Forwarded messages (Discord Message Snapshots)
    snapshots = getattr(message, "message_snapshots", None) or getattr(message, "snapshots", None)
    if snapshots:
        for snap in snapshots:
            snap_msg = getattr(snap, "message", snap)
            snap_content = getattr(snap_msg, "content", None)
            if isinstance(snap_content, str) and snap_content.strip():
                parts.append(snap_content.strip())

            snap_embeds = getattr(snap_msg, "embeds", None)
            if snap_embeds:
                snap_img = _extract_embeds(snap_embeds, parts)
                if first_image is None and snap_img:
                    first_image = snap_img

            snap_attachments = getattr(snap_msg, "attachments", None)
            if snap_attachments:
                snap_att_img = _extract_attachments(snap_attachments, parts)
                if first_image is None and snap_att_img:
                    first_image = snap_att_img

            snap_components = getattr(snap_msg, "components", None)
            if snap_components:
                _extract_component_labels(snap_components, parts)

    raw_text = "\n".join(parts)
    normalized = normalize_text(raw_text) if raw_text else ""
    return ExtractedMessage(raw_text=raw_text, normalized_text=normalized, image_url=first_image)


@dataclass(frozen=True, slots=True)
class _CompiledKeyword:
    raw: str
    normalized: str
    pattern: re.Pattern[str] | None

    def matches(self, normalized_text: str) -> bool:
        if self.pattern is not None:
            return self.pattern.search(normalized_text) is not None
        return self.normalized in normalized_text


def _compile_keyword(keyword: str, whole_words: bool) -> _CompiledKeyword:
    norm = normalize_text(keyword)
    if whole_words and norm:
        # (?<!\w)...(?!\w) handles keywords starting/ending with symbols better than \b.
        pat = re.compile(rf"(?<!\w){re.escape(norm)}(?!\w)", re.UNICODE)
    else:
        pat = None
    return _CompiledKeyword(raw=keyword, normalized=norm, pattern=pat)


@dataclass(frozen=True, slots=True)
class CompiledRule:
    """Pre-compiled representation of a RuleConfig for minimal per-message latency."""

    config: RuleConfig
    any_keywords: tuple[_CompiledKeyword, ...]
    all_keywords: tuple[_CompiledKeyword, ...]
    keyword_groups: tuple[tuple[_CompiledKeyword, ...], ...]
    regexes: tuple[tuple[str, re.Pattern[str]], ...]
    exclude_keywords: tuple[_CompiledKeyword, ...]

    @classmethod
    def from_config(cls, cfg: RuleConfig) -> CompiledRule:
        any_kw = tuple(
            ck for kw in cfg.any_keywords if (ck := _compile_keyword(kw, cfg.whole_words)).normalized
        )
        all_kw = tuple(
            ck for kw in cfg.all_keywords if (ck := _compile_keyword(kw, cfg.whole_words)).normalized
        )
        groups = tuple(
            compiled_group
            for group in cfg.keyword_groups
            if (
                compiled_group := tuple(
                    ck for kw in group if (ck := _compile_keyword(kw, cfg.whole_words)).normalized
                )
            )
        )
        compiled_regexes = tuple(
            (pattern, re.compile(pattern, re.IGNORECASE | re.UNICODE)) for pattern in cfg.regex
        )
        excl_kw = tuple(
            ck for kw in cfg.exclude_keywords if (ck := _compile_keyword(kw, cfg.whole_words)).normalized
        )
        return cls(
            config=cfg,
            any_keywords=any_kw,
            all_keywords=all_kw,
            keyword_groups=groups,
            regexes=compiled_regexes,
            exclude_keywords=excl_kw,
        )

    def author_allowed(self, author_id: int, is_bot: bool, self_user_id: int | None) -> bool:
        """Fast author eligibility check before text extraction/matching."""
        cfg = self.config
        if cfg.ignore_self and self_user_id is not None and author_id == self_user_id:
            return False
        if not cfg.scan_bots and is_bot:
            return False
        if cfg.ignored_author_ids and author_id in cfg.ignored_author_ids:
            return False
        if cfg.allowed_author_ids and author_id not in cfg.allowed_author_ids:
            return False
        return True

    def match(self, normalized_text: str) -> list[str] | None:
        """Evaluate rule conditions against pre-normalized text.

        Evaluation semantics:
        1. If any `exclude_keywords` matches -> no match.
        2. If `all_keywords` is set -> every keyword in `all_keywords` must match.
        3. If any of `any_keywords`, `keyword_groups`, or `regex` is set -> at least one must match.
        """
        if not normalized_text:
            return None

        # 1. Fail fast on exclusions
        for excl in self.exclude_keywords:
            if excl.matches(normalized_text):
                return None

        matched: list[str] = []

        # 2. Mandatory AND keywords
        if self.all_keywords:
            for kw in self.all_keywords:
                if not kw.matches(normalized_text):
                    return None
                matched.append(kw.raw)

        # 3. Flexible OR triggers (any_keywords, keyword_groups, regex)
        has_or_conditions = bool(self.any_keywords or self.keyword_groups or self.regexes)
        if not has_or_conditions:
            return matched if matched else None

        or_matched: list[str] = []

        for kw in self.any_keywords:
            if kw.matches(normalized_text):
                or_matched.append(kw.raw)

        for group in self.keyword_groups:
            if all(kw.matches(normalized_text) for kw in group):
                or_matched.append(" + ".join(kw.raw for kw in group))

        for raw_pattern, compiled in self.regexes:
            m = compiled.search(normalized_text)
            if m is not None:
                snippet = m.group(0).strip()
                or_matched.append(snippet if snippet else f"/{raw_pattern}/")

        if not or_matched:
            return None

        # Preserve order while deduplicating matched labels
        combined = list(dict.fromkeys([*matched, *or_matched]))
        return combined


@dataclass(frozen=True, slots=True)
class RuleMatch:
    """Result of a rule matching a message."""

    rule: CompiledRule
    matched_terms: list[str]


class RuleEngine:
    """Immutable, pre-indexed rule engine designed for atomic hot-reload swaps."""

    def __init__(self, rules: Iterable[RuleConfig]) -> None:
        rule_list = list(rules)
        self.total_rule_count: int = len(rule_list)

        compiled_active: list[CompiledRule] = []
        channel_map: dict[int, list[CompiledRule]] = {}

        for cfg in rule_list:
            if not cfg.enabled:
                continue
            compiled = CompiledRule.from_config(cfg)
            compiled_active.append(compiled)
            for ch_id in cfg.channel_ids:
                channel_map.setdefault(ch_id, []).append(compiled)

        self.active_rules: tuple[CompiledRule, ...] = tuple(compiled_active)
        self.active_rule_count: int = len(self.active_rules)
        self._channel_index: dict[int, tuple[CompiledRule, ...]] = {
            ch_id: tuple(r_list) for ch_id, r_list in channel_map.items()
        }
        self.watched_channel_ids: frozenset[int] = frozenset(self._channel_index.keys())

    def get_candidate_rules(self, channel_id: int, parent_id: int | None = None) -> list[CompiledRule]:
        """O(1) lookup of active rules watching this channel or its parent (threads/forums)."""
        direct = self._channel_index.get(channel_id)
        parent = self._channel_index.get(parent_id) if (parent_id and parent_id != channel_id) else None

        if direct and not parent:
            return list(direct)
        if parent and not direct:
            return list(parent)
        if not direct and not parent:
            return []

        # Deduplicate while preserving rule order when both channel and parent match
        seen: set[int] = set()
        merged: list[CompiledRule] = []
        for rule in (*direct, *parent):  # type: ignore[misc]
            rid = id(rule)
            if rid not in seen:
                seen.add(rid)
                merged.append(rule)
        return merged

    @staticmethod
    def evaluate_rules(
        eligible_rules: Iterable[CompiledRule],
        normalized_text: str,
    ) -> list[RuleMatch]:
        """Evaluate pre-filtered eligible rules against normalized text."""
        matches: list[RuleMatch] = []
        for rule in eligible_rules:
            terms = rule.match(normalized_text)
            if terms:
                matches.append(RuleMatch(rule=rule, matched_terms=terms))
        return matches
