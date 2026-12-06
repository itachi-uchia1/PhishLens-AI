"""Anti-prompt-injection HTML sanitizer and PII redactor for PhishLens AI.

Strips hidden DOM/CSS prompt-injection vectors and masks sensitive credentials
or government/payment identifiers before forwarding page context to an LLM.
Python 3.11+ compatible.
"""

from __future__ import annotations

import re
from typing import Any

from bs4 import BeautifulSoup, Comment, Tag

_DISPLAY_NONE_RE = re.compile(r"display\s*:\s*none\b", re.IGNORECASE)
_VISIBILITY_HIDDEN_RE = re.compile(r"visibility\s*:\s*hidden\b", re.IGNORECASE)
_OPACITY_ZERO_RE = re.compile(
    r"opacity\s*:\s*0+(?:\.0+)?(?:\s*!important)?\s*(?:;|$)",
    re.IGNORECASE,
)
_FONT_SIZE_ZERO_RE = re.compile(
    r"font-size\s*:\s*0+(?:\.0+)?(?:px|pt|em|rem|%)?(?:\s*!important)?\s*(?:;|$)",
    re.IGNORECASE,
)
_TEXT_INDENT_RE = re.compile(
    r"text-indent\s*:\s*(-?\d+(?:\.\d+)?)(?:px|pt|em|rem|%)?",
    re.IGNORECASE,
)

# Compiled PII & secret redaction patterns (order avoids 16-digit vs 12-digit overlap).
_BEARER_TOKEN_RE = re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_SECRET_KV_RE = re.compile(
    r"(\b(?:password|passwd|pwd|pass|secret|api[_-]?key|access[_-]?token|auth[_-]?token|token)"
    r"\s*[:=]\s*)(?:\"[^\"\n]+\"|'[^'\n]+'|[^\s'\",;&]+)",
    re.IGNORECASE,
)
_PREFIXED_TOKEN_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z\-_]{20,})\b"
)
_OTP_AFTER_LABEL_RE = re.compile(
    r"(\b(?:otp|verification\s+code|verify\s+code|passcode|one[- ]time\s+password|pin)"
    r"\b[^0-9\n]{0,20}?)(\b\d{6}\b)",
    re.IGNORECASE,
)
_OTP_BEFORE_LABEL_RE = re.compile(
    r"(\b\d{6}\b)([^0-9\n]{0,20}?\b(?:is\s+your\s+)?(?:otp|verification\s+code|passcode|pin)\b)",
    re.IGNORECASE,
)
_CARD_16_RE = re.compile(r"(?<!\d)\d{4}(?:[\s-]?\d{4}){3}(?!\d)")
_GOV_ID_12_RE = re.compile(r"(?<!\d)\d{4}[\s-]?\d{4}[\s-]?\d{4}(?!\d)")
_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
_WHITESPACE_RE = re.compile(r"\s+")


def _is_hidden_style(style_value: str) -> bool:
    """Return True if inline CSS contains common hidden-text prompt-injection patterns."""
    if not style_value:
        return False
    if (
        _DISPLAY_NONE_RE.search(style_value)
        or _VISIBILITY_HIDDEN_RE.search(style_value)
        or _OPACITY_ZERO_RE.search(style_value)
        or _FONT_SIZE_ZERO_RE.search(style_value)
    ):
        return True
    for match in _TEXT_INDENT_RE.finditer(style_value):
        try:
            if float(match.group(1)) <= -50.0:
                return True
        except ValueError:
            continue
    return False


def _strip_hidden_text_with_flag(html_text: str) -> tuple[str, bool]:
    """Strip hidden HTML/CSS elements and return (normalized_text, hidden_removed)."""
    if not isinstance(html_text, str) or not html_text.strip():
        return "", False

    soup = BeautifulSoup(html_text, "html.parser")
    hidden_removed = False

    for comment in list(soup.find_all(string=lambda node: isinstance(node, Comment))):
        comment.extract()
        hidden_removed = True

    tags_to_remove: list[Tag] = []
    for tag in soup.find_all(True):
        if not isinstance(tag, Tag) or tag.attrs is None:
            continue
        tag_name = tag.name.lower() if isinstance(tag.name, str) else ""
        if tag_name in {"script", "style"}:
            tags_to_remove.append(tag)
            continue
        if tag.has_attr("hidden"):
            tags_to_remove.append(tag)
            continue
        aria_hidden = tag.get("aria-hidden")
        if isinstance(aria_hidden, str) and aria_hidden.strip().lower() == "true":
            tags_to_remove.append(tag)
            continue
        style_attr = tag.get("style")
        if isinstance(style_attr, str) and _is_hidden_style(style_attr):
            tags_to_remove.append(tag)

    for tag in tags_to_remove:
        if tag.attrs is not None:
            tag.decompose()
            hidden_removed = True

    raw_visible = str(soup.get_text(separator=" "))
    normalized = _WHITESPACE_RE.sub(" ", raw_visible).strip()
    return normalized, hidden_removed


def strip_hidden_text(html_text: str) -> str:
    """Remove scripts, styles, comments, and CSS/attribute-hidden elements from HTML."""
    clean_text, _ = _strip_hidden_text_with_flag(html_text)
    return clean_text


def mask_pii(text: str) -> tuple[str, int]:
    """Redact passwords, tokens, OTPs, PANs, 12-digit IDs, and 16-digit cards."""
    if not isinstance(text, str) or not text:
        return "", 0

    redactions = 0
    working = text

    working, n = _BEARER_TOKEN_RE.subn("Bearer [REDACTED_SECRET]", working)
    redactions += n

    working, n = _SECRET_KV_RE.subn(r"\1[REDACTED_SECRET]", working)
    redactions += n

    working, n = _PREFIXED_TOKEN_RE.subn("[REDACTED_SECRET]", working)
    redactions += n

    working, n = _OTP_AFTER_LABEL_RE.subn(r"\1[REDACTED_OTP]", working)
    redactions += n

    working, n = _OTP_BEFORE_LABEL_RE.subn(r"[REDACTED_OTP]\2", working)
    redactions += n

    working, n = _CARD_16_RE.subn("[REDACTED_CARD]", working)
    redactions += n

    working, n = _GOV_ID_12_RE.subn("[REDACTED_GOV_ID]", working)
    redactions += n

    working, n = _PAN_RE.subn("[REDACTED_PAN]", working)
    redactions += n

    return working, int(redactions)


def sanitize_for_llm(
    url: str,
    dom_text: str,
    form_actions: list[str] | None = None,
    qr_data: dict[str, Any] | None = None,
    max_chars: int = 1000,
) -> dict[str, Any]:
    """Sanitize page text and form actions for safe Stage 2 LLM inspection."""
    safe_url = url.strip() if isinstance(url, str) else ""
    stripped_text, hidden_removed = _strip_hidden_text_with_flag(dom_text)
    clean_text, redaction_count = mask_pii(stripped_text)

    char_limit = max(0, int(max_chars))
    clean_text = clean_text[:char_limit]

    cleaned_actions: list[str] = []
    if isinstance(form_actions, list):
        for action in form_actions:
            if not isinstance(action, str):
                continue
            trimmed = _WHITESPACE_RE.sub(" ", action).strip()
            if not trimmed:
                continue
            redacted_action, action_redactions = mask_pii(trimmed)
            redaction_count += action_redactions
            cleaned_actions.append(redacted_action[:500])

    return {
        "url": safe_url,
        "dom_text": clean_text,
        "form_actions": cleaned_actions,
        "qr_data": qr_data,
        "redaction_count": int(redaction_count),
        "hidden_text_removed": bool(hidden_removed),
    }


# Coded so far: Implemented HTML/CSS hidden prompt-injection stripping, compiled regex PII redaction, and sanitize_for_llm contract.
