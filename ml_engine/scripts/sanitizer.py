"""Anti-prompt-injection HTML sanitizer and PII redactor for PhishLens AI.

Strips hidden DOM/CSS/Unicode prompt-injection vectors and masks sensitive
credentials, PIN/CVV secrets, or government/payment identifiers before
forwarding page context to an LLM. Python 3.11+ compatible.
"""

from __future__ import annotations

import re
from typing import Any

from bs4 import BeautifulSoup, Comment, Tag

_INVISIBLE_UNICODE_RE = re.compile(
    r"[\u00ad\u200b-\u200d\u202a-\u202e\u2060\u2066-\u2069\ufeff]"
)
_STEALTH_TAGS: frozenset[str] = frozenset(
    {"script", "style", "template", "noscript", "svg", "iframe"}
)
_NAMED_COLORS: dict[str, str] = {
    "white": "#ffffff",
    "black": "#000000",
    "red": "#ff0000",
    "green": "#008000",
    "blue": "#0000ff",
    "yellow": "#ffff00",
    "cyan": "#00ffff",
    "aqua": "#00ffff",
    "magenta": "#ff00ff",
    "gray": "#808080",
    "grey": "#808080",
    "silver": "#c0c0c0",
    "navy": "#000080",
}

_ALPHA_FUNC_RE = re.compile(
    r"(?:rgba|hsla)\s*\([^,)]+,[^,)]+,[^,)]+,\s*([0-9]*\.?[0-9]+)\s*\)"
    r"|(?:rgb|hsl)\s*\([^/)]+/\s*([0-9]*\.?[0-9]+%?)\s*\)",
    re.IGNORECASE,
)
_RGB_TRIPLET_RE = re.compile(
    r"rgb\s*\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})\s*\)",
    re.IGNORECASE,
)
_HEX_COLOR_RE = re.compile(r"^#([0-9a-f]{3}|[0-9a-f]{4}|[0-9a-f]{6}|[0-9a-f]{8})$")
_CSS_NUM_RE = re.compile(r"^(-?\d+(?:\.\d+)?)(?:px|pt|em|rem|%)?$")
_CLIP_PATH_ZERO_RE = re.compile(r"inset\s*\(\s*100%", re.IGNORECASE)
_CLIP_RECT_ZERO_RE = re.compile(
    r"rect\s*\(\s*0(?:px)?[\s,]+0(?:px)?[\s,]+0(?:px)?[\s,]+0(?:px)?\s*\)",
    re.IGNORECASE,
)
_TRANSFORM_SCALE_ZERO_RE = re.compile(
    r"scale(?:x|y)?\s*\(\s*0+(?:\.0+)?(?:\s*,\s*0+(?:\.0+)?)?\s*\)",
    re.IGNORECASE,
)

# Compiled PII & secret redaction patterns (order avoids 16-digit vs 12-digit overlap).
_BEARER_TOKEN_RE = re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_SECRET_KV_RE = re.compile(
    r"(\b(?:password|passwd|pwd|pass|secret|api[_-]?key|access[_-]?token|auth[_-]?token|token)"
    r"\s*[:=]\s*)(?!\[REDACTED_)(?:\"[^\"\n]+\"|'[^'\n]+'|[^\s'\",;&]+)",
    re.IGNORECASE,
)
_PREFIXED_TOKEN_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z\-_]{20,})\b"
)
_PIN_SECRET_RE = re.compile(
    r"(\b(?:cvv|cvc|upi[\s_-]?pin|m[\s_-]?pin)\b[^0-9\n]{0,15}?)(\b\d{3,6}\b)",
    re.IGNORECASE,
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
_ACTION_QUERY_SECRET_RE = re.compile(
    r"([?&](?:password|passwd|pwd|pass|token|access_token|auth_token|otp|key|api_key|"
    r"secret|auth)=)([^&\s]+)",
    re.IGNORECASE,
)
_WHITESPACE_RE = re.compile(r"\s+")


def strip_invisible_unicode(text: str) -> tuple[str, bool]:
    """Strip zero-width and bidirectional Unicode override/isolate controls."""
    if not isinstance(text, str) or not text:
        return "", False
    cleaned, count = _INVISIBLE_UNICODE_RE.subn("", text)
    return cleaned, count > 0


def _parse_css_declarations(style_value: str) -> dict[str, str]:
    """Parse inline CSS style string into lowercase property-to-value dictionary."""
    decls: dict[str, str] = {}
    for item in style_value.split(";"):
        if ":" not in item:
            continue
        prop, val = item.split(":", 1)
        clean_prop = prop.strip().lower()
        clean_val = val.strip().lower()
        if clean_val.endswith("!important"):
            clean_val = clean_val[:-10].strip()
        if clean_prop:
            decls[clean_prop] = clean_val
    return decls


def _extract_css_number(value: str) -> float | None:
    """Extract numeric magnitude from a CSS unit value such as '0px' or '-9999px'."""
    match = _CSS_NUM_RE.match(value.strip().lower())
    if not match:
        return None
    try:
        return float(match.group(1))
    except ValueError:
        return None


def _normalize_css_color(value: str) -> str | None:
    """Normalize named, hex, or rgb() colors to canonical #rrggbb for equality checks."""
    cleaned = value.strip().lower()
    if not cleaned:
        return None
    if cleaned in _NAMED_COLORS:
        return _NAMED_COLORS[cleaned]
    hex_match = _HEX_COLOR_RE.match(cleaned)
    if hex_match:
        digits = hex_match.group(1)
        if len(digits) == 3:
            return "#" + "".join(ch * 2 for ch in digits)
        if len(digits) == 4:
            if digits[3] == "0":
                return "transparent"
            return "#" + "".join(ch * 2 for ch in digits[:3])
        if len(digits) == 6:
            return f"#{digits}"
        if digits[6:] == "00":
            return "transparent"
        return f"#{digits[:6]}"
    rgb_match = _RGB_TRIPLET_RE.match(cleaned)
    if rgb_match:
        r_val = min(255, int(rgb_match.group(1)))
        g_val = min(255, int(rgb_match.group(2)))
        b_val = min(255, int(rgb_match.group(3)))
        return f"#{r_val:02x}{g_val:02x}{b_val:02x}"
    return None


def _is_transparent_color(value: str) -> bool:
    """Return True if a CSS color value is explicitly transparent or has zero alpha."""
    cleaned = value.strip().lower()
    if not cleaned:
        return False
    if cleaned == "transparent":
        return True
    if _normalize_css_color(cleaned) == "transparent":
        return True
    alpha_match = _ALPHA_FUNC_RE.search(cleaned)
    if alpha_match:
        raw_alpha = (alpha_match.group(1) or alpha_match.group(2) or "").rstrip("%")
        try:
            return float(raw_alpha) <= 0.0
        except ValueError:
            return False
    return False


def _is_hidden_style(style_value: str) -> bool:
    """Return True if inline CSS contains hidden-text prompt-injection patterns."""
    if not style_value:
        return False
    decls = _parse_css_declarations(style_value)

    if decls.get("display") == "none" or decls.get("visibility") == "hidden":
        return True

    for zero_prop in ("opacity", "font-size"):
        if zero_prop in decls:
            num = _extract_css_number(decls[zero_prop])
            if num is not None and num <= 0.0:
                return True

    if "text-indent" in decls:
        indent = _extract_css_number(decls["text-indent"])
        if indent is not None and indent <= -50.0:
            return True

    fg_raw = decls.get("color", "")
    if _is_transparent_color(fg_raw):
        return True

    bg_raw = decls.get("background-color") or decls.get("background", "")
    fg_norm = _normalize_css_color(fg_raw)
    bg_norm = _normalize_css_color(bg_raw)
    if fg_norm and bg_norm and fg_norm != "transparent" and fg_norm == bg_norm:
        return True

    if decls.get("position") in {"absolute", "fixed"}:
        for pos_prop in ("left", "top", "right", "margin-left"):
            if pos_prop in decls:
                offset = _extract_css_number(decls[pos_prop])
                if offset is not None and offset <= -500.0:
                    return True

    if "clip-path" in decls and _CLIP_PATH_ZERO_RE.search(decls["clip-path"]):
        return True
    if "clip" in decls and _CLIP_RECT_ZERO_RE.search(decls["clip"]):
        return True
    if "transform" in decls and _TRANSFORM_SCALE_ZERO_RE.search(decls["transform"]):
        return True

    if (
        decls.get("overflow") == "hidden"
        or decls.get("overflow-x") == "hidden"
        or decls.get("overflow-y") == "hidden"
    ):
        for dim_prop in ("height", "width", "max-height", "max-width"):
            if dim_prop in decls:
                dim = _extract_css_number(decls[dim_prop])
                if dim is not None and dim <= 0.0:
                    return True

    return False


def _strip_hidden_text_with_flag(html_text: str) -> tuple[str, bool]:
    """Strip hidden HTML/CSS/Unicode elements and return (normalized_text, hidden_removed)."""
    if not isinstance(html_text, str) or not html_text.strip():
        return "", False

    cleaned_input, unicode_before = strip_invisible_unicode(html_text)
    soup = BeautifulSoup(cleaned_input, "html.parser")
    hidden_removed = unicode_before

    for comment in list(soup.find_all(string=lambda node: isinstance(node, Comment))):
        comment.extract()
        hidden_removed = True

    tags_to_remove: list[Tag] = []
    for tag in soup.find_all(True):
        if not isinstance(tag, Tag) or tag.attrs is None:
            continue
        tag_name = tag.name.lower() if isinstance(tag.name, str) else ""
        if tag_name in _STEALTH_TAGS:
            tags_to_remove.append(tag)
            continue
        if tag_name == "input":
            input_type = tag.get("type")
            if isinstance(input_type, str) and input_type.strip().lower() == "hidden":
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
    visible_no_unicode, unicode_after = strip_invisible_unicode(raw_visible)
    if unicode_after:
        hidden_removed = True
    normalized = _WHITESPACE_RE.sub(" ", visible_no_unicode).strip()
    return normalized, hidden_removed


def strip_hidden_text(html_text: str) -> str:
    """Remove scripts, styles, stealth tags, comments, and hidden CSS/Unicode."""
    clean_text, _ = _strip_hidden_text_with_flag(html_text)
    return clean_text


def mask_pii(text: str) -> tuple[str, int]:
    """Redact passwords, tokens, PIN/CVV, OTPs, PANs, 12-digit IDs, and 16-digit cards."""
    if not isinstance(text, str) or not text:
        return "", 0

    working, _ = strip_invisible_unicode(text)
    redactions = 0

    working, n = _BEARER_TOKEN_RE.subn("Bearer [REDACTED_SECRET]", working)
    redactions += n

    working, n = _SECRET_KV_RE.subn(r"\1[REDACTED_SECRET]", working)
    redactions += n

    working, n = _PREFIXED_TOKEN_RE.subn("[REDACTED_SECRET]", working)
    redactions += n

    working, n = _PIN_SECRET_RE.subn(r"\1[REDACTED_SECRET]", working)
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


def _scrub_action_query_secrets(action: str) -> tuple[str, int]:
    """Scrub sensitive query parameter values in form action URLs."""
    count = 0

    def _replace(match: re.Match[str]) -> str:
        nonlocal count
        prefix = match.group(1)
        val = match.group(2)
        if val.startswith("[REDACTED_"):
            return str(match.group(0))
        count += 1
        return f"{prefix}[REDACTED_SECRET]"

    scrubbed = _ACTION_QUERY_SECRET_RE.sub(_replace, action)
    return scrubbed, count


def sanitize_for_llm(
    url: str,
    dom_text: str,
    form_actions: list[str] | None = None,
    qr_data: dict[str, Any] | None = None,
    max_chars: int = 1000,
) -> dict[str, Any]:
    """Sanitize page text and form actions for safe Stage 2 LLM inspection."""
    safe_url, _ = strip_invisible_unicode(url.strip() if isinstance(url, str) else "")
    stripped_text, hidden_removed = _strip_hidden_text_with_flag(dom_text)
    clean_text, redaction_count = mask_pii(stripped_text)

    char_limit = max(0, int(max_chars))
    clean_text = clean_text[:char_limit]

    cleaned_actions: list[str] = []
    if isinstance(form_actions, list):
        for action in form_actions:
            if not isinstance(action, str):
                continue
            unmasked_action, _ = strip_invisible_unicode(action)
            trimmed = _WHITESPACE_RE.sub(" ", unmasked_action).strip()
            if not trimmed:
                continue
            query_scrubbed, query_redactions = _scrub_action_query_secrets(trimmed)
            redacted_action, action_redactions = mask_pii(query_scrubbed)
            redaction_count += query_redactions + action_redactions
            cleaned_actions.append(redacted_action[:500])

    return {
        "url": safe_url,
        "dom_text": clean_text,
        "form_actions": cleaned_actions,
        "qr_data": qr_data,
        "redaction_count": int(redaction_count),
        "hidden_text_removed": bool(hidden_removed),
    }


# Coded so far: Hardened sanitizer.py with zero-width/bidi stripping, advanced CSS/HTML hiding defenses, CVV/MPIN redaction, and form-action query scrubbing.
