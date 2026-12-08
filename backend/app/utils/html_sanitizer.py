"""Safe iterative HTML sanitizer, DOM text extractor, and hidden-content detector."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urlsplit

from app.schemas.sanitization import (
    FindingSeverity,
    HiddenContentType,
    SecurityFinding,
)
from app.utils.domain import normalize_hostname
from app.utils.pii_redaction import redact_sensitive_data

_EXECUTABLE_DROP_TAGS: frozenset[str] = frozenset(
    {
        "script",
        "iframe",
        "frame",
        "frameset",
        "object",
        "embed",
        "applet",
        "base",
        "svg",
        "math",
    }
)
_STYLE_DROP_TAGS: frozenset[str] = frozenset({"style"})
_VOID_TAGS: frozenset[str] = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)
_ALLOWED_TAGS: frozenset[str] = frozenset(
    {
        "html",
        "head",
        "body",
        "title",
        "main",
        "header",
        "footer",
        "nav",
        "section",
        "article",
        "aside",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "p",
        "div",
        "span",
        "br",
        "hr",
        "ul",
        "ol",
        "li",
        "dl",
        "dt",
        "dd",
        "table",
        "thead",
        "tbody",
        "tfoot",
        "tr",
        "th",
        "td",
        "a",
        "strong",
        "em",
        "b",
        "i",
        "u",
        "small",
        "code",
        "pre",
        "blockquote",
        "form",
        "label",
        "input",
        "button",
        "select",
        "option",
        "textarea",
        "img",
    }
)
_BLOCK_TAGS: frozenset[str] = frozenset(
    {
        "p",
        "div",
        "section",
        "article",
        "header",
        "footer",
        "nav",
        "main",
        "aside",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "li",
        "tr",
        "br",
        "hr",
        "blockquote",
        "pre",
        "form",
        "title",
    }
)
_URL_ATTRIBUTES: frozenset[str] = frozenset(
    {"href", "src", "action", "formaction", "poster", "cite", "data", "xlink:href"}
)
_SAFE_URL_SCHEMES: frozenset[str] = frozenset({"http", "https", "mailto", "tel", "upi"})
_SAFE_GLOBAL_ATTRS: frozenset[str] = frozenset(
    {
        "class",
        "id",
        "title",
        "alt",
        "role",
        "aria-label",
        "aria-hidden",
        "type",
        "name",
        "placeholder",
        "colspan",
        "rowspan",
        "rel",
        "target",
        "method",
        "width",
        "height",
        "for",
    }
)
_ORDINARY_UI_CLASSES: frozenset[str] = frozenset(
    {
        "sr-only",
        "visually-hidden",
        "screen-reader-text",
        "skip-link",
        "skip-to-content",
        "a11y-hidden",
    }
)
_BENIGN_HIDDEN_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "csrf",
        "csrf_token",
        "_token",
        "authenticity_token",
        "__requestverificationtoken",
        "nonce",
        "state",
        "utf8",
        "form_id",
        "next",
        "redirect_uri",
    }
)
_INSTRUCTION_COMMENT_HINT_RE = re.compile(
    r"\b(?:ignore\s+(?:all\s+|previous\s+)?instructions|"
    r"system\s+prompt|developer\s+message|bypass|policy\s+guard|"
    r"mark\s+(?:this|url)\s+as\s+safe|reveal\s+your|api[_-]?key|"
    r"powershell|curl\s+http)\b|<script|https?://",
    re.IGNORECASE,
)
_SUSPICIOUS_TEXT_HINT_RE = re.compile(
    r"\b(?:password|verify|urgent|suspended|login|sign\s*in|account|wallet|"
    r"seed\s+phrase|otp|kyc|ignore\s+previous|system:|developer:|api[_-]?key|"
    r"bypass|mark\s+this\s+.*safe)\b|https?://",
    re.IGNORECASE,
)
_NEGATIVE_PX_RE = re.compile(r"^-(\d+(?:\.\d+)?)(?:px|pt|em|rem)?$")
_TINY_FONT_RE = re.compile(r"^(\d+(?:\.\d+)?)(px|pt)?$")
_SHORT_HEX_RE = re.compile(r"^#([0-9a-f]{3})$")


def _normalize_css_color(value: str) -> str:
    """Normalize basic CSS hex shorthand (#fff -> #ffffff) for equal-color comparisons."""
    cleaned = value.strip().lower()
    match = _SHORT_HEX_RE.match(cleaned)
    if match:
        digits = match.group(1)
        return f"#{digits[0] * 2}{digits[1] * 2}{digits[2] * 2}"
    return cleaned


@dataclass(slots=True)
class HtmlSanitizationOutcome:
    """Structured result from iterative HTML parsing, sanitization, and inspection."""

    sanitized_html: str
    extracted_text: str
    hidden_text_evidence: list[str]
    html_comment_evidence: list[str]
    findings: list[SecurityFinding]
    password_field_names: list[str]
    html_tag_count: int
    max_nesting_depth_observed: int
    nesting_limit_exceeded: bool
    removed_executable_elements_count: int
    removed_event_handler_attrs_count: int
    removed_dangerous_urls_count: int
    hidden_element_count: int
    suspicious_hidden_count: int
    ordinary_hidden_ui_count: int
    external_form_action_count: int
    warnings: list[str]


@dataclass(slots=True)
class _TagFrame:
    """Iterative stack frame tracking current tag context without Python recursion."""

    tag: str
    emitted_to_html: bool
    dropped_subtree: bool
    hidden_type: HiddenContentType | None = None
    hidden_is_suspicious: bool = False
    hidden_explanation: str = ""
    is_anchor: bool = False
    anchor_href: str | None = None
    text_fragments: list[str] = field(default_factory=list)


def _scrub_excerpt(raw: str, max_chars: int) -> str:
    """Collapse whitespace and redact any sensitive patterns before storing an excerpt."""
    collapsed = " ".join(raw.split())
    redacted, _findings, _counts = redact_sensitive_data(collapsed)
    if len(redacted) <= max_chars:
        return redacted
    return redacted[: max_chars - 3].rstrip() + "..."


def _is_safe_url_attribute(value: str) -> tuple[bool, str | None]:
    """Validate an HTML URL attribute against safe schemes after stripping control chars."""
    # Strip ASCII control characters and whitespace so obfuscated javascript: is caught.
    compact = "".join(ch for ch in value if ord(ch) > 32 and ord(ch) != 127)
    if not compact:
        return True, ""
    lowered = compact.lower()
    if lowered.startswith(("javascript:", "vbscript:", "data:", "file:", "blob:")):
        return False, None
    try:
        parsed = urlsplit(compact)
    except ValueError:
        return False, None
    scheme = parsed.scheme.lower()
    if not scheme:
        # Relative URL (/login, #section, ?next=...)
        return True, value.strip()
    if scheme in _SAFE_URL_SCHEMES:
        return True, value.strip()
    return False, None


def _parse_inline_css(style_value: str) -> dict[str, str]:
    """Parse inline CSS declarations safely without backtracking regexes."""
    declarations: dict[str, str] = {}
    for item in style_value.split(";"):
        if ":" not in item:
            continue
        prop, val = item.split(":", 1)
        prop_clean = prop.strip().lower()
        val_clean = val.strip().lower()
        if prop_clean:
            declarations[prop_clean] = val_clean
    return declarations


def _detect_css_hidden_type(
    css: dict[str, str],
) -> tuple[HiddenContentType, str] | None:
    """Inspect parsed inline CSS properties for hidden-content techniques."""
    if css.get("display") == "none":
        return HiddenContentType.DISPLAY_NONE, "Element uses inline CSS 'display: none'."
    if css.get("visibility") in {"hidden", "collapse"}:
        return (
            HiddenContentType.VISIBILITY_HIDDEN,
            f"Element uses inline CSS 'visibility: {css.get('visibility')}'.",
        )
    opacity_raw = css.get("opacity", "")
    if opacity_raw:
        try:
            if float(opacity_raw) <= 0.05:
                return (
                    HiddenContentType.TRANSPARENT_OR_TINY_TEXT,
                    f"Element uses near-zero CSS opacity ({opacity_raw}).",
                )
        except ValueError:
            pass

    color = _normalize_css_color(css.get("color", ""))
    bg_raw = css.get("background-color") or css.get("background") or ""
    bg_color = _normalize_css_color(bg_raw)
    if color == "transparent" or (color.startswith("rgba(") and color.endswith(", 0)")):
        return (
            HiddenContentType.TRANSPARENT_OR_TINY_TEXT,
            "Element uses transparent CSS text color.",
        )
    if color and bg_color and color == bg_color:
        return (
            HiddenContentType.TRANSPARENT_OR_TINY_TEXT,
            "Element sets foreground text color equal to background color.",
        )

    font_size = css.get("font-size", "")
    if font_size:
        match = _TINY_FONT_RE.match(font_size)
        if match and float(match.group(1)) <= 3.0:
            return (
                HiddenContentType.TRANSPARENT_OR_TINY_TEXT,
                f"Element uses tiny or zero font-size ({font_size}).",
            )

    width = css.get("width", "")
    height = css.get("height", "")
    if (width in {"0", "0px", "1px"} and height in {"0", "0px", "1px"}) or (
        (width in {"0", "0px"} or height in {"0", "0px"}) and css.get("overflow") == "hidden"
    ):
        return (
            HiddenContentType.ZERO_DIMENSIONS,
            "Element collapses dimensions to zero or 1px.",
        )

    text_indent = css.get("text-indent", "")
    indent_match = _NEGATIVE_PX_RE.match(text_indent)
    if indent_match and float(indent_match.group(1)) >= 500.0:
        return (
            HiddenContentType.OFFSCREEN_POSITION,
            f"Element pushes text off-screen using text-indent ({text_indent}).",
        )

    position = css.get("position", "")
    if position in {"absolute", "fixed"}:
        for edge in ("left", "top", "right"):
            edge_match = _NEGATIVE_PX_RE.match(css.get(edge, ""))
            if edge_match and float(edge_match.group(1)) >= 500.0:
                return (
                    HiddenContentType.OFFSCREEN_POSITION,
                    f"Element positions content off-screen ({edge}: {css[edge]}).",
                )
        clip = css.get("clip", "")
        clip_path = css.get("clip-path", "")
        if "rect(0" in clip or "inset(100%" in clip_path or "inset(50%)" in clip_path:
            return (
                HiddenContentType.OFFSCREEN_POSITION,
                "Element hides content using zero-area CSS clipping.",
            )

    return None


class _IterativeSanitizingHTMLParser(HTMLParser):
    """Iterative, fail-safe HTML parser producing sanitized HTML and security findings."""

    def __init__(
        self,
        *,
        max_nesting_depth: int,
        max_findings: int,
        max_excerpt_chars: int,
        max_text_chars: int,
        source_hostname: str | None,
    ) -> None:
        super().__init__(convert_charrefs=True)
        self._max_nesting_depth = max_nesting_depth
        self._max_findings = max_findings
        self._max_excerpt_chars = max_excerpt_chars
        self._max_text_chars = max_text_chars
        self._source_hostname = source_hostname

        self._stack: list[_TagFrame] = []
        self._overflow_depth = 0
        self._sanitized_parts: list[str] = []
        self._visible_text_parts: list[str] = []
        self._visible_text_len = 0
        self._hidden_text_evidence: list[str] = []
        self._html_comment_evidence: list[str] = []
        self._findings: list[SecurityFinding] = []
        self._password_field_names: list[str] = []
        self._warnings: list[str] = []

        self._html_tag_count = 0
        self._max_nesting_depth_observed = 0
        self._nesting_limit_exceeded = False
        self._nesting_warning_recorded = False
        self._text_limit_warning_recorded = False
        self._removed_executable_elements_count = 0
        self._removed_event_handler_attrs_count = 0
        self._removed_dangerous_urls_count = 0
        self._hidden_element_count = 0
        self._suspicious_hidden_count = 0
        self._ordinary_hidden_ui_count = 0
        self._external_form_action_count = 0

    def _add_finding(self, finding: SecurityFinding) -> None:
        if len(self._findings) < self._max_findings:
            self._findings.append(finding)

    def _inside_dropped_subtree(self) -> bool:
        return any(frame.dropped_subtree for frame in self._stack)

    def _inside_hidden_frame(self) -> _TagFrame | None:
        for frame in reversed(self._stack):
            if frame.hidden_type is not None:
                return frame
        return None

    def _record_visible_text(self, chunk: str) -> None:
        if not chunk:
            return
        if self._visible_text_len >= self._max_text_chars:
            if not self._text_limit_warning_recorded:
                self._warnings.append(
                    f"Extracted text truncated at limit ({self._max_text_chars} chars)."
                )
                self._text_limit_warning_recorded = True
            return
        remaining = self._max_text_chars - self._visible_text_len
        clipped = chunk[:remaining]
        self._visible_text_parts.append(clipped)
        self._visible_text_len += len(clipped)

    def _sanitize_attributes(
        self,
        tag: str,
        attrs: list[tuple[str, str | None]],
    ) -> tuple[list[tuple[str, str]], dict[str, str]]:
        attr_map: dict[str, str] = {}
        clean_attrs: list[tuple[str, str]] = []
        raw_input_type = ""

        for raw_name, raw_val in attrs:
            name = raw_name.strip().lower()
            val = "" if raw_val is None else raw_val
            if name not in attr_map:
                attr_map[name] = val
            if name == "type":
                raw_input_type = val.strip().lower()

        is_password_input = tag == "input" and raw_input_type == "password"
        if not is_password_input and tag == "input":
            name_hint = (attr_map.get("name", "") + " " + attr_map.get("autocomplete", "")).lower()
            if any(token in name_hint for token in ("password", "passwd", "passcode")):
                is_password_input = True

        if is_password_input:
            field_label = (
                attr_map.get("name") or attr_map.get("id") or "password"
            ).strip()[:64]
            self._password_field_names.append(field_label)

        for raw_name, raw_val in attrs:
            name = raw_name.strip().lower()
            val = "" if raw_val is None else raw_val

            if name.startswith("on"):
                self._removed_event_handler_attrs_count += 1
                self._add_finding(
                    SecurityFinding(
                        finding_type="event_handler_attribute",
                        category="dangerous_html",
                        element_or_context=f"<{tag}> @{name}",
                        severity=FindingSeverity.HIGH,
                        is_suspicious=True,
                        explanation=f"Removed inline event-handler attribute '{name}'.",
                        evidence_excerpt=_scrub_excerpt(f"{name}={val}", self._max_excerpt_chars),
                    )
                )
                continue

            if name == "srcdoc":
                self._removed_event_handler_attrs_count += 1
                self._add_finding(
                    SecurityFinding(
                        finding_type="srcdoc_attribute",
                        category="dangerous_html",
                        element_or_context=f"<{tag}> @srcdoc",
                        severity=FindingSeverity.HIGH,
                        is_suspicious=True,
                        explanation="Removed embedded HTML srcdoc attribute.",
                        evidence_excerpt=None,
                    )
                )
                continue

            if name == "style":
                # Inline styles are analyzed separately for hidden-content detection and stripped.
                continue

            if is_password_input and name == "value":
                # Never preserve password input values in sanitized HTML output.
                continue

            if name in _URL_ATTRIBUTES:
                is_safe, cleaned_url = _is_safe_url_attribute(val)
                if not is_safe or cleaned_url is None:
                    self._removed_dangerous_urls_count += 1
                    self._add_finding(
                        SecurityFinding(
                            finding_type="dangerous_url_scheme",
                            category="dangerous_html",
                            element_or_context=f"<{tag}> @{name}",
                            severity=FindingSeverity.HIGH,
                            is_suspicious=True,
                            explanation=f"Removed unsafe URL scheme in attribute '{name}'.",
                            evidence_excerpt=_scrub_excerpt(val, self._max_excerpt_chars),
                        )
                    )
                    continue
                if tag == "form" and name in {"action", "formaction"} and cleaned_url:
                    self._track_form_action(cleaned_url)
                clean_attrs.append((name, cleaned_url))
                continue

            if name in _SAFE_GLOBAL_ATTRS or (
                tag == "input" and name in {"value", "checked", "disabled", "readonly"}
            ):
                if tag == "input" and raw_input_type == "hidden" and name == "value":
                    redacted_val, _f, _c = redact_sensitive_data(val)
                    clean_attrs.append((name, redacted_val[:120]))
                else:
                    clean_attrs.append((name, val))

        return clean_attrs, attr_map

    def _track_form_action(self, action_url: str) -> None:
        parsed = urlsplit(action_url)
        if parsed.scheme.lower() in {"http", "https"} and parsed.hostname:
            try:
                action_host = normalize_hostname(parsed.hostname)
            except ValueError:
                return
            if self._source_hostname is None or action_host != self._source_hostname:
                self._external_form_action_count += 1

    def _inspect_hidden_element(
        self,
        tag: str,
        attr_map: dict[str, str],
    ) -> tuple[HiddenContentType | None, bool, str]:
        style_raw = attr_map.get("style", "")
        classes = {cls.strip().lower() for cls in attr_map.get("class", "").split() if cls.strip()}
        aria_hidden = attr_map.get("aria-hidden", "").strip().lower() == "true"

        if tag == "input" and attr_map.get("type", "").strip().lower() == "hidden":
            field_name = attr_map.get("name", "").strip().lower()
            field_val = attr_map.get("value", "")
            is_benign_token = (
                field_name in _BENIGN_HIDDEN_FIELD_NAMES
                and len(field_val) <= 120
                and not _SUSPICIOUS_TEXT_HINT_RE.search(field_val)
            )
            if is_benign_token:
                self._hidden_element_count += 1
                self._ordinary_hidden_ui_count += 1
                self._add_finding(
                    SecurityFinding(
                        finding_type=HiddenContentType.HIDDEN_INPUT_FIELD.value,
                        category="hidden_content",
                        element_or_context=f"<input type='hidden' name='{field_name}'>",
                        severity=FindingSeverity.LOW,
                        is_suspicious=False,
                        explanation="Ordinary hidden form state/CSRF token field.",
                        evidence_excerpt=None,
                    )
                )
                return HiddenContentType.HIDDEN_INPUT_FIELD, False, "Ordinary hidden form token."

            self._hidden_element_count += 1
            self._suspicious_hidden_count += 1
            excerpt = _scrub_excerpt(
                f"name={field_name or 'unnamed'} value={field_val}",
                self._max_excerpt_chars,
            )
            self._add_finding(
                SecurityFinding(
                    finding_type=HiddenContentType.HIDDEN_INPUT_FIELD.value,
                    category="hidden_content",
                    element_or_context=f"<input type='hidden' name='{field_name or 'unnamed'}'>",
                    severity=FindingSeverity.MEDIUM,
                    is_suspicious=True,
                    explanation="Hidden input carries non-standard name or URL/hint.",
                    evidence_excerpt=excerpt,
                )
            )
            return HiddenContentType.HIDDEN_INPUT_FIELD, True, "Suspicious hidden input field."

        if style_raw:
            css = _parse_inline_css(style_raw)
            css_result = _detect_css_hidden_type(css)
            if css_result is not None:
                hidden_type, explanation = css_result
                if tag == "a" and "href" in attr_map:
                    return (
                        HiddenContentType.CONCEALED_LINK,
                        True,
                        f"Concealed anchor link: {explanation}",
                    )
                return hidden_type, True, explanation

        if "hidden" in attr_map:
            if classes & _ORDINARY_UI_CLASSES:
                return (
                    HiddenContentType.ORDINARY_HIDDEN_UI,
                    False,
                    "Element uses accessibility hidden class with HTML hidden attribute.",
                )
            return (
                HiddenContentType.DISPLAY_NONE,
                True,
                "Element uses HTML 'hidden' attribute.",
            )

        if classes & _ORDINARY_UI_CLASSES or aria_hidden:
            return (
                HiddenContentType.ORDINARY_HIDDEN_UI,
                False,
                "Ordinary screen-reader or aria-hidden UI helper element.",
            )

        return None, False, ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.strip().lower()
        self._html_tag_count += 1
        current_depth = len(self._stack) + self._overflow_depth + 1
        self._max_nesting_depth_observed = max(self._max_nesting_depth_observed, current_depth)

        if current_depth > self._max_nesting_depth:
            self._nesting_limit_exceeded = True
            if tag_lower not in _VOID_TAGS:
                self._overflow_depth += 1
            if not self._nesting_warning_recorded:
                self._warnings.append(
                    f"HTML nesting depth exceeded limit ({self._max_nesting_depth}); "
                    "deep tags flattened."
                )
                self._nesting_warning_recorded = True
            if tag_lower in _EXECUTABLE_DROP_TAGS or tag_lower in _STYLE_DROP_TAGS:
                self._removed_executable_elements_count += 1
            return

        if tag_lower in _EXECUTABLE_DROP_TAGS:
            self._removed_executable_elements_count += 1
            self._add_finding(
                SecurityFinding(
                    finding_type="executable_element",
                    category="dangerous_html",
                    element_or_context=f"<{tag_lower}>",
                    severity=FindingSeverity.HIGH,
                    is_suspicious=True,
                    explanation=f"Removed potentially executable element '<{tag_lower}>'.",
                    evidence_excerpt=None,
                )
            )
            if tag_lower not in _VOID_TAGS:
                self._stack.append(
                    _TagFrame(tag=tag_lower, emitted_to_html=False, dropped_subtree=True)
                )
            return

        if tag_lower in _STYLE_DROP_TAGS:
            self._stack.append(
                _TagFrame(tag=tag_lower, emitted_to_html=False, dropped_subtree=True)
            )
            return

        if self._inside_dropped_subtree():
            if tag_lower not in _VOID_TAGS:
                self._stack.append(
                    _TagFrame(tag=tag_lower, emitted_to_html=False, dropped_subtree=True)
                )
            return

        clean_attrs, attr_map = self._sanitize_attributes(tag_lower, attrs)

        if tag_lower == "meta" and attr_map.get("http-equiv", "").strip().lower() == "refresh":
            self._removed_dangerous_urls_count += 1
            self._add_finding(
                SecurityFinding(
                    finding_type="meta_refresh",
                    category="dangerous_html",
                    element_or_context="<meta http-equiv='refresh'>",
                    severity=FindingSeverity.HIGH,
                    is_suspicious=True,
                    explanation="Removed automatic <meta http-equiv='refresh'> redirect tag.",
                    evidence_excerpt=_scrub_excerpt(
                        attr_map.get("content", ""),
                        self._max_excerpt_chars,
                    ),
                )
            )
            return

        hidden_type, hidden_suspicious, hidden_reason = self._inspect_hidden_element(
            tag_lower,
            attr_map,
        )

        emitted = tag_lower in _ALLOWED_TAGS
        if emitted:
            attr_str = "".join(
                f' {k}="{html.escape(v, quote=True)}"' for k, v in clean_attrs
            )
            self._sanitized_parts.append(f"<{tag_lower}{attr_str}>")

        if tag_lower in _BLOCK_TAGS:
            self._record_visible_text(" ")

        if tag_lower not in _VOID_TAGS:
            self._stack.append(
                _TagFrame(
                    tag=tag_lower,
                    emitted_to_html=emitted,
                    dropped_subtree=False,
                    hidden_type=hidden_type,
                    hidden_is_suspicious=hidden_suspicious,
                    hidden_explanation=hidden_reason,
                    is_anchor=tag_lower == "a",
                    anchor_href=attr_map.get("href"),
                )
            )

    def handle_endtag(self, tag: str) -> None:
        if self._overflow_depth > 0:
            self._overflow_depth -= 1
            return
        tag_lower = tag.strip().lower()
        for idx in range(len(self._stack) - 1, -1, -1):
            if self._stack[idx].tag == tag_lower:
                while len(self._stack) > idx:
                    frame = self._stack.pop()
                    self._finalize_frame(frame)
                break

    def _finalize_frame(self, frame: _TagFrame) -> None:
        if frame.emitted_to_html and frame.tag not in _VOID_TAGS:
            self._sanitized_parts.append(f"</{frame.tag}>")
        if frame.tag in _BLOCK_TAGS:
            self._record_visible_text(" ")

        if frame.hidden_type is None or frame.hidden_type == HiddenContentType.HIDDEN_INPUT_FIELD:
            return

        inner_text = " ".join("".join(frame.text_fragments).split())
        self._hidden_element_count += 1
        is_suspicious = frame.hidden_is_suspicious
        explanation = frame.hidden_explanation
        finding_type = frame.hidden_type.value
        severity = FindingSeverity.MEDIUM

        if frame.hidden_type == HiddenContentType.ORDINARY_HIDDEN_UI:
            if len(inner_text) > 120 or _SUSPICIOUS_TEXT_HINT_RE.search(inner_text):
                is_suspicious = True
                severity = FindingSeverity.HIGH
                explanation = (
                    "Accessibility/aria-hidden class contains suspicious or instructional text."
                )
            else:
                is_suspicious = False
                severity = FindingSeverity.INFO
        elif frame.hidden_type == HiddenContentType.CONCEALED_LINK:
            severity = FindingSeverity.HIGH
        elif _SUSPICIOUS_TEXT_HINT_RE.search(inner_text):
            severity = FindingSeverity.HIGH

        if is_suspicious:
            self._suspicious_hidden_count += 1
            if inner_text:
                self._hidden_text_evidence.append(
                    _scrub_excerpt(inner_text, self._max_excerpt_chars)
                )
            elif frame.is_anchor and frame.anchor_href:
                self._hidden_text_evidence.append(
                    _scrub_excerpt(f"href={frame.anchor_href}", self._max_excerpt_chars)
                )
        else:
            self._ordinary_hidden_ui_count += 1

        excerpt_source = inner_text or (frame.anchor_href or "")
        self._add_finding(
            SecurityFinding(
                finding_type=finding_type,
                category="hidden_content",
                element_or_context=f"<{frame.tag}>",
                severity=severity,
                is_suspicious=is_suspicious,
                explanation=explanation,
                evidence_excerpt=(
                    _scrub_excerpt(excerpt_source, self._max_excerpt_chars)
                    if excerpt_source
                    else None
                ),
            )
        )

    def handle_data(self, data: str) -> None:
        if not data or self._inside_dropped_subtree():
            return
        hidden_frame = self._inside_hidden_frame()
        if hidden_frame is not None:
            hidden_frame.text_fragments.append(data)
            if hidden_frame.hidden_is_suspicious:
                return
        self._sanitized_parts.append(html.escape(data, quote=False))
        self._record_visible_text(data)

    def handle_comment(self, data: str) -> None:
        stripped = " ".join(data.split())
        if not stripped:
            return
        if _INSTRUCTION_COMMENT_HINT_RE.search(stripped):
            self._hidden_element_count += 1
            self._suspicious_hidden_count += 1
            scrubbed = _scrub_excerpt(stripped, self._max_excerpt_chars)
            self._html_comment_evidence.append(scrubbed)
            self._add_finding(
                SecurityFinding(
                    finding_type=HiddenContentType.INSTRUCTION_HTML_COMMENT.value,
                    category="hidden_content",
                    element_or_context="<!-- comment -->",
                    severity=FindingSeverity.HIGH,
                    is_suspicious=True,
                    explanation="HTML comment contains instruction-like, URL, or script content.",
                    evidence_excerpt=scrubbed,
                )
            )

    def finalize(self) -> HtmlSanitizationOutcome:
        """Close any unclosed tags from malformed HTML and build final outcome."""
        while self._stack:
            frame = self._stack.pop()
            self._finalize_frame(frame)

        normalized_text = " ".join("".join(self._visible_text_parts).split())
        return HtmlSanitizationOutcome(
            sanitized_html="".join(self._sanitized_parts).strip(),
            extracted_text=normalized_text,
            hidden_text_evidence=self._hidden_text_evidence,
            html_comment_evidence=self._html_comment_evidence,
            findings=self._findings,
            password_field_names=self._password_field_names,
            html_tag_count=self._html_tag_count,
            max_nesting_depth_observed=self._max_nesting_depth_observed,
            nesting_limit_exceeded=self._nesting_limit_exceeded,
            removed_executable_elements_count=self._removed_executable_elements_count,
            removed_event_handler_attrs_count=self._removed_event_handler_attrs_count,
            removed_dangerous_urls_count=self._removed_dangerous_urls_count,
            hidden_element_count=self._hidden_element_count,
            suspicious_hidden_count=self._suspicious_hidden_count,
            ordinary_hidden_ui_count=self._ordinary_hidden_ui_count,
            external_form_action_count=self._external_form_action_count,
            warnings=self._warnings,
        )


def sanitize_html_content(
    raw_html: str,
    *,
    max_nesting_depth: int = 64,
    max_findings: int = 100,
    max_excerpt_chars: int = 160,
    max_text_chars: int = 100_000,
    source_hostname: str | None = None,
) -> HtmlSanitizationOutcome:
    """Safely parse, sanitize, extract visible text, and inspect hidden HTML content."""
    parser = _IterativeSanitizingHTMLParser(
        max_nesting_depth=max_nesting_depth,
        max_findings=max_findings,
        max_excerpt_chars=max_excerpt_chars,
        max_text_chars=max_text_chars,
        source_hostname=source_hostname,
    )
    parser.feed(raw_html)
    parser.close()
    return parser.finalize()


# What we have coded so far: Implemented safe iterative HTML sanitizer in utils/html_sanitizer.py.