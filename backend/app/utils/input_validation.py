"""Defensive input validation, size limits, and Unicode normalization helpers."""

from __future__ import annotations

import hashlib
import unicodedata
from dataclasses import dataclass

from app.schemas.sanitization import SanitizerInputType
from app.utils.domain import normalize_hostname, normalize_url_for_lookup

_ALLOWED_TEXT_WHITESPACE: frozenset[int] = frozenset({9, 10, 13})  # \t, \n, \r
_OBFUSCATION_FORMAT_CHARS: frozenset[str] = frozenset(
    {
        "\u200b",  # zero width space
        "\u200c",  # zero width non-joiner
        "\u200d",  # zero width joiner
        "\u2060",  # word joiner
        "\ufeff",  # BOM / zero width no-break space
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)


class InputValidationError(ValueError):
    """Fail-closed validation error carrying a non-sensitive error category."""

    def __init__(self, detail: str, *, category: str = "validation") -> None:
        super().__init__(detail)
        self.category = category
        self.detail = detail


@dataclass(slots=True)
class ValidatedInput:
    """Normalized and resource-checked untrusted input metadata container."""

    text: str
    detection_text: str
    input_type: SanitizerInputType
    input_sha256: str
    byte_length: int
    char_length: int
    normalized_url: str | None
    normalized_hostname: str | None
    warnings: list[str]


def _find_disallowed_control_char(value: str) -> bool:
    """Return True if value contains NUL or non-whitespace C0/C1 control characters."""
    for ch in value:
        code = ord(ch)
        if code in _ALLOWED_TEXT_WHITESPACE:
            continue
        if code < 32 or code == 127 or 0x80 <= code <= 0x9F:
            return True
    return False


def strip_invisible_obfuscation(value: str) -> tuple[str, int]:
    """Strip zero-width and bidirectional override characters used in text obfuscation."""
    removed = 0
    kept: list[str] = []
    for ch in value:
        if ch in _OBFUSCATION_FORMAT_CHARS:
            removed += 1
        else:
            kept.append(ch)
    return "".join(kept), removed


def normalize_for_detection(value: str) -> str:
    """Normalize text via NFKC and strip invisible format characters for safe detection."""
    stripped, _ = strip_invisible_obfuscation(value)
    return unicodedata.normalize("NFKC", stripped)


def validate_untrusted_input(
    raw_input: object,
    *,
    input_type: SanitizerInputType | str = SanitizerInputType.HTML,
    source_url: str | None = None,
    max_input_bytes: int = 524_288,
) -> ValidatedInput:
    """Validate untrusted input type, encoding, byte bounds, control chars, and URLs."""
    try:
        resolved_type = (
            input_type
            if isinstance(input_type, SanitizerInputType)
            else SanitizerInputType(str(input_type).strip().lower())
        )
    except ValueError as exc:
        raise InputValidationError(
            "Unsupported sanitizer input_type. Expected 'html', 'text', or 'url'.",
            category="unsupported_input_type",
        ) from exc

    if not isinstance(raw_input, str):
        raise InputValidationError(
            f"Unsupported input payload type '{type(raw_input).__name__}'; expected str.",
            category="type_error",
        )

    try:
        raw_bytes = raw_input.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise InputValidationError(
            "Input contains invalid or lone surrogate Unicode characters.",
            category="encoding",
        ) from exc

    byte_length = len(raw_bytes)
    if byte_length > max_input_bytes:
        raise InputValidationError(
            f"Input payload size ({byte_length} bytes) exceeds limit ({max_input_bytes} bytes).",
            category="size_limit",
        )

    if not raw_input.strip():
        raise InputValidationError(
            "Input content must not be empty or whitespace-only.",
            category="validation",
        )

    if _find_disallowed_control_char(raw_input):
        raise InputValidationError(
            "Input contains disallowed control characters.",
            category="control_characters",
        )

    warnings: list[str] = []
    cleaned_invisible, removed_invisible_count = strip_invisible_obfuscation(raw_input)
    if removed_invisible_count > 0:
        warnings.append(
            f"Stripped {removed_invisible_count} zero-width or bidirectional control character(s)."
        )

    if not cleaned_invisible.strip():
        raise InputValidationError(
            "Input contained only whitespace or invisible format characters.",
            category="validation",
        )

    normalized_url: str | None = None
    normalized_hostname: str | None = None
    if resolved_type == SanitizerInputType.URL:
        try:
            normalized_url = normalize_url_for_lookup(cleaned_invisible)
            normalized_hostname = normalize_hostname(normalized_url)
        except (TypeError, ValueError) as exc:
            raise InputValidationError(str(exc), category="url_validation") from exc
        working_text = normalized_url
    else:
        working_text = unicodedata.normalize("NFC", raw_input)
        if source_url is not None and source_url.strip():
            try:
                normalized_url = normalize_url_for_lookup(source_url)
                normalized_hostname = normalize_hostname(normalized_url)
            except (TypeError, ValueError) as exc:
                raise InputValidationError(
                    f"Invalid source_url: {exc}",
                    category="url_validation",
                ) from exc

    input_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    detection_text = normalize_for_detection(working_text)

    return ValidatedInput(
        text=working_text,
        detection_text=detection_text,
        input_type=resolved_type,
        input_sha256=input_sha256,
        byte_length=byte_length,
        char_length=len(raw_input),
        normalized_url=normalized_url,
        normalized_hostname=normalized_hostname,
        warnings=warnings,
    )


# What we have coded so far: Implemented bounded input validation in utils/input_validation.py.