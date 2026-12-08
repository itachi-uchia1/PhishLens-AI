"""Conservative sensitive-data detection and configurable redaction utilities."""

from __future__ import annotations

import re
from collections.abc import Sequence

from app.schemas.sanitization import (
    FindingSeverity,
    SensitiveDataCategory,
    SensitiveDataFinding,
)

# Linear-time patterns designed to avoid catastrophic backtracking.
_EMAIL_RE = re.compile(
    r"\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24})\b"
)
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_PHONE_INTL_OR_FMT_RE = re.compile(
    r"(?<!\w)(?:"
    r"\+\d{1,3}[\s.-](?:\(?\d{2,4}\)?[\s.-]){1,3}\d{3,4}"
    r"|\(\d{3}\)\s*\d{3}[\s.-]\d{4}"
    r"|\d{3}-\d{3}-\d{4}"
    r")(?!\w)"
)
_DATE_LIKE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

_KNOWN_TOKEN_RE = re.compile(
    r"\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{12,128}"
    r"|ghp_[A-Za-z0-9]{20,128}"
    r"|gho_[A-Za-z0-9]{20,128}"
    r"|AIza[0-9A-Za-z_-]{20,128}"
    r"|nvapi-[A-Za-z0-9_-]{16,128}"
    r"|xox[baprs]-[A-Za-z0-9-]{16,128})\b"
)
_BEARER_TOKEN_RE = re.compile(r"\bBearer\s+([A-Za-z0-9._~+/=-]{16,256})\b", re.IGNORECASE)
_KV_TOKEN_RE = re.compile(
    r"\b(api[_-]?key|auth[_-]?key|access[_-]?token|bearer[_-]?token)\s*([:=])\s*"
    r"[\"']?([A-Za-z0-9._~+/=-]{8,128})[\"']?",
    re.IGNORECASE,
)
_KV_AUTH_SECRET_RE = re.compile(
    r"\b(password|passwd|pwd|client_secret|private_key|secret_key)\s*([:=])\s*"
    r"[\"']?([^\s\"'`;,<>]{4,128})[\"']?",
    re.IGNORECASE,
)


def _passes_luhn(digits: str) -> bool:
    """Validate 13-19 digit candidate using the Luhn checksum without treating all ints as cards."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) <= 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for index, ch in enumerate(reverse_digits):
        num = ord(ch) - 48
        if index % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def _mask_email(local: str, domain: str) -> str:
    """Return a non-sensitive email preview preserving only first char and domain."""
    prefix = f"{local[0]}***" if local else "***"
    return f"{prefix}@{domain}"


def _mask_phone(raw_phone: str) -> str:
    """Return a non-sensitive phone preview retaining at most the last 4 digits."""
    digits = "".join(ch for ch in raw_phone if ch.isdigit())
    return f"***-***-{digits[-4:]}" if len(digits) >= 4 else "[REDACTED_PHONE]"


def _process_sensitive_text(
    text: str,
    *,
    apply_redaction: bool,
    password_field_names: Sequence[str] = (),
) -> tuple[str, list[SensitiveDataFinding], dict[str, int]]:
    """Detect sensitive data in text and optionally return a redacted copy."""
    findings: list[SensitiveDataFinding] = []
    counts: dict[str, int] = {}
    working = text

    def _record(
        category: SensitiveDataCategory,
        *,
        location: str,
        severity: FindingSeverity,
        masked_preview: str,
        field_name: str | None = None,
    ) -> None:
        key = category.value
        counts[key] = counts.get(key, 0) + 1
        findings.append(
            SensitiveDataFinding(
                category=category,
                location=location,
                field_name=field_name,
                severity=severity,
                masked_preview=masked_preview,
                match_count=1,
            )
        )

    # Record password form fields observed in HTML DOM without extracting field values.
    for field in password_field_names:
        safe_field = field.strip()[:64] or "unnamed_password_field"
        _record(
            SensitiveDataCategory.PASSWORD_FIELD,
            location="html_form_field",
            field_name=safe_field,
            severity=FindingSeverity.MEDIUM,
            masked_preview=f"[PASSWORD_FIELD:{safe_field}]",
        )

    if working:
        # 1. API keys, provider tokens, Bearer tokens, and explicit key=value API credentials.
        def _replace_known_token(_match: re.Match[str]) -> str:
            _record(
                SensitiveDataCategory.API_KEY_OR_TOKEN,
                location="text",
                severity=FindingSeverity.HIGH,
                masked_preview="[REDACTED_API_KEY]",
            )
            return "[REDACTED_API_KEY]"

        def _replace_bearer(_match: re.Match[str]) -> str:
            _record(
                SensitiveDataCategory.API_KEY_OR_TOKEN,
                location="text",
                severity=FindingSeverity.HIGH,
                masked_preview="[REDACTED_API_KEY]",
            )
            return "Bearer [REDACTED_API_KEY]"

        def _replace_kv_token(match: re.Match[str]) -> str:
            key_name, sep = match.group(1), match.group(2)
            _record(
                SensitiveDataCategory.API_KEY_OR_TOKEN,
                location="text",
                field_name=key_name.lower(),
                severity=FindingSeverity.HIGH,
                masked_preview="[REDACTED_API_KEY]",
            )
            return f"{key_name}{sep}[REDACTED_API_KEY]"

        working = _KV_TOKEN_RE.sub(_replace_kv_token, working)
        working = _BEARER_TOKEN_RE.sub(_replace_bearer, working)
        working = _KNOWN_TOKEN_RE.sub(_replace_known_token, working)

        # 2. Explicit authentication secret assignments (password=..., client_secret=...).
        def _replace_auth_secret(match: re.Match[str]) -> str:
            key_name, sep = match.group(1), match.group(2)
            _record(
                SensitiveDataCategory.AUTH_SECRET,
                location="text",
                field_name=key_name.lower(),
                severity=FindingSeverity.HIGH,
                masked_preview="[REDACTED_AUTH_SECRET]",
            )
            return f"{key_name}{sep}[REDACTED_AUTH_SECRET]"

        working = _KV_AUTH_SECRET_RE.sub(_replace_auth_secret, working)

        # 3. Payment-card-like sequences validated by Luhn checksum.
        def _replace_card(match: re.Match[str]) -> str:
            raw_val = match.group(0)
            digits = "".join(ch for ch in raw_val if ch.isdigit())
            if not _passes_luhn(digits):
                return raw_val
            _record(
                SensitiveDataCategory.PAYMENT_CARD,
                location="text",
                severity=FindingSeverity.HIGH,
                masked_preview=f"****{digits[-4:]}",
            )
            return "[REDACTED_CARD]"

        working = _CARD_CANDIDATE_RE.sub(_replace_card, working)

        # 4. Email addresses.
        def _replace_email(match: re.Match[str]) -> str:
            _record(
                SensitiveDataCategory.EMAIL,
                location="text",
                severity=FindingSeverity.LOW,
                masked_preview=_mask_email(match.group(1), match.group(2)),
            )
            return "[REDACTED_EMAIL]"

        working = _EMAIL_RE.sub(_replace_email, working)

        # 5. Conservative phone numbers.
        def _replace_phone(match: re.Match[str]) -> str:
            raw_val = match.group(0)
            if _DATE_LIKE_RE.match(raw_val.strip()):
                return raw_val
            digits = "".join(ch for ch in raw_val if ch.isdigit())
            if not (10 <= len(digits) <= 15):
                return raw_val
            _record(
                SensitiveDataCategory.PHONE_NUMBER,
                location="text",
                severity=FindingSeverity.LOW,
                masked_preview=_mask_phone(raw_val),
            )
            return "[REDACTED_PHONE]"

        working = _PHONE_INTL_OR_FMT_RE.sub(_replace_phone, working)

    output_text = working if apply_redaction else text
    return output_text, findings, counts


def detect_sensitive_data(
    text: str,
    *,
    password_field_names: Sequence[str] = (),
) -> tuple[list[SensitiveDataFinding], dict[str, int]]:
    """Detect sensitive data without altering input text."""
    _unused, findings, counts = _process_sensitive_text(
        text,
        apply_redaction=False,
        password_field_names=password_field_names,
    )
    return findings, counts


def redact_sensitive_data(
    text: str,
    *,
    password_field_names: Sequence[str] = (),
) -> tuple[str, list[SensitiveDataFinding], dict[str, int]]:
    """Detect and redact sensitive data patterns while returning non-sensitive metadata."""
    return _process_sensitive_text(
        text,
        apply_redaction=True,
        password_field_names=password_field_names,
    )


# What we have coded so far: Added conservative PII detection and redaction in pii_redaction.py.