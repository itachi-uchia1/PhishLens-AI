"""Safe URL and hostname normalization helpers for PhishLens AI backend."""

from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

_ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
_DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}
_MAX_URL_LENGTH = 2048


def _has_control_chars(value: str) -> bool:
    """Return True if value contains ASCII/C1 control characters."""
    return any(ord(ch) < 32 or ord(ch) == 127 or 0x80 <= ord(ch) <= 0x9F for ch in value)


def _normalize_host_label(host: str) -> str:
    """Lowercase, IDNA-encode, and trim trailing dots from a hostname."""
    cleaned = host.strip().lower().rstrip(".")
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError("Hostname must not be empty or contain whitespace.")
    if any(ord(ch) > 127 for ch in cleaned):
        try:
            cleaned = cleaned.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("Hostname contains invalid IDNA characters.") from exc
    return cleaned


def normalize_hostname(raw_url_or_host: str) -> str:
    """Extract and normalize a hostname from a URL or bare host string."""
    if not isinstance(raw_url_or_host, str):
        raise TypeError("raw_url_or_host must be a string.")
    raw = raw_url_or_host.strip()
    if not raw or _has_control_chars(raw):
        raise ValueError("URL or hostname must not be empty or contain control characters.")

    candidate = raw if "://" in raw else f"http://{raw}"
    try:
        parsed = urlsplit(candidate)
    except ValueError as exc:
        raise ValueError("Malformed URL or hostname.") from exc

    host = parsed.hostname
    if not host:
        raise ValueError("Unable to extract hostname.")
    return _normalize_host_label(host)


def normalize_url_for_lookup(raw_url: str) -> str:
    """Normalize an HTTP/HTTPS URL safely while stripping credentials and fragments."""
    if not isinstance(raw_url, str):
        raise TypeError("raw_url must be a string.")
    raw = raw_url.strip()
    if not raw or len(raw) > _MAX_URL_LENGTH or _has_control_chars(raw):
        raise ValueError("URL is empty, too long, or contains disallowed control characters.")

    try:
        parsed = urlsplit(raw)
    except ValueError as exc:
        raise ValueError("Malformed URL.") from exc

    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise ValueError(f"Unsupported URL scheme '{scheme or 'none'}'. Expected http or https.")

    if not parsed.hostname:
        raise ValueError("URL must include a valid hostname.")

    host = _normalize_host_label(parsed.hostname)
    if ":" in host:
        host_netloc = f"[{host}]"
    else:
        host_netloc = host

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("URL contains an invalid port.") from exc

    if port is not None and port != _DEFAULT_PORTS.get(scheme):
        netloc = f"{host_netloc}:{port}"
    else:
        netloc = host_netloc

    path = parsed.path or "/"
    # Drop embedded userinfo and URL fragments before querying external providers.
    return urlunsplit((scheme, netloc, path, parsed.query, ""))


# What we have coded so far: Implemented safe hostname and URL normalization in app/utils/domain.py.
