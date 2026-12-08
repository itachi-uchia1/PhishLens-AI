"""Google Safe Browsing v5 URL canonicalization, suffix/prefix expressions, and hashing.

Implements Google's official URLs and Hashing specification:
https://developers.google.com/safe-browsing/reference/URLs.and.Hashing
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
from collections.abc import Sequence
from dataclasses import dataclass

from publicsuffixlist import PublicSuffixList

_MAX_UNESCAPE_ITERATIONS = 32
_MAX_HOST_CANDIDATES = 5
_MAX_PATH_CANDIDATES = 6
_MAX_EXPRESSIONS = 30

_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_VALID_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*$")
_PERCENT_HEX_RE = re.compile(rb"%([0-9a-fA-F]{2})")
_NAT64_NETWORK = ipaddress.IPv6Network("64:ff9b::/96")

_PSL = PublicSuffixList(only_icann=False)


@dataclass(frozen=True, slots=True)
class PreparedUrlHashes:
    """Canonical URL, suffix/prefix expressions, full SHA-256 digests, and 4-byte prefixes."""

    canonical_url: str
    expressions: tuple[str, ...]
    full_hashes: frozenset[bytes]
    unique_prefixes: tuple[bytes, ...]
    unique_prefixes_b64: tuple[str, ...]


def _strip_literal_tabs_and_newlines(raw_url: str) -> str:
    """Remove literal tab, CR, and LF characters before percent-unescaping."""
    return raw_url.replace("\t", "").replace("\r", "").replace("\n", "").strip(" ")


def _ensure_scheme(url: str) -> str:
    """Ensure a URL has an explicit scheme before parsing."""
    if _SCHEME_RE.match(url):
        return url
    if url.startswith("//"):
        return f"http:{url}"
    return f"http://{url}"


def _repeated_percent_unescape(raw_bytes: bytes) -> bytes:
    """Repeatedly unescape valid %XX sequences up to a bounded iteration limit."""
    current = raw_bytes
    for _ in range(_MAX_UNESCAPE_ITERATIONS):
        updated = _PERCENT_HEX_RE.sub(
            lambda match: bytes((int(match.group(1), 16),)),
            current,
        )
        if updated == current:
            break
        current = updated
    return current


def _safe_browsing_escape_bytes(data: bytes) -> str:
    """Percent-escape bytes <= 32, >= 127, '#', and '%' using uppercase hex."""
    out: list[str] = []
    for byte in data:
        if byte <= 32 or byte >= 127 or byte in (35, 37):
            out.append(f"%{byte:02X}")
        else:
            out.append(chr(byte))
    return "".join(out)


def _parse_ipv4_component(component: str) -> int | None:
    """Parse one IPv4 decimal, 0-prefixed octal, or 0x-prefixed hex integer component."""
    if not component:
        return None
    if component.startswith(("0x", "0X")):
        digits = component[2:]
        if not digits or not all(ch in "0123456789abcdefABCDEF" for ch in digits):
            return None
        return int(digits, 16)
    if len(component) > 1 and component.startswith("0"):
        if not all(ch in "01234567" for ch in component):
            return None
        return int(component, 8)
    if not component.isdigit():
        return None
    return int(component, 10)


def _try_normalize_ipv4(host: str) -> str | None:
    """Normalize standard or nonstandard 1-4 part IPv4 hostnames to dotted-quad decimal."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None

    values: list[int] = []
    for part in parts:
        parsed = _parse_ipv4_component(part)
        if parsed is None or parsed < 0:
            return None
        values.append(parsed)

    if len(values) == 1:
        total = values[0]
        if total > 0xFFFFFFFF:
            return None
        return str(ipaddress.IPv4Address(total))

    if len(values) == 2:
        a, b = values
        if a > 0xFF or b > 0xFFFFFF:
            return None
        return str(ipaddress.IPv4Address((a << 24) | b))

    if len(values) == 3:
        a, b, c = values
        if a > 0xFF or b > 0xFF or c > 0xFFFF:
            return None
        return str(ipaddress.IPv4Address((a << 24) | (b << 16) | c))

    a, b, c, d = values
    if any(val > 0xFF for val in (a, b, c, d)):
        return None
    return str(ipaddress.IPv4Address((a << 24) | (b << 16) | (c << 8) | d))


def _normalize_ipv6_literal(host_text: str) -> str | None:
    """Normalize bracketed/unbracketed IPv6, IPv4-mapped IPv6, and NAT64 64:ff9b::/96."""
    candidate = host_text
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    elif ":" not in candidate:
        return None

    if "%" in candidate:
        return None

    try:
        addr = ipaddress.IPv6Address(candidate)
    except ValueError:
        return None

    if addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    if addr in _NAT64_NETWORK:
        embedded_ipv4 = ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
        return str(embedded_ipv4)
    return f"[{addr.compressed.lower()}]"


def _normalize_host(raw_host_bytes: bytes) -> str:
    """Normalize IPv6, IDN/Punycode, dots, IPv4 forms, case, and escaping."""
    if not raw_host_bytes:
        raise ValueError("URL hostname cannot be empty.")

    # Check IPv6 literals directly before dot-collapsing non-IP hosts.
    try:
        ascii_candidate = raw_host_bytes.decode("ascii")
    except UnicodeDecodeError:
        ascii_candidate = ""
    if ascii_candidate:
        ipv6_normalized = _normalize_ipv6_literal(ascii_candidate)
        if ipv6_normalized is not None:
            return ipv6_normalized
        if ascii_candidate.startswith("[") or ascii_candidate.endswith("]"):
            raise ValueError("Invalid bracketed IPv6 hostname.")

    # Decode host bytes; convert UTF-8 IDNs to ASCII Punycode before escaping fallback bytes.
    try:
        host_text = raw_host_bytes.decode("utf-8")
    except UnicodeDecodeError:
        escaped_raw = _safe_browsing_escape_bytes(raw_host_bytes).lower()
        return _collapse_and_validate_host(escaped_raw)

    host_text = _collapse_host_dots(host_text)
    if not host_text:
        raise ValueError("URL hostname cannot be empty.")

    if not host_text.isascii():
        try:
            host_text = host_text.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("Invalid IDNA hostname.") from exc

    escaped_host = _safe_browsing_escape_bytes(host_text.encode("ascii"))
    return _collapse_and_validate_host(escaped_host.lower())


def _collapse_host_dots(host: str) -> str:
    """Strip leading/trailing dots and collapse consecutive dots."""
    collapsed = re.sub(r"\.{2,}", ".", host.strip("."))
    return collapsed.strip(".")


def _collapse_and_validate_host(host: str) -> str:
    """Collapse dots, normalize standard/nonstandard IPv4 if applicable, and validate."""
    cleaned = _collapse_host_dots(host)
    if not cleaned:
        raise ValueError("URL hostname cannot be empty.")

    ipv4 = _try_normalize_ipv4(cleaned)
    if ipv4 is not None:
        return ipv4
    return cleaned


def _normalize_path_bytes(raw_path_bytes: bytes) -> bytes:
    """Resolve /./, /../, and // sequences in the URL path without modifying query."""
    if not raw_path_bytes:
        return b"/"

    # Collapse repeated slashes before dot-segment resolution so //../ works consistently.
    collapsed = re.sub(rb"/{2,}", b"/", raw_path_bytes)
    if not collapsed.startswith(b"/"):
        collapsed = b"/" + collapsed

    trailing_slash = collapsed.endswith((b"/", b"/.", b"/.."))
    segments = collapsed.split(b"/")
    resolved: list[bytes] = []

    for segment in segments:
        if segment in (b"", b"."):
            continue
        if segment == b"..":
            if resolved:
                resolved.pop()
            continue
        resolved.append(segment)

    if not resolved:
        return b"/"

    joined = b"/" + b"/".join(resolved)
    if trailing_slash and not joined.endswith(b"/"):
        joined += b"/"
    return joined


def _split_url_components(
    unescaped_bytes: bytes,
) -> tuple[str, bytes, bytes, bool, bytes]:
    """Split unescaped URL bytes into (scheme, raw_host, raw_path, has_query, raw_query)."""
    if b"://" not in unescaped_bytes:
        raise ValueError("URL must include a scheme.")

    scheme_bytes, rest = unescaped_bytes.split(b"://", 1)
    try:
        scheme = scheme_bytes.decode("ascii").lower()
    except UnicodeDecodeError as exc:
        raise ValueError("URL scheme must be ASCII.") from exc

    if not _VALID_SCHEME_RE.match(scheme):
        raise ValueError("Invalid URL scheme.")
    if not rest:
        raise ValueError("URL authority cannot be empty.")

    slash_idx = rest.find(b"/")
    query_idx = rest.find(b"?")
    if slash_idx == -1 and query_idx == -1:
        authority_bytes = rest
        path_tail = b"/"
    else:
        candidates = [idx for idx in (slash_idx, query_idx) if idx != -1]
        sep_idx = min(candidates)
        authority_bytes = rest[:sep_idx]
        path_tail = rest[sep_idx:]
        if path_tail.startswith(b"?"):
            path_tail = b"/" + path_tail

    if not authority_bytes:
        raise ValueError("URL hostname cannot be empty.")

    # Discard userinfo (user:pass@) and optional :port cleanly.
    if b"@" in authority_bytes:
        _, hostport = authority_bytes.rsplit(b"@", 1)
    else:
        hostport = authority_bytes

    if hostport.startswith(b"["):
        close_idx = hostport.find(b"]")
        if close_idx == -1:
            raise ValueError("Unclosed bracketed IPv6 literal.")
        after = hostport[close_idx + 1 :]
        if after:
            if not after.startswith(b":") or (after[1:] and not after[1:].isdigit()):
                raise ValueError("Invalid port after IPv6 hostname.")
        raw_host_bytes = hostport[: close_idx + 1]
    elif b":" in hostport:
        if hostport.count(b":") > 1:
            raw_host_bytes = hostport
        else:
            raw_host_bytes, port_bytes = hostport.split(b":", 1)
            if port_bytes and not port_bytes.isdigit():
                raise ValueError("Invalid URL port.")
    else:
        raw_host_bytes = hostport

    if b"?" in path_tail:
        raw_path_bytes, raw_query_bytes = path_tail.split(b"?", 1)
        has_query = True
    else:
        raw_path_bytes = path_tail
        raw_query_bytes = b""
        has_query = False

    return scheme, raw_host_bytes, raw_path_bytes, has_query, raw_query_bytes


def _parse_canonical_url(canonical_url: str) -> tuple[str, str, bool, str]:
    """Parse an already-canonicalized URL into (host, path, has_query, query)."""
    if "://" not in canonical_url:
        raise ValueError("Canonical URL missing scheme.")
    _, rest = canonical_url.split("://", 1)
    slash_idx = rest.find("/")
    if slash_idx == -1:
        host = rest
        path_and_query = "/"
    else:
        host = rest[:slash_idx]
        path_and_query = rest[slash_idx:]

    if "?" in path_and_query:
        path, query = path_and_query.split("?", 1)
        has_query = True
    else:
        path = path_and_query
        query = ""
        has_query = False
    return host, path, has_query, query


def canonicalize_url(raw_url: str) -> str:
    """Canonicalize a raw URL according to Google Safe Browsing v5 rules."""
    if not isinstance(raw_url, str):
        raise ValueError("URL must be a string.")

    cleaned = _strip_literal_tabs_and_newlines(raw_url)
    if not cleaned:
        raise ValueError("URL cannot be empty.")

    with_scheme = _ensure_scheme(cleaned)
    without_fragment = with_scheme.split("#", 1)[0]

    try:
        raw_bytes = without_fragment.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("URL contains invalid Unicode characters.") from exc

    unescaped_bytes = _repeated_percent_unescape(raw_bytes)
    scheme, raw_host_bytes, raw_path_bytes, has_query, raw_query_bytes = _split_url_components(
        unescaped_bytes
    )

    canonical_host = _normalize_host(raw_host_bytes)
    normalized_path_bytes = _normalize_path_bytes(raw_path_bytes)
    canonical_path = _safe_browsing_escape_bytes(normalized_path_bytes)

    if has_query:
        canonical_query = _safe_browsing_escape_bytes(raw_query_bytes)
        return f"{scheme}://{canonical_host}{canonical_path}?{canonical_query}"
    return f"{scheme}://{canonical_host}{canonical_path}"


def _is_ip_host(host: str) -> bool:
    """Return True when the canonical host is an IPv4 or bracketed IPv6 literal."""
    if host.startswith("[") and host.endswith("]"):
        return True
    try:
        ipaddress.IPv4Address(host)
        return True
    except ValueError:
        return False


def _host_candidates(host: str) -> list[str]:
    """Generate at most 5 host-suffix candidates without stripping down to a public suffix."""
    if _is_ip_host(host):
        return [host]

    labels = host.split(".")
    if len(labels) <= 1:
        return [host]

    private_suffix = _PSL.privatesuffix(host)
    stop_domain = private_suffix if private_suffix else ".".join(labels[-2:])
    stop_labels_count = len(stop_domain.split("."))

    candidates: list[str] = [host]
    suffix_labels = labels[-5:] if len(labels) > 5 else labels
    for start in range(len(suffix_labels)):
        sub_labels = suffix_labels[start:]
        if len(sub_labels) < stop_labels_count:
            break
        candidate = ".".join(sub_labels)
        if candidate not in candidates:
            candidates.append(candidate)
        if len(candidates) >= _MAX_HOST_CANDIDATES:
            break
        if candidate == stop_domain:
            break

    return candidates[:_MAX_HOST_CANDIDATES]


def _path_candidates(path: str, has_query: bool, query: str) -> list[str]:
    """Generate at most 6 canonical path-prefix candidates per Safe Browsing spec."""
    candidates: list[str] = []

    def _add(item: str) -> None:
        if item not in candidates:
            candidates.append(item)

    if has_query:
        _add(f"{path}?{query}")
    _add(path)
    _add("/")

    if path.endswith("/"):
        dir_segments = [seg for seg in path.strip("/").split("/") if seg]
    else:
        parent_part = path.rsplit("/", 1)[0]
        dir_segments = [seg for seg in parent_part.strip("/").split("/") if seg]

    # Walk up to 3 directory components from '/' so '/' + 3 components = at most 4 prefix paths.
    for idx in range(1, min(3, len(dir_segments)) + 1):
        _add("/" + "/".join(dir_segments[:idx]) + "/")

    return candidates[:_MAX_PATH_CANDIDATES]


def generate_suffix_prefix_expressions(canonical_url: str) -> list[str]:
    """Generate up to 30 host-suffix / path-prefix expressions from a canonical URL."""
    host, path, has_query, query = _parse_canonical_url(canonical_url)
    hosts = _host_candidates(host)
    paths = _path_candidates(path, has_query, query)

    expressions: list[str] = []
    for host_candidate in hosts:
        for path_candidate in paths:
            expr = f"{host_candidate}{path_candidate}"
            if expr not in expressions:
                expressions.append(expr)
            if len(expressions) >= _MAX_EXPRESSIONS:
                return expressions
    return expressions


def compute_expression_hashes(expressions: Sequence[str]) -> dict[str, bytes]:
    """Compute 32-byte SHA-256 hashes for each canonical expression."""
    return {
        expr: hashlib.sha256(expr.encode("utf-8")).digest()
        for expr in expressions
    }


def extract_unique_hash_prefixes(full_hashes: Sequence[bytes]) -> list[bytes]:
    """Extract unique 4-byte SHA-256 prefixes in deterministic order."""
    prefixes: list[bytes] = []
    for digest in full_hashes:
        prefix = digest[:4]
        if prefix not in prefixes:
            prefixes.append(prefix)
    return prefixes


def encode_hash_prefixes_b64(prefixes: Sequence[bytes]) -> list[str]:
    """Encode 4-byte SHA-256 prefixes into base64 strings for v5 hashes:search."""
    return [base64.b64encode(prefix).decode("ascii") for prefix in prefixes]


def prepare_url_hashes(raw_url: str) -> PreparedUrlHashes:
    """Canonicalize a URL, build expressions, and compute full SHA-256 hashes and prefixes."""
    canonical = canonicalize_url(raw_url)
    expressions = generate_suffix_prefix_expressions(canonical)
    hashes_by_expr = compute_expression_hashes(expressions)
    ordered_digests = list(hashes_by_expr.values())
    unique_prefixes = extract_unique_hash_prefixes(ordered_digests)
    unique_prefixes_b64 = encode_hash_prefixes_b64(unique_prefixes)

    return PreparedUrlHashes(
        canonical_url=canonical,
        expressions=tuple(expressions),
        full_hashes=frozenset(ordered_digests),
        unique_prefixes=tuple(unique_prefixes),
        unique_prefixes_b64=tuple(unique_prefixes_b64),
    )


# What we have coded so far: Implemented Safe Browsing v5 URL canonicalization and hashing.
