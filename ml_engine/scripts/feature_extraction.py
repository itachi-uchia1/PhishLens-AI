"""Shared URL, DOM, and QR feature extraction for PhishLens AI.

Used identically by the ML training pipeline and the FastAPI Stage 1 inference
backend to guarantee zero train-serve skew. Python 3.11+ compatible.
"""

from __future__ import annotations

import ipaddress
import math
import re
import threading
import time
import unicodedata
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

import Levenshtein
import whois

FEATURE_NAMES: list[str] = [
    "url_length",
    "domain_length",
    "subdomain_count",
    "dot_count",
    "hyphen_count",
    "at_symbol_count",
    "ip_literal",
    "suspicious_keywords_count",
    "shannon_entropy",
    "levenshtein_min_distance",
    "whois_age_days",
    "form_count",
    "cross_origin_form_count",
    "has_password_field",
    "has_upi_form",
    "qr_upi_amount",
    "qr_upi_payee_domain_match",
    "redirect_count",
]

TOP_BRANDS: list[str] = [
    "google",
    "facebook",
    "amazon",
    "microsoft",
    "apple",
    "paypal",
    "netflix",
    "instagram",
    "whatsapp",
    "linkedin",
    "sbi",
    "hdfc",
    "icici",
    "axis",
    "kotak",
    "paytm",
    "phonepe",
    "googlepay",
    "amazonpay",
    "bhim",
]

SUSPICIOUS_KEYWORDS: list[str] = [
    "login",
    "verify",
    "update",
    "secure",
    "account",
    "banking",
    "password",
    "otp",
    "kyc",
    "upi",
    "confirm",
    "validate",
    "authenticate",
    "credential",
    "wallet",
    "refund",
    "cashback",
    "reward",
    "bonus",
    "urgent",
    "immediate",
    "action required",
    "suspended",
    "blocked",
    "limited",
    "restricted",
    "unusual activity",
]

_MULTI_PART_TLDS: frozenset[str] = frozenset(
    {
        "co.in",
        "org.in",
        "net.in",
        "gov.in",
        "ac.in",
        "edu.in",
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "co.jp",
        "com.au",
        "net.au",
        "org.au",
        "com.br",
        "co.nz",
        "co.za",
        "com.sg",
    }
)

_NON_HOST_SCHEMES: frozenset[str] = frozenset(
    {"javascript", "data", "about", "blob", "mailto", "tel", "file", "upi"}
)

_PASSWORD_INPUT_RE = re.compile(
    r"<input\b[^>]*\b(?:type\s*=\s*['\"]?password|name\s*=\s*['\"]?pass(?:word)?['\"]?)",
    re.IGNORECASE,
)
_UPI_DOM_RE = re.compile(
    r"(?:upi://pay|\b(?:upi\s*id|vpa|virtual\s*payment\s*address|enter\s*upi|pay\s*via\s*upi)\b"
    r"|<input\b[^>]*\b(?:upi|vpa)\b)",
    re.IGNORECASE,
)
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_INVISIBLE_UNICODE_RE = re.compile(
    r"[\u00ad\u200b-\u200d\u202a-\u202e\u2060\u2066-\u2069\ufeff]"
)
_HOMOGLYPH_TABLE: dict[int, str] = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic а
        "\u0435": "e",  # Cyrillic е
        "\u0451": "e",  # Cyrillic ё
        "\u043e": "o",  # Cyrillic о
        "\u0440": "p",  # Cyrillic р
        "\u0441": "c",  # Cyrillic с
        "\u0445": "x",  # Cyrillic х
        "\u0456": "i",  # Cyrillic і
        "\u0443": "y",  # Cyrillic у
        "\u043a": "k",  # Cyrillic к
        "\u043c": "m",  # Cyrillic м
        "\u0442": "t",  # Cyrillic т
        "\u0432": "b",  # Cyrillic в
        "\u043d": "h",  # Cyrillic н
        "\u0455": "s",  # Cyrillic ѕ
        "\u0458": "j",  # Cyrillic ј
        "\u03bf": "o",  # Greek ο
        "\u03b1": "a",  # Greek α
        "\u03bd": "v",  # Greek ν
        "\u03b5": "e",  # Greek ε
        "\u03b9": "i",  # Greek ι
        "\u03ba": "k",  # Greek κ
        "\u03c1": "p",  # Greek ρ
        "\u03c4": "t",  # Greek τ
        "\u03c7": "x",  # Greek χ
        "\u0131": "i",  # Latin dotless ı
        "0": "o",
        "1": "l",
        "3": "e",
        "5": "s",
    }
)

_WHOIS_TTL_SECONDS = 3600.0
_WHOIS_CACHE: dict[str, tuple[float, int]] = {}
_WHOIS_LOCK = threading.Lock()


def _is_ip_literal(host: str) -> bool:
    """Return True if host is a valid IPv4 or IPv6 literal."""
    if not host:
        return False
    candidate = host.strip().strip("[]")
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return True


def _normalize_domain(domain: str) -> str:
    """Lowercase, normalize IDN punycode when needed, and strip leading www."""
    host = domain.strip().lower().rstrip(".")
    if not host or any(ch.isspace() for ch in host):
        return ""
    if any(ord(ch) > 127 for ch in host):
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            pass
    if host.startswith("www.") and len(host) > 4:
        host = host[4:]
    return host


def extract_domain(url: str) -> str:
    """Safely extract normalized domain from a URL without crashing on bad input."""
    if not isinstance(url, str):
        return ""
    raw = url.strip()
    if not raw:
        return ""

    if "://" not in raw and not raw.startswith("//"):
        scheme_prefix = raw.split(":", 1)[0].lower() if ":" in raw else ""
        if scheme_prefix in _NON_HOST_SCHEMES:
            return ""
        candidate = f"http://{raw}"
    elif raw.startswith("//"):
        candidate = f"http:{raw}"
    else:
        candidate = raw

    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return ""

    if parsed.scheme.lower() in _NON_HOST_SCHEMES:
        return ""

    host: str | None = None
    try:
        host = parsed.hostname
    except ValueError:
        # Fallback for malformed ports/brackets inside netloc.
        netloc = parsed.netloc.rsplit("@", 1)[-1]
        if netloc.startswith("["):
            end_bracket = netloc.find("]")
            if end_bracket != -1:
                host = netloc[1:end_bracket]
        elif ":" in netloc:
            host = netloc.split(":", 1)[0]
        else:
            host = netloc

    if not host:
        return ""
    return _normalize_domain(host)


def extract_registered_domain(url_or_domain: str) -> str:
    """Extract normalized registered (eTLD+1 heuristic) domain or IP literal."""
    domain = extract_domain(url_or_domain)
    if not domain:
        return ""
    if _is_ip_literal(domain):
        return domain

    labels = [part for part in domain.split(".") if part]
    if not labels:
        return ""
    if len(labels) >= 3 and f"{labels[-2]}.{labels[-1]}" in _MULTI_PART_TLDS:
        return ".".join(labels[-3:])
    if len(labels) >= 2:
        return ".".join(labels[-2:])
    return labels[0]


def _domain_labels_and_subdomains(domain: str) -> tuple[str, int]:
    """Return (main_domain_label, subdomain_count) for a normalized domain."""
    if not domain:
        return "", 0
    if _is_ip_literal(domain):
        return domain, 0

    labels = [part for part in domain.split(".") if part]
    if not labels:
        return "", 0
    if len(labels) >= 3 and f"{labels[-2]}.{labels[-1]}" in _MULTI_PART_TLDS:
        return labels[-3], max(0, len(labels) - 3)
    if len(labels) >= 2:
        return labels[-2], max(0, len(labels) - 2)
    return labels[0], 0


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (-sum(p * log2(p))); returns 0.0 for empty text."""
    if not isinstance(text, str) or not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = -sum((count / length) * math.log2(count / length) for count in counts.values())
    return float(entropy)


def normalize_homoglyph_label(label: str) -> tuple[str, bool]:
    """Decode Punycode/IDN, apply NFKC, and fold lookalike homoglyphs to ASCII."""
    if not isinstance(label, str) or not label:
        return "", False

    raw = label.strip().lower()
    was_obfuscated = False

    if raw.startswith("xn--"):
        was_obfuscated = True
        try:
            decoded = raw.encode("ascii").decode("idna").lower()
        except (UnicodeError, ValueError):
            decoded = raw
    else:
        decoded = raw

    if any(ord(ch) > 127 for ch in decoded):
        was_obfuscated = True

    decoded, stripped_count = _INVISIBLE_UNICODE_RE.subn("", decoded)
    if stripped_count > 0:
        was_obfuscated = True

    nfkc = unicodedata.normalize("NFKC", decoded).lower()
    if nfkc != decoded:
        was_obfuscated = True

    decomposed = "".join(
        ch for ch in unicodedata.normalize("NFD", nfkc) if unicodedata.category(ch) != "Mn"
    )
    if decomposed != nfkc:
        was_obfuscated = True

    folded = decomposed.translate(_HOMOGLYPH_TABLE)
    if folded != decomposed:
        was_obfuscated = True

    return folded, was_obfuscated


def levenshtein_min_distance(domain: str, brands: list[str] = TOP_BRANDS) -> int:
    """Return minimum Levenshtein edit distance from main domain label to TOP_BRANDS."""
    if not brands:
        return 0
    raw_input = domain if isinstance(domain, str) else ""
    raw_had_unicode_or_zwc = any(ord(ch) > 127 for ch in raw_input) or bool(
        _INVISIBLE_UNICODE_RE.search(raw_input)
    )
    clean_domain = _normalize_domain(raw_input)
    if "/" in clean_domain or ":" in clean_domain:
        clean_domain = extract_domain(raw_input)
    main_label, _ = _domain_labels_and_subdomains(clean_domain)
    skeleton, was_obfuscated = normalize_homoglyph_label(main_label)
    was_obfuscated = was_obfuscated or raw_had_unicode_or_zwc

    raw_dist = min(int(Levenshtein.distance(main_label, brand.lower())) for brand in brands)
    skel_dist = min(int(Levenshtein.distance(skeleton, brand.lower())) for brand in brands)
    min_dist = min(raw_dist, skel_dist)
    if was_obfuscated and min_dist == 0:
        return 1
    return min_dist


def _coerce_datetime_utc(value: Any) -> datetime | None:
    """Extract a UTC-aware datetime from python-whois creation_date outputs."""
    if isinstance(value, list):
        candidates = [_coerce_datetime_utc(item) for item in value]
        valid = [dt for dt in candidates if dt is not None]
        return min(valid) if valid else None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC)
    return None


def get_whois_age_days(domain: str, timeout_sec: float = 3.0) -> int:
    """Lookup domain age in days via python-whois with a 1-hour TTL cache and timeout fallback."""
    clean_domain = _normalize_domain(domain) if isinstance(domain, str) else ""
    if not clean_domain or _is_ip_literal(clean_domain) or "." not in clean_domain:
        return 0

    now_mono = time.monotonic()
    with _WHOIS_LOCK:
        cached = _WHOIS_CACHE.get(clean_domain)
        if cached is not None:
            cached_ts, cached_age = cached
            if (now_mono - cached_ts) < _WHOIS_TTL_SECONDS:
                return cached_age

    age_days = 0
    executor = ThreadPoolExecutor(max_workers=1)
    future = executor.submit(whois.whois, clean_domain)
    try:
        record = future.result(timeout=max(0.1, float(timeout_sec)))
        creation_raw = getattr(record, "creation_date", None)
        if creation_raw is None and isinstance(record, dict):
            creation_raw = record.get("creation_date")
        created_at = _coerce_datetime_utc(creation_raw)
        if created_at is not None:
            delta_days = (datetime.now(UTC) - created_at).days
            age_days = max(0, int(delta_days))
    except (FuturesTimeoutError, Exception):  # noqa: BLE001 - WHOIS parsers/sockets vary; degrade safely to 0
        age_days = 0
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    with _WHOIS_LOCK:
        _WHOIS_CACHE[clean_domain] = (time.monotonic(), age_days)
    return age_days


def parse_upi_payload(qr_data: dict[str, Any] | str | None) -> tuple[float, str | None]:
    """Safely extract (amount, payee_vpa) from a upi://pay QR payload or dict."""
    if qr_data is None:
        return 0.0, None

    payload = ""
    fallback_amount: Any = None
    fallback_payee: Any = None

    if isinstance(qr_data, str):
        payload = qr_data.strip()
    elif isinstance(qr_data, dict):
        for key in ("payload", "uri", "url", "raw", "text", "data"):
            val = qr_data.get(key)
            if isinstance(val, str) and val.strip():
                payload = val.strip()
                break
        fallback_amount = qr_data.get("am")
        fallback_payee = qr_data.get("pa")
    else:
        return 0.0, None

    amount_str: str | None = None
    payee_str: str | None = None

    if payload:
        decoded_payload = unquote(payload) if "upi%3a%2f%2f" in payload.lower() else payload
        lowered_payload = decoded_payload.lower()
        if "upi://" in lowered_payload:
            try:
                idx = lowered_payload.find("upi://")
                parsed = urlsplit(decoded_payload[idx:])
                params = {
                    k.lower(): v
                    for k, v in parse_qs(parsed.query, keep_blank_values=False).items()
                }
                if params.get("am"):
                    amount_str = unquote(str(params["am"][0]))
                if params.get("pa"):
                    payee_str = unquote(str(params["pa"][0])).strip()
            except ValueError:
                return 0.0, None

    if amount_str is None and fallback_amount is not None:
        amount_str = str(fallback_amount)
    if payee_str is None and isinstance(fallback_payee, str):
        payee_str = fallback_payee.strip()

    amount = 0.0
    if amount_str is not None:
        try:
            parsed_amt = float(amount_str.replace(",", "").strip())
            if math.isfinite(parsed_amt) and parsed_amt >= 0.0:
                amount = parsed_amt
        except ValueError:
            amount = 0.0

    clean_payee = payee_str if payee_str else None
    return float(amount), clean_payee


def _payee_matches_domain(payee: str | None, domain: str) -> float:
    """Return 1.0 when the UPI payee handle or identifier aligns with the page domain."""
    if not payee or not domain:
        return 0.0
    main_label, _ = _domain_labels_and_subdomains(domain)
    if len(main_label) < 2:
        return 0.0

    payee_lower = payee.strip().lower()
    tokens = {tok for tok in _TOKEN_SPLIT_RE.split(payee_lower) if tok}
    if main_label in tokens:
        return 1.0

    local_part = payee_lower.split("@", 1)[0]
    if "-" not in main_label and local_part.startswith(main_label):
        return 1.0
    return 0.0


def _count_cross_origin_forms(form_actions: list[str], page_domain: str) -> int:
    """Count full-URL form actions posting to a different domain than page_domain."""
    if not page_domain:
        return 0
    cross_origin = 0
    for action in form_actions:
        if not isinstance(action, str):
            continue
        cleaned = action.strip()
        lowered = cleaned.lower()
        if not lowered.startswith(("http://", "https://", "//")):
            continue
        action_domain = extract_domain(cleaned)
        if action_domain and action_domain != page_domain:
            cross_origin += 1
    return cross_origin


def extract_features(
    url: str,
    dom_text: str = "",
    form_actions: list[str] | None = None,
    qr_data: dict[str, Any] | None = None,
    redirect_count: int = 0,
    use_whois: bool = False,
    whois_age_override: int | None = None,
) -> dict[str, float]:
    """Extract the 18 Stage 1 features in strict FEATURE_NAMES order."""
    safe_url = url.strip() if isinstance(url, str) else ""
    safe_dom_text = dom_text if isinstance(dom_text, str) else ""
    safe_forms = form_actions if isinstance(form_actions, list) else []

    domain = extract_domain(safe_url)
    _, subdomain_count = _domain_labels_and_subdomains(domain)

    clean_url_for_kw = _INVISIBLE_UNICODE_RE.sub("", safe_url)
    clean_dom_for_kw = _INVISIBLE_UNICODE_RE.sub("", safe_dom_text)
    combined_lower = f"{clean_url_for_kw} {clean_dom_for_kw}".lower()
    dom_lower = clean_dom_for_kw.lower()

    suspicious_count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in combined_lower)
    qr_amount, qr_payee = parse_upi_payload(qr_data)

    if whois_age_override is not None:
        whois_age = max(0, int(whois_age_override))
    elif use_whois:
        whois_age = get_whois_age_days(domain)
    else:
        whois_age = 0

    has_pw = 1.0 if _PASSWORD_INPUT_RE.search(dom_lower) else 0.0
    has_upi_form = (
        1.0
        if (
            _UPI_DOM_RE.search(dom_lower)
            or "upi://" in safe_url.lower()
            or any(isinstance(a, str) and "upi" in a.lower() for a in safe_forms)
        )
        else 0.0
    )

    feature_map: dict[str, float] = {
        "url_length": float(len(safe_url)),
        "domain_length": float(len(domain)),
        "subdomain_count": float(subdomain_count),
        "dot_count": float(safe_url.count(".")),
        "hyphen_count": float(safe_url.count("-")),
        "at_symbol_count": float(safe_url.count("@")),
        "ip_literal": 1.0 if _is_ip_literal(domain) else 0.0,
        "suspicious_keywords_count": float(suspicious_count),
        "shannon_entropy": float(shannon_entropy(safe_url)),
        "levenshtein_min_distance": float(levenshtein_min_distance(domain)),
        "whois_age_days": float(whois_age),
        "form_count": float(len(safe_forms)),
        "cross_origin_form_count": float(_count_cross_origin_forms(safe_forms, domain)),
        "has_password_field": has_pw,
        "has_upi_form": has_upi_form,
        "qr_upi_amount": float(qr_amount),
        "qr_upi_payee_domain_match": _payee_matches_domain(qr_payee, domain),
        "redirect_count": float(max(0, int(redirect_count))),
    }
    return {name: feature_map[name] for name in FEATURE_NAMES}


def extract_feature_vector(
    url: str,
    dom_text: str = "",
    form_actions: list[str] | None = None,
    qr_data: dict[str, Any] | None = None,
    redirect_count: int = 0,
    use_whois: bool = False,
    whois_age_override: int | None = None,
) -> list[float]:
    """Return the 18 extracted features as a list strictly ordered by FEATURE_NAMES."""
    features = extract_features(
        url=url,
        dom_text=dom_text,
        form_actions=form_actions,
        qr_data=qr_data,
        redirect_count=redirect_count,
        use_whois=use_whois,
        whois_age_override=whois_age_override,
    )
    return [features[name] for name in FEATURE_NAMES]


# Coded so far: Hardened feature_extraction.py with Punycode/homoglyph normalization, zero-width-resistant keywords, and robust UPI QR parsing.
