"""Unit tests for ml_engine/scripts/feature_extraction.py."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta

import pytest

from scripts import feature_extraction as fe


def test_feature_constants_and_vector_order() -> None:
    """Verify exact 18 features, 20 brands, 27 keywords, and strict vector alignment."""
    assert len(fe.FEATURE_NAMES) == 18
    assert len(fe.TOP_BRANDS) == 20
    assert len(fe.SUSPICIOUS_KEYWORDS) == 27

    features = fe.extract_features(
        url="https://login.example.com/verify",
        dom_text="<form><input type='password' /></form>",
        form_actions=["/login"],
        redirect_count=2,
        whois_age_override=120,
    )
    vector = fe.extract_feature_vector(
        url="https://login.example.com/verify",
        dom_text="<form><input type='password' /></form>",
        form_actions=["/login"],
        redirect_count=2,
        whois_age_override=120,
    )

    assert list(features.keys()) == fe.FEATURE_NAMES
    assert len(vector) == 18
    assert all(isinstance(val, float) for val in vector)
    assert vector == [features[name] for name in fe.FEATURE_NAMES]
    assert features["whois_age_days"] == 120.0
    assert features["redirect_count"] == 2.0


def test_extract_domain_variants_and_punycode() -> None:
    """Verify domain normalization across ports, www prefix, punycode, and malformed URLs."""
    assert fe.extract_domain("https://WWW.SBI.CO.IN:443/login") == "sbi.co.in"
    assert fe.extract_domain("http://user:pw@www.paypal.com:8080/signin") == "paypal.com"
    assert fe.extract_domain("https://xn--pypal-4ve.com/verify") == "xn--pypal-4ve.com"
    assert fe.extract_domain("example.com/path") == "example.com"
    assert fe.extract_domain("http://[::1]:8000/status") == "::1"
    assert fe.extract_domain("") == ""
    assert fe.extract_domain("   ") == ""
    assert fe.extract_domain("javascript:alert(1)") == ""
    assert fe.extract_domain("http://[::1") == ""


def test_ip_literal_url_detection() -> None:
    """Verify IPv4 and IPv6 literal URLs trigger ip_literal=1.0."""
    ipv4_features = fe.extract_features("http://192.168.1.25:8080/login")
    assert ipv4_features["ip_literal"] == 1.0
    assert ipv4_features["subdomain_count"] == 0.0

    ipv6_features = fe.extract_features("http://[2001:db8::1]/auth")
    assert ipv6_features["ip_literal"] == 1.0

    domain_features = fe.extract_features("https://portal.sbi.co.in")
    assert domain_features["ip_literal"] == 0.0
    assert domain_features["subdomain_count"] == 1.0


def test_typosquatting_brand_and_levenshtein() -> None:
    """Verify Levenshtein brand distance and suspicious keyword extraction on typosquats."""
    assert fe.levenshtein_min_distance("sbi.co.in") == 0
    assert fe.levenshtein_min_distance("paypa1.com") == 1
    assert fe.levenshtein_min_distance("fake-sbi.xyz") == len("fake-")

    typo_features = fe.extract_features(
        url="https://hdfcbank-verify.xyz/kyc/otp",
        dom_text="Urgent action required: update your banking password",
    )
    assert typo_features["levenshtein_min_distance"] > 0.0
    assert typo_features["suspicious_keywords_count"] >= 6.0


def test_cross_origin_vs_relative_forms_and_password_input() -> None:
    """Verify cross-origin forms ignore relative paths and detect password inputs."""
    html = (
        "<form action='/login'>"
        "<input type='text' name='user'>"
        "<input type='password' name='secret'>"
        "</form>"
    )
    features = fe.extract_features(
        url="https://www.legitbank.com/signin",
        dom_text=html,
        form_actions=[
            "/login",
            "./auth",
            "https://www.legitbank.com/submit",
            "https://collector-evil.xyz/steal",
            "//external-drop.org/hook",
        ],
    )
    assert features["form_count"] == 5.0
    assert features["cross_origin_form_count"] == 2.0
    assert features["has_password_field"] == 1.0

    no_pw = fe.extract_features(
        url="https://example.com",
        dom_text="<p>Read our password policy</p>",
        form_actions=["/search"],
    )
    assert no_pw["has_password_field"] == 0.0
    assert no_pw["cross_origin_form_count"] == 0.0


def test_upi_qr_parsing_and_domain_match() -> None:
    """Verify UPI QR amount parsing, UPI form detection, and payee domain matching."""
    amount, payee = fe.parse_upi_payload(
        {"type": "upi", "payload": "upi://pay?pa=merchant@sbi&pn=SBI&am=1500.50&cu=INR"}
    )
    assert amount == pytest.approx(1500.50)
    assert payee == "merchant@sbi"

    raw_amount, raw_payee = fe.parse_upi_payload("upi://pay?pa=paytm@paytm&am=250")
    assert raw_amount == pytest.approx(250.0)
    assert raw_payee == "paytm@paytm"

    assert fe.parse_upi_payload(None) == (0.0, None)
    assert fe.parse_upi_payload("upi://pay?am=invalid") == (0.0, None)

    matched = fe.extract_features(
        url="https://sbi.co.in/pay",
        dom_text="<input type='text' name='upi_id' placeholder='Enter UPI ID'>",
        qr_data={"type": "upi", "payload": "upi://pay?pa=sbi@okaxis&am=499.0"},
    )
    assert matched["has_upi_form"] == 1.0
    assert matched["qr_upi_amount"] == pytest.approx(499.0)
    assert matched["qr_upi_payee_domain_match"] == 1.0

    mismatched = fe.extract_features(
        url="https://fake-sbi.xyz/pay",
        qr_data={"type": "upi", "payload": "upi://pay?pa=sbi@okaxis&am=499.0"},
    )
    assert mismatched["qr_upi_payee_domain_match"] == 0.0


def test_malformed_and_empty_url_resilience() -> None:
    """Verify extract_features never crashes on empty or malformed inputs."""
    for bad_url in ["", "   ", "://broken", "http://[::1", "not_a_url_at_all"]:
        vec = fe.extract_feature_vector(bad_url)
        assert len(vec) == 18
        assert all(isinstance(v, float) for v in vec)

    assert fe.shannon_entropy("") == 0.0
    assert fe.shannon_entropy("aaaa") == 0.0
    assert fe.shannon_entropy("ab") == pytest.approx(1.0)


def test_whois_cache_and_timeout_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify WHOIS lookup caches results and falls back to 0 on error or timeout."""
    fe._WHOIS_CACHE.clear()
    calls = {"count": 0}

    class DummyRecord:
        def __init__(self) -> None:
            self.creation_date = [datetime.now(UTC) - timedelta(days=400)]

    def fake_whois(domain: str) -> DummyRecord:
        calls["count"] += 1
        return DummyRecord()

    monkeypatch.setattr(fe.whois, "whois", fake_whois)
    age_first = fe.get_whois_age_days("example.com", timeout_sec=1.0)
    age_cached = fe.get_whois_age_days("example.com", timeout_sec=1.0)
    assert age_first >= 399
    assert age_cached == age_first
    assert calls["count"] == 1

    def failing_whois(domain: str) -> None:
        raise RuntimeError("WHOIS down")

    monkeypatch.setattr(fe.whois, "whois", failing_whois)
    assert fe.get_whois_age_days("fail-domain.test", timeout_sec=1.0) == 0

    def slow_whois(domain: str) -> None:
        time.sleep(0.5)

    monkeypatch.setattr(fe.whois, "whois", slow_whois)
    assert fe.get_whois_age_days("slow-domain.test", timeout_sec=0.1) == 0


def test_latency_100_extractions_under_50ms() -> None:
    """Verify 100 Stage 1 feature extractions without WHOIS complete in under 50ms."""
    sample_url = "https://secure-login.hdfcbank-verify.xyz/account/kyc?step=otp"
    sample_dom = "<form action='/submit'><input type='password' name='pwd'></form>"
    sample_qr = {"type": "upi", "payload": "upi://pay?pa=scammer@ybl&am=999"}

    # Warm up once before timing steady-state throughput.
    fe.extract_feature_vector(sample_url, sample_dom, ["/submit"], sample_qr)

    start = time.perf_counter()
    for _ in range(100):
        fe.extract_feature_vector(sample_url, sample_dom, ["/submit"], sample_qr)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    assert elapsed_ms < 50.0, f"100 extractions took {elapsed_ms:.2f}ms"


def test_homoglyph_punycode_and_zwc_hardening() -> None:
    """Verify Punycode/Cyrillic homoglyph detection and ZWC-resistant keyword extraction."""
    # Real legitimate ASCII domains stay distance 0.
    assert fe.levenshtein_min_distance("paypal.com") == 0
    assert fe.levenshtein_min_distance("sbi.co.in") == 0

    # Punycode and Cyrillic homoglyph spoofs return distance 1 (never 0).
    assert fe.levenshtein_min_distance("xn--pypal-4ve.com") == 1
    assert fe.levenshtein_min_distance("p\u0430ypal.com") == 1
    assert fe.levenshtein_min_distance("sb\u0456.co.in") == 1
    assert fe.levenshtein_min_distance("paypa1.com") == 1

    skel, obf = fe.normalize_homoglyph_label("xn--pypal-4ve")
    assert skel == "paypal"
    assert obf is True
    assert fe.normalize_homoglyph_label("paypal") == ("paypal", False)

    # Fullwidth NFKC obfuscation also flagged as spoof (distance 1).
    assert fe.levenshtein_min_distance("\uff50\uff41\uff59\uff50\uff41\uff4c.com") == 1

    # Zero-width obfuscated keywords in DOM still counted accurately.
    zwc_features = fe.extract_features(
        url="https://p\u0430ypal.com/login",
        dom_text="<p>U\u200brgent: v\u200berify your a\u200bccount pass\u200bword and o\u200btp</p>",
    )
    assert zwc_features["levenshtein_min_distance"] == 1.0
    assert zwc_features["suspicious_keywords_count"] >= 6.0


def test_robust_upi_qr_parsing_case_and_encoding() -> None:
    """Verify case-insensitive UPI://PAY, URL-encoded VPA, and comma amounts."""
    amt, payee = fe.parse_upi_payload(
        "UPI://PAY?pa=scam.user%40ybl&am=4%2C999.50&cu=INR"
    )
    assert amt == pytest.approx(4999.50)
    assert payee == "scam.user@ybl"

    amt2, payee2 = fe.parse_upi_payload(
        {"type": "upi", "payload": "upi%3A%2F%2Fpay%3Fpa%3Dmerchant%40sbi%26am%3D1%2C250.00"}
    )
    assert amt2 == pytest.approx(1250.00)
    assert payee2 == "merchant@sbi"


# Coded so far: Added pytest coverage for Punycode/homoglyph spoofing, ZWC keyword resistance, and URL-encoded UPI QR parsing.
