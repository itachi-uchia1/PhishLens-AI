"""Deterministic dataset builder for PhishLens AI Stage 1 training.

Generates a balanced 4,000-row starter dataset (2,000 benign + 2,000 phishing/
quishing) with realistic benign login/payment examples and Indian UPI Quishing
traps, plus optional external CSV merging. Python 3.11+ compatible.
"""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path
from typing import Any

import pandas as pd

from scripts.feature_extraction import extract_domain, extract_registered_domain

DATASET_COLUMNS: list[str] = [
    "url",
    "dom_text",
    "form_actions_json",
    "qr_data_json",
    "redirect_count",
    "whois_age_days",
    "label",
    "source",
    "domain_group",
]

_DEFAULT_OUTPUT = Path(__file__).resolve().parents[1] / "data" / "dataset.csv"

_BENIGN_GENERAL_DOMAINS: list[tuple[str, str, int]] = [
    ("docs.python.org", "Python 3.11 Documentation and standard library reference.", 6500),
    ("developer.mozilla.org", "MDN Web Docs reference for HTML, CSS, and JavaScript.", 5800),
    ("github.com", "Source code repositories, pull requests, and issue tracking.", 6200),
    ("wikipedia.org", "Free encyclopedia articles edited by volunteers worldwide.", 8400),
    ("stackoverflow.com", "Developer programming questions, answers, and code snippets.", 6100),
    ("nptel.ac.in", "Online engineering courses and university lecture notes.", 4900),
    ("isro.gov.in", "Official Indian Space Research Organisation mission updates.", 5400),
    ("uidai.gov.in", "Official portal information and citizen service guides.", 4300),
    ("incometax.gov.in", "Official tax filing guidelines, forms, and announcements.", 4200),
    ("irctc.co.in", "Railway ticket booking schedule and passenger status inquiry.", 5900),
    ("thehindu.com", "National and international news coverage and editorials.", 6800),
    ("indianexpress.com", "Daily news, business updates, and technology reports.", 6400),
    ("bbc.com", "World news, science reporting, and live radio streams.", 7800),
    ("mit.edu", "Academic research publications and campus event calendar.", 9000),
    ("ncert.nic.in", "School textbooks, curriculum resources, and exam notices.", 5100),
]

_BENIGN_GENERAL_PATHS: list[str] = [
    "/",
    "/about",
    "/docs/getting-started",
    "/articles/security-overview",
    "/news/technology",
    "/search?q=python",
    "/faq",
    "/contact-us",
    "/tutorials/machine-learning",
    "/policies/privacy",
]

# Legitimate banks, payment apps, and SaaS portals with matching UPI handles.
_BENIGN_AUTH_PORTALS: list[tuple[str, str, str, int]] = [
    ("sbi.co.in", "sbi", "State Bank of India Online Banking", 5200),
    ("hdfcbank.com", "hdfcbank", "HDFC Bank NetBanking", 5600),
    ("icicibank.com", "icici", "ICICI Bank Internet Banking", 5400),
    ("axisbank.com", "axisbank", "Axis Bank Digital Banking", 5000),
    ("kotak.com", "kotak", "Kotak Mahindra Bank Portal", 4800),
    ("paytm.com", "paytm", "Paytm Wallet and Merchant Checkout", 4400),
    ("phonepe.com", "phonepe", "PhonePe Payments and Recharges", 3400),
    ("amazon.in", "amazonpay", "Amazon India Checkout and Account", 4700),
    ("google.com", "googlepay", "Google Account Sign-In", 9500),
    ("microsoft.com", "microsoft", "Microsoft Account Portal", 9400),
    ("apple.com", "apple", "Apple ID Management", 9600),
    ("paypal.com", "paypal", "PayPal Checkout and Balance", 8800),
    ("netflix.com", "netflix", "Netflix Member Sign-In", 8200),
    ("linkedin.com", "linkedin", "LinkedIn Professional Network", 7600),
    ("flipkart.com", "flipkart", "Flipkart Order and Payment Page", 5100),
    ("zerodha.com", "zerodha", "Zerodha Kite Trading Login", 4100),
    ("razorpay.com", "razorpay", "Razorpay Hosted Checkout", 3700),
]

_BENIGN_AUTH_SUBDOMAINS: list[str] = ["", "www.", "accounts.", "netbanking.", "secure.", "pay."]

_BENIGN_AUTH_PATHS: list[str] = [
    "/login",
    "/signin",
    "/account/overview",
    "/checkout/pay",
    "/settings/security",
    "/verify-email",
    "/billing/update",
]

_BENIGN_STARTUP_TLDS: list[str] = ["shop", "online", "live", "site"]

_BENIGN_DOM_TEMPLATES: list[str] = [
    "<p>Sign in to verify your account or update billing preferences.</p>",
    "<p>Enter the one-time OTP sent to your phone to confirm login.</p>",
    "<p>Festival cashback and reward bonus terms apply on checkout.</p>",
    "<p>Security reminder: update your password periodically to keep account safe.</p>",
]

_PHISH_BRANDS: list[str] = [
    "sbi",
    "hdfcbank",
    "icici",
    "axisbank",
    "kotak",
    "paytm",
    "phonepe",
    "googlepay",
    "amazonpay",
    "bhim",
    "amazon",
    "google",
    "paypal",
    "netflix",
    "apple",
    "microsoft",
    "whatsapp",
    "instagram",
    "linkedin",
    "facebook",
]

_PHISH_TLDS: list[str] = ["xyz", "top", "click", "online", "site", "info", "live", "club", "shop"]

_PHISH_ACTION_WORDS: list[str] = [
    "verify",
    "kyc",
    "update",
    "secure",
    "login",
    "reward",
    "cashback",
    "refund",
    "unlock",
    "confirm",
    "bonus",
    "loan",
    "internship",
]

_PHISH_PATHS: list[str] = [
    "/kyc/update",
    "/login/verify",
    "/account/suspended/confirm",
    "/otp/validate",
    "/upi/claim-cashback",
    "/reward/bonus-redeem",
    "/secure/authenticate",
    "/instant-loan/apply",
    "/internship-stipend/claim",
]

_COLLECTOR_DOMAINS: list[str] = [
    "https://cred-harvest-drop.xyz/collect",
    "https://auth-relay-logger.top/submit",
    "https://verify-session-post.click/save",
    "//external-capture-node.online/ingest",
]

_SCAM_UPI_HANDLES: list[str] = [
    "kyc.desk99@ybl",
    "reward.claim01@okaxis",
    "urgent.verify@oksbi",
    "cashback.help@ibl",
    "stipend.pay77@axl",
    "merchant.refund22@okicici",
    "bonus.alert88@paytm",
]

_PHISH_DOM_TEMPLATES: list[str] = [
    (
        "<h2>Immediate Account Security Alert</h2>"
        "<p>Unusual activity detected. Verify your credentials, OTP, and banking "
        "password immediately to avoid account restriction.</p>"
    ),
    (
        "<h2>Session Verification Required</h2>"
        "<p>Confirm your account password to restore access; login session is "
        "currently limited.</p>"
    ),
    (
        "<h2>KYC &amp; Banking Verification</h2>"
        "<p>Urgent: enter password and OTP to validate your account.</p>"
    ),
    (
        "<h2>Sign In to Continue</h2>"
        "<p>Please authenticate your credentials and update security settings.</p>"
    ),
]


def _make_row(
    url: str,
    dom_text: str,
    form_actions: list[str],
    qr_data: dict[str, Any] | None,
    redirect_count: int,
    whois_age_days: int,
    label: int,
    source: str,
) -> dict[str, Any]:
    """Create a normalized dataset dictionary matching DATASET_COLUMNS."""
    return {
        "url": url,
        "dom_text": dom_text,
        "form_actions_json": json.dumps(form_actions),
        "qr_data_json": json.dumps(qr_data) if qr_data is not None else "",
        "redirect_count": int(redirect_count),
        "whois_age_days": int(whois_age_days),
        "label": int(label),
        "source": source,
        "domain_group": extract_registered_domain(url) or extract_domain(url),
    }


def _dedupe_url(base_url: str, idx: int, seen_urls: set[str]) -> str:
    """Ensure deterministic uniqueness across generated URLs without distorting structure."""
    if base_url not in seen_urls:
        seen_urls.add(base_url)
        return base_url
    sep = "&" if "?" in base_url else "?"
    candidate = f"{base_url}{sep}p={idx}"
    while candidate in seen_urls:
        idx += 1
        candidate = f"{base_url}{sep}p={idx}"
    seen_urls.add(candidate)
    return candidate


def _typosquat_label(brand: str, rng: random.Random) -> str:
    """Create realistic typosquatted or keyword-stuffed domain labels for a brand."""
    mode = rng.choice(["suffix", "prefix", "char_sub", "double"])
    action = rng.choice(_PHISH_ACTION_WORDS)
    if mode == "suffix":
        return f"{brand}-{action}"
    if mode == "prefix":
        return f"{action}-{brand}"
    if mode == "char_sub":
        swapped = (
            brand.replace("o", "0", 1)
            .replace("l", "1", 1)
            .replace("i", "1", 1)
            .replace("a", "4", 1)
        )
        if swapped == brand:
            swapped = f"{brand}z"
        return f"{swapped}-{action}"
    return f"{brand}{brand[-1]}-{action}"


def _build_benign_samples(
    n_samples: int,
    rng: random.Random,
    seen_urls: set[str],
    excluded_domains: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Generate diverse benign pages including legitimate login and UPI payment portals."""
    rows: list[dict[str, Any]] = []
    general_pool = _BENIGN_GENERAL_DOMAINS
    auth_pool = _BENIGN_AUTH_PORTALS
    if excluded_domains:
        filtered_general = [
            item
            for item in _BENIGN_GENERAL_DOMAINS
            if (extract_registered_domain(item[0]) or extract_domain(item[0]))
            not in excluded_domains
        ]
        if filtered_general:
            general_pool = filtered_general
        filtered_auth = [
            item
            for item in _BENIGN_AUTH_PORTALS
            if (extract_registered_domain(item[0]) or extract_domain(item[0]))
            not in excluded_domains
        ]
        if filtered_auth:
            auth_pool = filtered_auth

    # Mix ~45% general informational pages and ~55% legitimate auth/checkout portals.
    for idx in range(n_samples):
        is_auth_portal = (idx % 20) >= 9
        if not is_auth_portal:
            domain, desc, base_age = rng.choice(general_pool)
            path = rng.choice(_BENIGN_GENERAL_PATHS)
            url = _dedupe_url(f"https://{domain}{path}", idx, seen_urls)
            dom_text = f"<html><body><h1>{domain}</h1><p>{desc}</p></body></html>"
            form_actions = ["/search"] if rng.random() < 0.35 else []
            redirect_count = 1 if rng.random() < 0.12 else 0
            # Occasional newer legitimate blogs/startups for natural age overlap.
            whois_age = (
                rng.randint(90, 360)
                if rng.random() < 0.05
                else max(365, base_age + rng.randint(-300, 400))
            )
            rows.append(
                _make_row(
                    url=url,
                    dom_text=dom_text,
                    form_actions=form_actions,
                    qr_data=None,
                    redirect_count=redirect_count,
                    whois_age_days=whois_age,
                    label=0,
                    source="synthetic_benign_general",
                )
            )
            continue

        domain, upi_handle_prefix, title, base_age = rng.choice(auth_pool)
        sub = rng.choice(_BENIGN_AUTH_SUBDOMAINS)
        path = rng.choice(_BENIGN_AUTH_PATHS)
        # Occasional newer startup or promo microsite for realistic natural feature overlap.
        is_startup = rng.random() < 0.08
        is_promo_edge = rng.random() < 0.04
        if is_promo_edge:
            domain = f"{upi_handle_prefix}-rewards.{rng.choice(_BENIGN_STARTUP_TLDS)}"
            path = rng.choice(["/reward/bonus-redeem", "/kyc/update", "/login/verify"])
            sub = ""
        elif is_startup:
            startup_name = f"{upi_handle_prefix}-store"
            domain = f"{startup_name}.{rng.choice(_BENIGN_STARTUP_TLDS)}"
            sub = ""
        url = _dedupe_url(f"https://{sub}{domain}{path}", idx, seen_urls)
        has_pw = rng.random() < 0.80
        pw_html = "<input type='password' name='password' required>" if has_pw else ""
        dom_blurb = (
            "<p>Urgent action required: claim festival cashback bonus before offer ends.</p>"
            if is_promo_edge
            else rng.choice(_BENIGN_DOM_TEMPLATES)
        )
        dom_text = (
            f"<html><body><h2>{title}</h2>"
            f"{dom_blurb}"
            f"<form action='{path}' method='post'>{pw_html}</form></body></html>"
        )
        form_actions = [f"https://{sub}{domain}{path}" if rng.random() < 0.3 else path]
        qr_data: dict[str, Any] | None = None
        if "/checkout" in path or rng.random() < 0.22:
            amount = round(rng.uniform(49.0, 2499.0), 2)
            # Occasional third-party aggregator VPA even on benign checkout.
            vpa_prefix = (
                "razorpay.merchant"
                if rng.random() < 0.08
                else upi_handle_prefix
            )
            qr_payload = (
                f"upi://pay?pa={vpa_prefix}@okaxis"
                f"&pn={upi_handle_prefix}&am={amount}&cu=INR"
            )
            qr_data = {"type": "upi", "payload": qr_payload}
            dom_text = (
                f"<html><body><h2>{title}</h2>"
                "<p>Scan official UPI QR or enter your UPI ID to complete checkout.</p>"
                f"<form action='{path}'><input type='text' name='vpa'>"
                f"{pw_html}</form></body></html>"
            )
        redirect_count = rng.randint(1, 2) if (is_promo_edge or rng.random() < 0.28) else 0
        whois_age = (
            rng.randint(5, 60)
            if is_promo_edge
            else (
                rng.randint(15, 180)
                if is_startup or rng.random() < 0.06
                else max(365, base_age + rng.randint(-400, 400))
            )
        )
        rows.append(
            _make_row(
                url=url,
                dom_text=dom_text,
                form_actions=form_actions,
                qr_data=qr_data,
                redirect_count=redirect_count,
                whois_age_days=whois_age,
                label=0,
                source="synthetic_benign_portal",
            )
        )
    return rows


def _random_high_entropy_token(length: int, rng: random.Random) -> str:
    """Generate a high-entropy alphanumeric host or path token."""
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(rng.choice(alphabet) for _ in range(length))


def _build_phishing_samples(
    n_samples: int,
    rng: random.Random,
    seen_urls: set[str],
) -> list[dict[str, Any]]:
    """Generate diverse phishing and >=300 Indian UPI Quishing samples."""
    rows: list[dict[str, Any]] = []
    # Guarantee at least 360 Quishing rows on default 2000/class (proportional on small sets).
    quishing_quota = min(n_samples, max(360 if n_samples >= 400 else 0, int(n_samples * 0.22)))

    for idx in range(n_samples):
        brand = rng.choice(_PHISH_BRANDS)
        tld = rng.choice(_PHISH_TLDS)
        path = rng.choice(_PHISH_PATHS)

        if idx < quishing_quota:
            # Indian UPI QR Quishing traps with mismatched payee handle and urgency lures.
            lure_domain = f"{_typosquat_label(brand, rng)}.{tld}"
            if rng.random() < 0.35:
                lure_domain = f"{brand}.co.in.{rng.choice(_PHISH_ACTION_WORDS)}-desk.{tld}"
            raw_url = f"https://{lure_domain}{path}?ref={_random_high_entropy_token(8, rng)}"
            url = _dedupe_url(raw_url, idx, seen_urls)
            amount = round(rng.choice([499.0, 999.0, 1999.0, 4999.0, 9999.0, 14999.0]), 2)
            scam_vpa = rng.choice(_SCAM_UPI_HANDLES)
            qr_data: dict[str, Any] = {
                "type": "upi",
                "payload": f"upi://pay?pa={scam_vpa}&pn=UrgentVerify&am={amount}&cu=INR",
            }
            dom_text = (
                "<html><body><h2>Urgent KYC &amp; Cashback Verification</h2>"
                "<p>Action required: account will be suspended/blocked unless you scan this "
                "UPI QR or enter your UPI ID and OTP immediately.</p>"
                "<form action='/upi-verify'><input type='text' name='upi_id'>"
                "<input type='password' name='pin'></form></body></html>"
            )
            form_actions = (
                [rng.choice(_COLLECTOR_DOMAINS)]
                if rng.random() < 0.65
                else ["/upi-verify"]
            )
            redirect_count = rng.randint(1, 4)
            whois_age = rng.randint(0, 45) if rng.random() < 0.90 else rng.randint(46, 240)
            rows.append(
                _make_row(
                    url=url,
                    dom_text=dom_text,
                    form_actions=form_actions,
                    qr_data=qr_data,
                    redirect_count=redirect_count,
                    whois_age_days=whois_age,
                    label=1,
                    source="synthetic_quishing_upi",
                )
            )
            continue

        pattern_bucket = idx % 5
        if pattern_bucket == 0:
            # Raw RFC 5737 TEST-NET IP literal URLs (never real external hosts).
            subnet = rng.choice(["192.0.2", "198.51.100", "203.0.113"])
            port = rng.choice(["", ":8080", ":8443"])
            raw_url = f"http://{subnet}.{rng.randint(1, 254)}{port}{path}"
        elif pattern_bucket == 1:
            # Deep deceptive subdomain spoofing.
            raw_url = (
                f"https://{brand}.co.in.secure-{rng.choice(_PHISH_ACTION_WORDS)}"
                f".verify-portal.{tld}{path}"
            )
        elif pattern_bucket == 2:
            # High-entropy randomized domain & token path.
            entropy_host = _random_high_entropy_token(rng.randint(12, 18), rng)
            entropy_q = _random_high_entropy_token(14, rng)
            raw_url = f"https://{entropy_host}.{tld}{path}?token={entropy_q}"
        elif pattern_bucket == 3:
            # Credential-harvesting fake KYC / loan / internship portal with @ trick sometimes.
            at_prefix = f"{brand}.support@" if rng.random() < 0.25 else ""
            host = f"{_typosquat_label(brand, rng)}.{tld}"
            raw_url = f"https://{at_prefix}{host}{path}"
        else:
            # Classic typosquatted brand domain.
            raw_url = f"https://{_typosquat_label(brand, rng)}.{tld}{path}"

        is_stealth = rng.random() < 0.08
        if is_stealth:
            # Compromised aged host mimicking clean enterprise sign-in (realistic ambiguity).
            stealth_tld = rng.choice(["com", "org", "net"])
            raw_url = f"https://portal-docs-{idx}.{stealth_tld}/login"
        url = _dedupe_url(raw_url, idx, seen_urls)
        has_pw = rng.random() < 0.85
        pw_html = "<input type='password' name='password'>" if has_pw else ""
        if is_stealth:
            dom_text = (
                "<html><body><h2>Portal Document Access</h2>"
                "<p>Sign in to verify your account or view the shared document.</p>"
                f"<form action='/login'>{pw_html}</form></body></html>"
            )
            form_actions = ["/login"]
            redirect_count = 0 if rng.random() < 0.7 else 1
            whois_age = rng.randint(600, 3500)
        else:
            phish_body = rng.choice(_PHISH_DOM_TEMPLATES)
            dom_text = f"<html><body>{phish_body}<form>{pw_html}</form></body></html>"
            form_actions = (
                [rng.choice(_COLLECTOR_DOMAINS)]
                if rng.random() < 0.72
                else ["/submit-kyc"]
            )
            redirect_count = rng.randint(1, 5) if rng.random() < 0.85 else 0
            whois_age = rng.randint(0, 60) if rng.random() < 0.88 else rng.randint(61, 550)
        rows.append(
            _make_row(
                url=url,
                dom_text=dom_text,
                form_actions=form_actions,
                qr_data=None,
                redirect_count=redirect_count,
                whois_age_days=whois_age,
                label=1,
                source="synthetic_phishing",
            )
        )
    return rows


def _normalize_external_label(raw_label: Any) -> int | None:
    """Convert numeric or string label values to 0 (benign) or 1 (phishing)."""
    if pd.isna(raw_label):
        return None
    if isinstance(raw_label, bool):
        return int(raw_label)
    if isinstance(raw_label, (int, float)):
        if int(raw_label) in (0, 1):
            return int(raw_label)
        return None
    text = str(raw_label).strip().lower()
    if text in {"0", "benign", "legit", "legitimate", "safe", "good"}:
        return 0
    if text in {"1", "phishing", "phish", "malicious", "scam", "quishing", "bad"}:
        return 1
    return None


def _optional_str(rec: pd.Series, col_name: str, default: str) -> str:
    """Safely extract an optional string column from a pandas row."""
    if col_name not in rec.index or pd.isna(rec[col_name]):
        return default
    return str(rec[col_name])


def _optional_int(rec: pd.Series, col_name: str, default: int) -> int:
    """Safely extract an optional integer column from a pandas row."""
    if col_name not in rec.index or pd.isna(rec[col_name]):
        return default
    try:
        return max(0, int(float(rec[col_name])))
    except (TypeError, ValueError):
        return default


def load_external_csv(csv_path: Path) -> pd.DataFrame:
    """Load, clean, normalize, and deduplicate an external URL/label CSV file."""
    raw_df = pd.read_csv(csv_path)
    raw_df.columns = [str(col).strip().lower() for col in raw_df.columns]
    if "url" not in raw_df.columns or "label" not in raw_df.columns:
        msg = "External CSV must contain at least 'url' and 'label' columns."
        raise ValueError(msg)

    cleaned_rows: list[dict[str, Any]] = []
    for _, rec in raw_df.iterrows():
        raw_url = rec["url"]
        if pd.isna(raw_url):
            continue
        url = str(raw_url).strip()
        if not url:
            continue
        label = _normalize_external_label(rec["label"])
        if label is None:
            continue

        src_val = _optional_str(rec, "source", "").strip() or "external_csv"
        dom_group = _optional_str(rec, "domain_group", "").strip() or (
            extract_registered_domain(url) or extract_domain(url)
        )
        cleaned_rows.append(
            {
                "url": url,
                "dom_text": _optional_str(rec, "dom_text", ""),
                "form_actions_json": _optional_str(rec, "form_actions_json", "[]"),
                "qr_data_json": _optional_str(rec, "qr_data_json", ""),
                "redirect_count": _optional_int(rec, "redirect_count", 0),
                "whois_age_days": _optional_int(rec, "whois_age_days", 0),
                "label": label,
                "source": src_val,
                "domain_group": dom_group,
            }
        )

    ext_df = pd.DataFrame(cleaned_rows, columns=DATASET_COLUMNS)
    if not ext_df.empty:
        ext_df = ext_df.drop_duplicates(subset=["url"], keep="first").reset_index(drop=True)
    return ext_df


def load_excluded_domains(csv_path: Path | None) -> set[str]:
    """Load normalized registered and raw domains from a held-out benchmark CSV."""
    if csv_path is None:
        return set()
    raw_df = pd.read_csv(csv_path)
    raw_df.columns = [str(col).strip().lower() for col in raw_df.columns]
    excluded: set[str] = set()
    for col_name in ("url", "domain", "domain_group"):
        if col_name not in raw_df.columns:
            continue
        for raw_val in raw_df[col_name]:
            if pd.isna(raw_val):
                continue
            text = str(raw_val).strip()
            if not text:
                continue
            reg = extract_registered_domain(text)
            dom = extract_domain(text)
            if reg:
                excluded.add(reg)
            if dom:
                excluded.add(dom)
    return excluded


def build_dataset(
    output_path: Path = _DEFAULT_OUTPUT,
    n_per_class: int = 2000,
    seed: int = 42,
    external_csv: Path | None = None,
    exclude_csv: Path | None = None,
) -> pd.DataFrame:
    """Build deterministic starter dataset, merge external CSV, strip excluded domains, and save."""
    excluded_domains = load_excluded_domains(exclude_csv)
    rng = random.Random(seed)
    seen_urls: set[str] = set()
    benign_rows = _build_benign_samples(
        n_per_class,
        rng,
        seen_urls,
        excluded_domains=excluded_domains or None,
    )
    phish_rows = _build_phishing_samples(n_per_class, rng, seen_urls)

    combined = benign_rows + phish_rows
    rng.shuffle(combined)
    df = pd.DataFrame(combined, columns=DATASET_COLUMNS)

    if external_csv is not None:
        ext_df = load_external_csv(external_csv)
        if not ext_df.empty:
            df = pd.concat([df, ext_df], ignore_index=True)

    if excluded_domains and not df.empty:
        keep_mask = [
            (extract_registered_domain(str(u)) not in excluded_domains)
            and (extract_domain(str(u)) not in excluded_domains)
            and (str(dg).strip() not in excluded_domains)
            for u, dg in zip(df["url"], df["domain_group"], strict=True)
        ]
        df = df.loc[keep_mask].copy()

    df = df.drop_duplicates(subset=["url"], keep="first")
    df = df.sample(frac=1.0, random_state=seed).reset_index(drop=True)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_path, index=False)
    return df


def main() -> None:
    """CLI entry point to build ml_engine/data/dataset.csv."""
    parser = argparse.ArgumentParser(description="Build PhishLens AI Stage 1 dataset.")
    parser.add_argument(
        "--output",
        type=Path,
        default=_DEFAULT_OUTPUT,
        help="Output CSV path (default: ml_engine/data/dataset.csv)",
    )
    parser.add_argument(
        "--n-per-class",
        type=int,
        default=2000,
        help="Starter rows per class (default: 2000)",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed (default: 42)",
    )
    parser.add_argument(
        "--external-csv",
        type=Path,
        default=None,
        help="Optional external CSV with url and label columns to merge.",
    )
    parser.add_argument(
        "--exclude-csv",
        type=Path,
        default=None,
        help="Optional CSV of held-out URLs/domains to strip strictly from training.",
    )
    args = parser.parse_args()

    df = build_dataset(
        output_path=args.output,
        n_per_class=args.n_per_class,
        seed=args.seed,
        external_csv=args.external_csv,
        exclude_csv=args.exclude_csv,
    )
    counts = df["label"].value_counts().to_dict()
    quishing_count = int((df["source"] == "synthetic_quishing_upi").sum())
    unique_groups = int(df["domain_group"].nunique()) if not df.empty else 0
    print(
        f"Dataset saved to {args.output} | total={len(df)} | "
        f"benign={counts.get(0, 0)} | phishing={counts.get(1, 0)} | "
        f"quishing_traps={quishing_count} | unique_domains={unique_groups}"
    )


if __name__ == "__main__":
    main()


# Coded so far: Built deterministic 4,000-row dataset_builder.py with unique URLs, benign portals, phishing, >=300 Indian UPI Quishing traps, and external CSV merging.
