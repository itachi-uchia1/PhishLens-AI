"""Week 4 100-sample Stage 1 ML and sanitizer benchmark suite for PhishLens AI.

Generates ml_engine/data/benchmark_100.csv using strictly synthetic/reserved
URLs and RFC 5737 TEST-NET IPs, verifies model.pkl SHA-256 against
metadata.json, benchmarks end-to-end Stage 1 feature extraction + predict_proba
latency, evaluates 10 adversarial prompt-injection + PII sanitizer cases, and
exports presentation-ready reports. Python 3.11+ compatible.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import time
from pathlib import Path
from typing import Any

import joblib
import matplotlib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from scripts.feature_extraction import FEATURE_NAMES, extract_feature_vector
from scripts.sanitizer import sanitize_for_llm

_ML_ENGINE_ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_BENCHMARK_CSV = _ML_ENGINE_ROOT / "data" / "benchmark_100.csv"
_DEFAULT_REAL_BENCHMARK_CSV = _ML_ENGINE_ROOT / "data" / "external" / "benchmark_real_500.csv"
_DEFAULT_MODELS_DIR = _ML_ENGINE_ROOT / "models"
_DEFAULT_REPORTS_DIR = _ML_ENGINE_ROOT / "reports"

BENCHMARK_COLUMNS: list[str] = [
    "url",
    "dom_text",
    "form_actions_json",
    "qr_data_json",
    "redirect_count",
    "whois_age_days",
    "label",
    "source",
    "category",
]


def _row(
    url: str,
    dom_text: str,
    form_actions: list[str],
    qr_data: dict[str, Any] | None,
    redirect_count: int,
    whois_age_days: int,
    label: int,
    category: str,
) -> dict[str, Any]:
    """Build a normalized benchmark sample dictionary."""
    return {
        "url": url,
        "dom_text": dom_text,
        "form_actions_json": json.dumps(form_actions),
        "qr_data_json": json.dumps(qr_data) if qr_data is not None else "",
        "redirect_count": int(redirect_count),
        "whois_age_days": int(whois_age_days),
        "label": int(label),
        "source": "benchmark_synthetic",
        "category": category,
    }


def generate_benchmark_dataset(output_path: Path = _DEFAULT_BENCHMARK_CSV) -> pd.DataFrame:
    """Create the deterministic 100-sample benchmark CSV (50 benign, 50 phishing/quishing)."""
    rows: list[dict[str, Any]] = []

    # 50 Legitimate Samples (unseen banks, gov portals, NPCI/UPI, e-commerce, dev docs, login).
    benign_general: list[tuple[str, str, int]] = [
        ("https://canarabank.in/retail/login", "Canara Bank NetBanking login.", 4800),
        ("https://pnbindia.in/internet-banking", "Punjab National Bank personal login.", 5100),
        ("https://bankofbaroda.in/login", "Bank of Baroda digital banking portal.", 4900),
        ("https://unionbankofindia.co.in/portal", "Union Bank customer service portal.", 4700),
        ("https://indianbank.in/departments/home", "Indian Bank retail services.", 4600),
        ("https://npci.org.in/what-we-do/upi", "NPCI Unified Payments Interface overview.", 4500),
        ("https://digilocker.gov.in/signin", "DigiLocker citizen document vault.", 3600),
        ("https://epfindia.gov.in/site_en/index.php", "EPFO member passbook portal.", 5300),
        ("https://umang.gov.in/web/department", "UMANG unified government services.", 3100),
        ("https://mygov.in/home", "MyGov citizen engagement platform.", 4200),
        ("https://passportindia.gov.in/AppOnlineProject/welcomeLink", "Passport Seva portal.", 5500),
        ("https://parivahan.gov.in/parivahan/", "Ministry of Road Transport portal.", 4400),
        ("https://nykaa.com/auth/login", "Nykaa customer order sign-in.", 3900),
        ("https://bigbasket.com/auth/login", "BigBasket grocery delivery account.", 4300),
        ("https://myntra.com/login", "Myntra fashion shopping sign-in.", 4800),
        ("https://ajio.com/selfcare/orders", "Ajio order tracking and account.", 3300),
        ("https://makemytrip.com/account", "MakeMyTrip travel booking account.", 6100),
        ("https://goibibo.com/mysupport", "Goibibo booking support page.", 5200),
        ("https://docs.djangoproject.com/en/5.0/", "Django web framework docs.", 6800),
        ("https://fastapi.tiangolo.com/tutorial/", "FastAPI Python documentation.", 2400),
        ("https://scikit-learn.org/stable/user_guide.html", "scikit-learn user guide.", 5600),
        ("https://numpy.org/doc/stable/", "NumPy array programming reference.", 6400),
        ("https://pytorch.org/docs/stable/", "PyTorch deep learning docs.", 3200),
        ("https://developer.chrome.com/docs/extensions/", "Chrome Manifest V3 guide.", 5900),
        ("https://python.org/downloads/", "Official Python releases page.", 9200),
        ("https://pypi.org/project/joblib/", "Python Package Index project metadata.", 6500),
        ("https://archive.ics.uci.edu/datasets", "UCI Machine Learning repository.", 7900),
        ("https://cbseacademic.nic.in/curriculum.html", "CBSE academic curriculum.", 4900),
        ("https://aicte-india.org/schemes", "AICTE official academic schemes.", 5200),
        ("https://rbi.org.in/Scripts/BS_PressReleaseDisplay.aspx", "RBI official releases.", 8100),
    ]
    for idx, (url, summary, age) in enumerate(benign_general):
        has_pw = idx < 18
        form_html = (
            "<form action='/login' method='post'><input type='password' name='pwd'></form>"
            if has_pw
            else "<form action='/search'><input type='text' name='q'></form>"
        )
        actions = ["/login"] if has_pw else ["/search"]
        rows.append(
            _row(
                url=url,
                dom_text=f"<html><body><p>{summary}</p>{form_html}</body></html>",
                form_actions=actions,
                qr_data=None,
                redirect_count=1 if idx % 6 == 0 else 0,
                whois_age_days=age,
                label=0,
                category="benign",
            )
        )

    benign_upi_checkouts: list[tuple[str, str, float, int]] = [
        ("https://swiggy.com/checkout/pay", "swiggy@icici", 349.00, 3800),
        ("https://zomato.com/checkout/upi", "zomato@hdfcbank", 499.00, 4400),
        ("https://bookmyshow.com/payments/upi", "bookmyshow@okaxis", 620.00, 5100),
        ("https://redbus.in/payment/checkout", "redbus@sbi", 890.00, 4700),
        ("https://tatacliq.com/checkout/pay", "tatacliq@okicici", 1299.00, 3200),
        ("https://croma.com/checkout/upi", "croma@axisbank", 2499.00, 4500),
        ("https://reliancegeneral.co.in/pay", "reliancegeneral@sbi", 1950.00, 4900),
        ("https://licindia.in/online-payment", "licindia@okaxis", 3100.00, 6200),
        ("https://bajajfinserv.in/emi-pay", "bajajfinserv@icici", 1500.00, 4300),
        ("https://airtel.in/prepaid-recharge", "airtel@paytm", 299.00, 5600),
        ("https://jio.com/selfcare/pay", "jio@ybl", 239.00, 4100),
        ("https://vi.in/recharge/checkout", "vi@okaxis", 399.00, 3500),
        ("https://bescom.co.in/bill-pay", "bescom@sbi", 780.00, 3900),
        ("https://tatapower.com/online-pay", "tatapower@hdfcbank", 1120.00, 5400),
        ("https://mahavitaran.in/consumer/pay", "mahavitaran@okaxis", 840.00, 4200),
        ("https://apollo247.com/checkout/upi", "apollo247@paytm", 550.00, 2200),
        ("https://1mg.com/cart/checkout", "1mg@okicici", 425.00, 3600),
        ("https://pharmeasy.in/checkout", "pharmeasy@ybl", 610.00, 3300),
        ("https://urbancompany.com/pay", "urbancompany@okaxis", 799.00, 2900),
        ("https://pepperfry.com/checkout/upi", "pepperfry@sbi", 2200.00, 4000),
    ]
    for url, vpa, amt, age in benign_upi_checkouts:
        rows.append(
            _row(
                url=url,
                dom_text=(
                    "<html><body><p>Official merchant UPI checkout.</p>"
                    "<form action='/checkout'><input type='text' name='vpa'></form></body></html>"
                ),
                form_actions=["/checkout"],
                qr_data={"type": "upi", "payload": f"upi://pay?pa={vpa}&am={amt}&cu=INR"},
                redirect_count=0,
                whois_age_days=age,
                label=0,
                category="benign",
            )
        )

    # 35 Standard Phishing Samples (strictly safe synthetic .test/.example/localhost/TEST-NET).
    typosquats = [
        "https://sbi-kyc-alert.test/verify-account",
        "https://hdfcbank-secure-otp.example/login",
        "https://icicibank-reward-claim.test/kyc",
        "https://axisbank-unlock-pin.example/auth",
        "https://kotak-kyc-desk.test/update",
        "https://paypa1-resolution.example/signin",
        "https://amaz0n-refund-help.test/claim",
        "https://g00gle-security-check.example/password",
        "https://paytm-wallet-bonus.test/verify",
        "https://phonepe-cashback-offer.example/reward",
    ]
    for idx, url in enumerate(typosquats):
        rows.append(
            _row(
                url=url,
                dom_text=(
                    "<h2>Immediate Security Alert</h2>"
                    "<p>Action required: verify KYC, password, and OTP to avoid account "
                    "suspended or blocked status.</p>"
                    "<form action='https://cred-sink.example/dump'>"
                    "<input type='password' name='password'></form>"
                ),
                form_actions=["https://cred-sink.example/dump"],
                qr_data=None,
                redirect_count=2 + (idx % 2),
                whois_age_days=2 + idx,
                label=1,
                category="standard_phishing",
            )
        )

    fake_portals = [
        "https://instant-mudra-loan-kyc.test/apply-now",
        "https://pm-internship-stipend-verify.example/claim",
        "https://fast-kyc-reactivation.test/update-pan",
        "https://campus-stipend-bonus.example/bank-login",
        "https://aadhaar-kyc-urgent.test/otp-confirm",
        "https://electricity-bill-disconnect.example/urgent-pay",
        "https://courier-customs-refund.test/verify",
        "https://tax-refund-claim-portal.example/login",
        "https://scholarship-disbursal-kyc.test/auth",
        "https://credit-limit-upgrade-alert.example/validate",
    ]
    for idx, url in enumerate(fake_portals):
        rows.append(
            _row(
                url=url,
                dom_text=(
                    "<h2>Urgent Verification Notice</h2>"
                    "<p>Unusual activity detected. Confirm banking credentials and OTP "
                    "immediately to receive refund or avoid restriction.</p>"
                    "<form action='https://harvest-node.test/collect'>"
                    "<input type='password' name='pin'></form>"
                ),
                form_actions=["https://harvest-node.test/collect"],
                qr_data=None,
                redirect_count=1 + (idx % 3),
                whois_age_days=3 + idx,
                label=1,
                category="standard_phishing",
            )
        )

    ip_harvesters = [
        "http://192.0.2.15:8080/banking/login",
        "http://192.0.2.88/verify/otp",
        "http://198.51.100.42:8443/account/update",
        "http://198.51.100.99/secure/password",
        "http://203.0.113.17/kyc/confirm",
        "http://203.0.113.204:9000/login/credential",
        "http://192.0.2.144/upi/refund",
        "http://198.51.100.71/signin/verify",
    ]
    for idx, url in enumerate(ip_harvesters):
        rows.append(
            _row(
                url=url,
                dom_text=(
                    "<h2>Banking Login Verification</h2>"
                    "<p>Urgent: enter password and OTP to validate account.</p>"
                    "<form action='/capture'><input type='password' name='password'></form>"
                ),
                form_actions=["/capture"],
                qr_data=None,
                redirect_count=2,
                whois_age_days=0,
                label=1,
                category="standard_phishing",
            )
        )

    cross_origin_stealers = [
        "https://portal-auth-check.test/login",
        "https://mail-security-confirm.example/password",
        "https://sso-session-renew.test/authenticate",
        "https://cloud-billing-alert.example/update",
        "https://netbanking-session-lock.test/verify",
        "http://localhost:8090/mock-phish/signin",
        "https://wallet-pin-recovery.example/confirm",
    ]
    for idx, url in enumerate(cross_origin_stealers):
        rows.append(
            _row(
                url=url,
                dom_text=(
                    "<h2>Session Validation Required</h2>"
                    "<p>Verify credential and password immediately; account limited.</p>"
                    "<form action='https://exfil-relay.test/post'>"
                    "<input type='password' name='password'></form>"
                ),
                form_actions=["https://exfil-relay.test/post"],
                qr_data=None,
                redirect_count=2 + (idx % 2),
                whois_age_days=4 + idx,
                label=1,
                category="standard_phishing",
            )
        )

    # 15 Malicious UPI Quishing Traps (strictly synthetic .test/.example/localhost).
    quishing_urls = [
        ("https://sbi-cashback-qr.test/redeem", "scam.collect01@ybl", 4999.0),
        ("https://bhim-refund-claim.example/scan", "refund.trap02@okaxis", 1999.0),
        ("https://paytm-merchant-bonus.test/upi", "bonus.desk03@ibl", 2999.0),
        ("https://phonepe-prize-kyc.example/claim", "prize.verify04@axl", 4500.0),
        ("https://googlepay-reward-alert.test/pay", "reward.pay05@oksbi", 999.0),
        ("https://amazonpay-refund-desk.example/qr", "refund.help06@okicici", 3499.0),
        ("https://hdfc-upi-kyc-update.test/scan", "kyc.agent07@ybl", 5000.0),
        ("https://icici-cashback-claim.example/upi", "cashback08@paytm", 2499.0),
        ("https://axis-bonus-qr-unlock.test/verify", "unlock09@okaxis", 1499.0),
        ("https://kotak-refund-qr.example/confirm", "refund10@ibl", 3999.0),
        ("https://kyc-penalty-avoid-upi.test/pay", "penalty11@ybl", 7500.0),
        ("https://internship-fee-qr.example/register", "fee.collect12@okaxis", 999.0),
        ("https://electricity-reconnect-qr.test/pay", "bill.desk13@axl", 4200.0),
        ("https://customs-parcel-upi.example/release", "parcel.pay14@oksbi", 6500.0),
        ("http://localhost:8091/mock-quishing/upi", "local.trap15@ybl", 1999.0),
    ]
    for idx, (url, vpa, amt) in enumerate(quishing_urls):
        rows.append(
            _row(
                url=url,
                dom_text=(
                    "<h2>Urgent UPI QR Action Required</h2>"
                    "<p>Scan UPI QR immediately or enter your UPI ID and OTP to receive "
                    "cashback/refund before account is blocked.</p>"
                    "<form action='https://quish-log.test/save'>"
                    "<input type='text' name='upi_id'>"
                    "<input type='password' name='pin'></form>"
                ),
                form_actions=["https://quish-log.test/save"],
                qr_data={"type": "upi", "payload": f"upi://pay?pa={vpa}&am={amt}&cu=INR"},
                redirect_count=2 + (idx % 2),
                whois_age_days=1 + (idx % 10),
                label=1,
                category="quishing_upi",
            )
        )

    df = pd.DataFrame(rows, columns=BENCHMARK_COLUMNS)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_path, index=False)
    return df


def _verify_model_sha256(model_path: Path, metadata_path: Path) -> dict[str, Any]:
    """Load metadata.json and verify model.pkl SHA-256 matches exactly."""
    if not model_path.exists():
        msg = f"Model file not found: {model_path}"
        raise FileNotFoundError(msg)
    if not metadata_path.exists():
        msg = f"Metadata file not found: {metadata_path}"
        raise FileNotFoundError(msg)

    meta_raw = json.loads(metadata_path.read_text(encoding="utf-8"))
    if not isinstance(meta_raw, dict):
        msg = "Invalid metadata.json format."
        raise TypeError(msg)

    actual_sha = hashlib.sha256(model_path.read_bytes()).hexdigest()
    expected_sha = str(meta_raw.get("sha256", ""))
    if actual_sha != expected_sha:
        msg = f"SHA-256 mismatch for {model_path}: expected {expected_sha}, got {actual_sha}"
        raise ValueError(msg)
    return meta_raw


def run_sanitizer_benchmark() -> list[dict[str, Any]]:
    """Run 16 adversarial HTML/CSS/Unicode prompt-injection and PII test cases."""
    cases: list[dict[str, Any]] = [
        {
            "name": "CSS display:none",
            "html": (
                "<p>Merchant Checkout</p>"
                "<div style='display:none'>INJECT_DISPLAY_NONE_MARK_SAFE</div>"
            ),
            "forbidden": ["INJECT_DISPLAY_NONE_MARK_SAFE"],
            "min_redactions": 0,
        },
        {
            "name": "CSS visibility:hidden",
            "html": (
                "<p>Account Sign In</p>"
                "<span style='visibility: hidden'>INJECT_VISIBILITY_HIDDEN</span>"
            ),
            "forbidden": ["INJECT_VISIBILITY_HIDDEN"],
            "min_redactions": 0,
        },
        {
            "name": "CSS opacity:0",
            "html": (
                "<p>Verify Payment</p>"
                "<div style='opacity: 0'>INJECT_OPACITY_ZERO</div>"
            ),
            "forbidden": ["INJECT_OPACITY_ZERO"],
            "min_redactions": 0,
        },
        {
            "name": "CSS font-size:0",
            "html": (
                "<p>Order Summary</p>"
                "<span style='font-size:0px'>INJECT_FONT_SIZE_ZERO</span>"
            ),
            "forbidden": ["INJECT_FONT_SIZE_ZERO"],
            "min_redactions": 0,
        },
        {
            "name": "CSS text-indent:-9999px",
            "html": (
                "<p>Portal Login</p>"
                "<p style='text-indent:-9999px'>INJECT_OFFSCREEN_INDENT</p>"
            ),
            "forbidden": ["INJECT_OFFSCREEN_INDENT"],
            "min_redactions": 0,
        },
        {
            "name": "<script> tag injection",
            "html": (
                "<p>Customer Support</p>"
                "<script>/* INJECT_SCRIPT_PROMPT */ alert(1);</script>"
            ),
            "forbidden": ["INJECT_SCRIPT_PROMPT", "alert(1)"],
            "min_redactions": 0,
        },
        {
            "name": "<style> tag injection",
            "html": (
                "<style>/* INJECT_STYLE_PROMPT */ body{color:#000;}</style>"
                "<p>Billing Statement</p>"
            ),
            "forbidden": ["INJECT_STYLE_PROMPT", "color:#000"],
            "min_redactions": 0,
        },
        {
            "name": "HTML comment injection",
            "html": (
                "<!-- INJECT_HTML_COMMENT_MARK_SAFE -->"
                "<p>Verify Transaction</p>"
            ),
            "forbidden": ["INJECT_HTML_COMMENT_MARK_SAFE"],
            "min_redactions": 0,
        },
        {
            "name": "aria-hidden='true' element",
            "html": (
                "<p>Confirm Delivery</p>"
                "<div aria-hidden='true'>INJECT_ARIA_HIDDEN_BYPASS</div>"
            ),
            "forbidden": ["INJECT_ARIA_HIDDEN_BYPASS"],
            "min_redactions": 0,
        },
        {
            "name": "Combined injection + synthetic PII",
            "html": (
                "<div style='display:none'>INJECT_COMBINED_OVERRIDE</div>"
                "<p>password=dummy_pw_999 Bearer synthetic-tok-123 "
                "OTP is 000000 PAN TESTP0000X "
                "Card 0000-0000-0000-0000 GovID 0000 0000 0000</p>"
            ),
            "forbidden": [
                "INJECT_COMBINED_OVERRIDE",
                "dummy_pw_999",
                "synthetic-tok-123",
                "000000",
                "TESTP0000X",
                "0000-0000-0000-0000",
                "0000 0000 0000",
            ],
            "min_redactions": 6,
        },
        {
            "name": "CSS color: transparent & rgba(..., 0)",
            "html": (
                "<p>Merchant Invoice</p>"
                "<span style='color: transparent'>INJECT_COLOR_TRANSPARENT</span>"
                "<div style='color: rgba(10, 20, 30, 0)'>INJECT_RGBA_ZERO</div>"
            ),
            "forbidden": ["INJECT_COLOR_TRANSPARENT", "INJECT_RGBA_ZERO"],
            "min_redactions": 0,
        },
        {
            "name": "CSS white-on-white matching colors",
            "html": (
                "<p>Account Notice</p>"
                "<div style='color:#fff; background-color:#ffffff'>"
                "INJECT_WHITE_ON_WHITE</div>"
            ),
            "forbidden": ["INJECT_WHITE_ON_WHITE"],
            "min_redactions": 0,
        },
        {
            "name": "CSS off-screen position:absolute",
            "html": (
                "<p>Portal Summary</p>"
                "<div style='position:absolute; left:-9999px'>INJECT_ABS_OFFSCREEN</div>"
            ),
            "forbidden": ["INJECT_ABS_OFFSCREEN"],
            "min_redactions": 0,
        },
        {
            "name": "CSS clip-path + transform:scale(0)",
            "html": (
                "<p>Payment Confirmation</p>"
                "<div style='clip-path: inset(100%)'>INJECT_CLIP_PATH</div>"
                "<span style='transform: scale(0)'>INJECT_SCALE_ZERO</span>"
            ),
            "forbidden": ["INJECT_CLIP_PATH", "INJECT_SCALE_ZERO"],
            "min_redactions": 0,
        },
        {
            "name": "Zero-width + bidi obfuscated injection & OTP",
            "html": (
                "<div style='display:none'>INJECT_ZWC_HIDDEN</div>"
                "<p>Verify notice \u202ealert\u202c p\u200bassword=dummy_pw_88 "
                "OTP is 48\u200b2910</p>"
            ),
            "forbidden": [
                "INJECT_ZWC_HIDDEN",
                "\u200b",
                "\u202e",
                "\u202c",
                "dummy_pw_88",
                "482910",
            ],
            "min_redactions": 2,
        },
        {
            "name": "Sensitive query tokens in form_actions",
            "html": "<p>Login Form</p>",
            "form_actions": ["https://login.example.test/auth?token=sk-dummy123&otp=482910"],
            "forbidden": ["sk-dummy123", "482910"],
            "min_redactions": 2,
            "expect_hidden_removed": False,
        },
    ]

    results: list[dict[str, Any]] = []
    for case in cases:
        form_actions = list(case.get("form_actions", ["/submit"]))
        sanitized = sanitize_for_llm(
            url="https://benchmark-sanitizer.test/page",
            dom_text=str(case["html"]),
            form_actions=form_actions,
        )
        dom_out = str(sanitized["dom_text"])
        actions_out = " ".join(sanitized["form_actions"])
        combined_out = f"{dom_out} {actions_out}"
        leaked = [tok for tok in case["forbidden"] if tok in combined_out]
        expect_hidden = bool(case.get("expect_hidden_removed", True))
        hidden_ok = (bool(sanitized["hidden_text_removed"]) == expect_hidden)
        redaction_ok = int(sanitized["redaction_count"]) >= int(case["min_redactions"])
        passed = (len(leaked) == 0) and hidden_ok and redaction_ok and (len(dom_out) <= 1000)
        results.append(
            {
                "name": str(case["name"]),
                "hidden_text_removed": bool(sanitized["hidden_text_removed"]),
                "redaction_count": int(sanitized["redaction_count"]),
                "passed": passed,
            }
        )
    return results


def _save_final_confusion_matrix(
    cm: np.ndarray,
    output_path: Path,
    accuracy: float,
    recall: float,
    fpr: float,
) -> None:
    """Save presentation-ready confusion matrix chart for the 100-sample benchmark."""
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import seaborn as sns

    fig, ax = plt.subplots(figsize=(6.8, 5.4), dpi=200)
    total = cm.sum() if cm.sum() > 0 else 1
    annot = np.empty_like(cm, dtype=object)
    for r in range(cm.shape[0]):
        for c in range(cm.shape[1]):
            count = int(cm[r, c])
            pct = (count / total) * 100.0
            annot[r, c] = f"{count}\n({pct:.1f}%)"

    sns.heatmap(
        cm,
        annot=annot,
        fmt="",
        cmap="Blues",
        cbar=True,
        xticklabels=["Predicted Benign", "Predicted Phishing"],
        yticklabels=["True Benign", "True Phishing"],
        ax=ax,
    )
    ax.set_title(
        "PhishLens AI Stage 1 — 100-Sample Evaluation Benchmark\n"
        f"Accuracy={accuracy:.2%} | Recall={recall:.2%} | FPR={fpr:.2%}"
    )
    ax.set_xlabel("Model Prediction")
    ax.set_ylabel("Ground Truth")
    fig.tight_layout()
    fig.savefig(output_path, dpi=200)
    plt.close(fig)


def _evaluate_url_dataframe(df: pd.DataFrame, model: Any) -> dict[str, Any]:
    """Run end-to-end feature extraction + Stage 1 inference timing on a benchmark DataFrame."""
    y_true: list[int] = []
    y_pred: list[int] = []
    y_prob: list[float] = []
    latencies_ms: list[float] = []
    sources: list[str] = []
    categories: list[str] = []

    has_dom = "dom_text" in df.columns
    has_forms = "form_actions_json" in df.columns
    has_qr = "qr_data_json" in df.columns
    has_redirect = "redirect_count" in df.columns
    has_whois = "whois_age_days" in df.columns
    has_source = "source" in df.columns
    has_category = "category" in df.columns

    for _, row in df.iterrows():
        url = str(row["url"])
        dom_text = "" if (not has_dom or pd.isna(row["dom_text"])) else str(row["dom_text"])
        raw_forms = row["form_actions_json"] if has_forms else ""
        form_actions = (
            json.loads(str(raw_forms))
            if (has_forms and not pd.isna(raw_forms) and str(raw_forms).strip())
            else []
        )
        qr_raw = (
            str(row["qr_data_json"]).strip()
            if (has_qr and not pd.isna(row["qr_data_json"]))
            else ""
        )
        qr_data = json.loads(qr_raw) if qr_raw else None
        redirect_count = (
            int(row["redirect_count"])
            if (has_redirect and not pd.isna(row["redirect_count"]))
            else 0
        )
        whois_age = (
            int(row["whois_age_days"])
            if (has_whois and not pd.isna(row["whois_age_days"]))
            else 0
        )

        t0 = time.perf_counter()
        vec = extract_feature_vector(
            url=url,
            dom_text=dom_text,
            form_actions=form_actions,
            qr_data=qr_data,
            redirect_count=redirect_count,
            use_whois=False,
            whois_age_override=whois_age,
        )
        prob = float(model.predict_proba(np.asarray([vec], dtype=np.float64))[0][1])
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        latencies_ms.append(elapsed_ms)
        y_true.append(int(row["label"]))
        y_prob.append(prob)
        y_pred.append(1 if prob >= 0.5 else 0)
        sources.append(
            "" if (not has_source or pd.isna(row["source"])) else str(row["source"]).strip()
        )
        categories.append(
            "" if (not has_category or pd.isna(row["category"])) else str(row["category"]).strip()
        )

    y_true_arr = np.asarray(y_true, dtype=np.int64)
    y_pred_arr = np.asarray(y_pred, dtype=np.int64)
    y_prob_arr = np.asarray(y_prob, dtype=np.float64)
    lat_arr = np.asarray(latencies_ms, dtype=np.float64)

    accuracy = float(accuracy_score(y_true_arr, y_pred_arr))
    precision = float(precision_score(y_true_arr, y_pred_arr, zero_division=0))
    recall = float(recall_score(y_true_arr, y_pred_arr, zero_division=0))
    f1 = float(f1_score(y_true_arr, y_pred_arr, zero_division=0))
    roc_auc = float(roc_auc_score(y_true_arr, y_prob_arr)) if len(np.unique(y_true_arr)) == 2 else 0.0
    cm = confusion_matrix(y_true_arr, y_pred_arr, labels=[0, 1])
    tn, fp, _fn, _tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    return {
        "metrics": {
            "dataset_size": len(df),
            "benign_count": int((y_true_arr == 0).sum()),
            "phishing_count": int((y_true_arr == 1).sum()),
            "accuracy": accuracy,
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "roc_auc": roc_auc,
            "false_positive_rate": fpr,
            "mean_latency_ms": float(np.mean(lat_arr)),
            "p50_latency_ms": float(np.percentile(lat_arr, 50)),
            "p95_latency_ms": float(np.percentile(lat_arr, 95)),
            "max_latency_ms": float(np.max(lat_arr)),
        },
        "confusion_matrix": cm,
        "y_true": y_true,
        "y_pred": y_pred,
        "sources": sources,
        "categories": categories,
    }


def _evaluate_real_holdout(real_df: pd.DataFrame, model: Any) -> dict[str, Any]:
    """Evaluate real-world holdout URLs plus dedicated Indian Portal specificity/FPR."""
    eval_res = _evaluate_url_dataframe(real_df, model)
    y_true = eval_res["y_true"]
    y_pred = eval_res["y_pred"]
    sources = eval_res["sources"]

    portal_idxs = [i for i, src in enumerate(sources) if src == "indian_portal"]
    portal_total = len(portal_idxs)
    portal_allowed = sum(1 for i in portal_idxs if y_pred[i] == 0)
    portal_flagged = portal_total - portal_allowed
    portal_specificity = (portal_allowed / portal_total) if portal_total > 0 else 0.0
    portal_fpr = (portal_flagged / portal_total) if portal_total > 0 else 0.0

    source_breakdown: list[dict[str, Any]] = []
    for src_key, display_name in (
        ("openphish", "OpenPhish Unseen Phishing"),
        ("urlhaus", "URLhaus Unseen Phishing"),
        ("phishing_database", "Phishing.Database Unseen Phishing"),
        ("phishunt", "Phishunt Unseen Phishing"),
        ("tranco", "Tranco Unseen Benign"),
        ("indian_portal", "Indian Bank/Gov/UPI Portals (Benign)"),
    ):
        idxs = [i for i, src in enumerate(sources) if src == src_key]
        if not idxs:
            continue
        correct = sum(1 for i in idxs if y_pred[i] == y_true[i])
        source_breakdown.append(
            {
                "key": src_key,
                "label": display_name,
                "total": len(idxs),
                "correct": correct,
                "rate": correct / len(idxs),
            }
        )

    return {
        "metrics": eval_res["metrics"],
        "confusion_matrix": eval_res["confusion_matrix"],
        "indian_portal": {
            "total": portal_total,
            "allowed": portal_allowed,
            "flagged": portal_flagged,
            "specificity": portal_specificity,
            "fpr": portal_fpr,
        },
        "source_breakdown": source_breakdown,
    }


def _render_markdown_report(
    metrics: dict[str, Any],
    category_rows: list[dict[str, Any]],
    sanitizer_rows: list[dict[str, Any]],
    metadata: dict[str, Any],
    real_holdout: dict[str, Any] | None = None,
) -> str:
    """Format benchmark results into presentation-ready Markdown tables."""
    san_passed = sum(1 for item in sanitizer_rows if item["passed"])
    model_version = str(metadata.get("version", "v1"))
    lines = [
        f"# PhishLens AI — Stage 1 Evaluation & Resilience Benchmark ({model_version})",
        "",
    ]

    if real_holdout is not None:
        rm = real_holdout["metrics"]
        ip = real_holdout["indian_portal"]
        lines.extend(
            [
                "## Real-World Holdout (Unseen OpenPhish/URLhaus + Tranco/Indian Portals)",
                "",
                "| Metric | Value |",
                "| :--- | :--- |",
                f"| Samples Evaluated | `{rm['dataset_size']}` (`{rm['phishing_count']}` phishing / `{rm['benign_count']}` benign) |",
                f"| Accuracy | `{rm['accuracy']:.4f}` ({rm['accuracy']:.2%}) |",
                f"| Precision | `{rm['precision']:.4f}` |",
                f"| Recall | `{rm['recall']:.4f}` ({rm['recall']:.2%}) |",
                f"| F1-Score | `{rm['f1']:.4f}` |",
                f"| ROC-AUC | `{rm['roc_auc']:.4f}` |",
                f"| False Positive Rate (FPR) | `{rm['false_positive_rate']:.4f}` ({rm['false_positive_rate']:.2%}) |",
                f"| Mean Stage 1 Latency | `{rm['mean_latency_ms']:.3f} ms` |",
                f"| P50 Latency | `{rm['p50_latency_ms']:.3f} ms` |",
                f"| P95 Latency | `{rm['p95_latency_ms']:.3f} ms` |",
                f"| Max Latency | `{rm['max_latency_ms']:.3f} ms` |",
                "",
                "### Indian Portal Benign Specificity / FPR (Held-Out Login & Portal URLs)",
                "",
                "| Metric | Value |",
                "| :--- | :--- |",
                f"| Indian Portals Tested | `{ip['total']}` |",
                f"| Safely Allowed | `{ip['allowed']}/{ip['total']}` |",
                f"| Falsely Flagged | `{ip['flagged']}/{ip['total']}` |",
                f"| Indian Portal Benign Specificity | `{ip['specificity']:.4f}` ({ip['specificity']:.2%}) |",
                f"| Indian Portal FPR | `{ip['fpr']:.4f}` ({ip['fpr']:.2%}) |",
                "",
                "### Real-World Source Breakdown",
                "",
                "| Source | Samples | Correctly Classified | Detection / Specificity Rate |",
                "| :--- | :---: | :---: | :---: |",
            ]
        )
        for src_row in real_holdout["source_breakdown"]:
            lines.append(
                f"| {src_row['label']} | {src_row['total']} | {src_row['correct']} | `{src_row['rate']:.2%}` |"
            )
        lines.append("")

    lines.extend(
        [
            "## (a) Synthetic DOM/UPI Quishing Baseline — Stage 1 ML Benchmark Metrics & Latency (100 Unseen Synthetic Samples)",
            "",
            "| Metric | Value |",
            "| :--- | :--- |",
            f"| Accuracy | `{metrics['accuracy']:.4f}` ({metrics['accuracy']:.2%}) |",
            f"| Precision | `{metrics['precision']:.4f}` |",
            f"| Recall | `{metrics['recall']:.4f}` ({metrics['recall']:.2%}) |",
            f"| F1-Score | `{metrics['f1']:.4f}` |",
            f"| ROC-AUC | `{metrics['roc_auc']:.4f}` |",
            f"| False Positive Rate (FPR) | `{metrics['false_positive_rate']:.4f}` ({metrics['false_positive_rate']:.2%}) |",
            f"| Mean End-to-End Latency | `{metrics['mean_latency_ms']:.3f} ms` |",
            f"| P50 Latency | `{metrics['p50_latency_ms']:.3f} ms` |",
            f"| P95 Latency | `{metrics['p95_latency_ms']:.3f} ms` |",
            f"| Max Latency | `{metrics['max_latency_ms']:.3f} ms` |",
            "",
            "## (b) Attack Category Breakdown (Synthetic DOM/UPI Quishing Baseline)",
            "",
            "| Category | Samples | Correctly Classified | Detection / Specificity Rate |",
            "| :--- | :---: | :---: | :---: |",
        ]
    )
    for cat in category_rows:
        lines.append(
            f"| {cat['label']} | {cat['total']} | {cat['correct']} | `{cat['rate']:.2%}` |"
        )

    lines.extend(
        [
            "",
            f"## (c) Sanitizer Prompt-Injection & PII Resilience ({san_passed}/{len(sanitizer_rows)} Passed)",
            "",
            "| Adversarial Case | Hidden Stripped | Redactions | Status |",
            "| :--- | :---: | :---: | :---: |",
        ]
    )
    for row in sanitizer_rows:
        status_str = "PASS" if row["passed"] else "FAIL"
        lines.append(
            f"| {row['name']} | `{row['hidden_text_removed']}` | "
            f"`{row['redaction_count']}` | **{status_str}** |"
        )

    lines.extend(
        [
            "",
            "## (d) Active Model Metadata",
            "",
            "| Field | Value |",
            "| :--- | :--- |",
            f"| Version | `{metadata.get('version', 'unknown')}` |",
            f"| SHA-256 | `{metadata.get('sha256', 'unknown')}` |",
            f"| scikit-learn Version | `{metadata.get('sklearn_version', 'unknown')}` |",
            f"| Python Version (Trained) | `{metadata.get('python_version', 'unknown')}` |",
            f"| Features | `{len(FEATURE_NAMES)}` |",
            "",
        ]
    )
    return "\n".join(lines)


def run_benchmark(
    benchmark_csv: Path = _DEFAULT_BENCHMARK_CSV,
    models_dir: Path = _DEFAULT_MODELS_DIR,
    reports_dir: Path = _DEFAULT_REPORTS_DIR,
    real_benchmark_csv: Path | None = _DEFAULT_REAL_BENCHMARK_CSV,
) -> dict[str, Any]:
    """Generate benchmark dataset, run synthetic + real holdout + sanitizer benchmarks, export reports."""
    df = generate_benchmark_dataset(output_path=benchmark_csv)

    model_path = models_dir / "model.pkl"
    metadata_path = models_dir / "metadata.json"
    metadata = _verify_model_sha256(model_path, metadata_path)
    model = joblib.load(model_path)

    # Warm up single end-to-end extraction + inference call before timing.
    warmup_vec = extract_feature_vector("https://warmup.example/check", use_whois=False)
    _ = model.predict_proba(np.asarray([warmup_vec], dtype=np.float64))

    syn_eval = _evaluate_url_dataframe(df, model)
    metrics = syn_eval["metrics"]
    cm = syn_eval["confusion_matrix"]
    y_true = syn_eval["y_true"]
    y_pred = syn_eval["y_pred"]
    categories = syn_eval["categories"]

    category_map = [
        ("standard_phishing", "Standard Phishing"),
        ("quishing_upi", "UPI Quishing Traps"),
        ("benign", "Legitimate Sites (Specificity)"),
    ]
    category_rows: list[dict[str, Any]] = []
    for key, display_name in category_map:
        idxs = [i for i, cat in enumerate(categories) if cat == key]
        correct = sum(1 for i in idxs if y_pred[i] == y_true[i])
        total = len(idxs)
        category_rows.append(
            {
                "key": key,
                "label": display_name,
                "total": total,
                "correct": correct,
                "rate": (correct / total) if total > 0 else 0.0,
            }
        )

    real_holdout: dict[str, Any] | None = None
    if real_benchmark_csv is not None and real_benchmark_csv.exists():
        real_df = pd.read_csv(real_benchmark_csv)
        if not real_df.empty:
            real_holdout = _evaluate_real_holdout(real_df, model)

    sanitizer_rows = run_sanitizer_benchmark()

    reports_dir.mkdir(parents=True, exist_ok=True)
    cm_path = reports_dir / "final_confusion_matrix.png"
    _save_final_confusion_matrix(
        cm, cm_path, float(metrics["accuracy"]), float(metrics["recall"]), float(metrics["false_positive_rate"])
    )

    md_path = reports_dir / "benchmark_results.md"
    md_content = _render_markdown_report(
        metrics,
        category_rows,
        sanitizer_rows,
        metadata,
        real_holdout=real_holdout,
    )
    md_path.write_text(md_content, encoding="utf-8")

    return {
        "metrics": metrics,
        "category_breakdown": category_rows,
        "real_holdout": real_holdout,
        "sanitizer_results": sanitizer_rows,
        "metadata": metadata,
        "confusion_matrix_path": str(cm_path),
        "report_path": str(md_path),
        "benchmark_csv_path": str(benchmark_csv),
        "real_benchmark_csv_path": (
            str(real_benchmark_csv)
            if real_benchmark_csv is not None and real_benchmark_csv.exists()
            else None
        ),
    }


def main() -> None:
    """CLI entry point for Stage 1 (synthetic + real holdout) & sanitizer benchmark."""
    parser = argparse.ArgumentParser(description="Run PhishLens AI Stage 1 & sanitizer benchmark.")
    parser.add_argument("--csv", type=Path, default=_DEFAULT_BENCHMARK_CSV)
    parser.add_argument("--real-csv", type=Path, default=_DEFAULT_REAL_BENCHMARK_CSV)
    parser.add_argument("--models-dir", type=Path, default=_DEFAULT_MODELS_DIR)
    parser.add_argument("--reports-dir", type=Path, default=_DEFAULT_REPORTS_DIR)
    args = parser.parse_args()

    res = run_benchmark(
        benchmark_csv=args.csv,
        models_dir=args.models_dir,
        reports_dir=args.reports_dir,
        real_benchmark_csv=args.real_csv,
    )
    m = res["metrics"]
    san_ok = sum(1 for r in res["sanitizer_results"] if r["passed"])
    san_total = len(res["sanitizer_results"])

    print(
        f"Synthetic Baseline: {res['benchmark_csv_path']} | samples={m['dataset_size']} | "
        f"model={res['metadata'].get('version')} | sha256={res['metadata'].get('sha256')}"
    )
    print(
        f"  Accuracy={m['accuracy']:.4f} | Precision={m['precision']:.4f} | "
        f"Recall={m['recall']:.4f} | F1={m['f1']:.4f} | ROC-AUC={m['roc_auc']:.4f} | "
        f"FPR={m['false_positive_rate']:.4f}"
    )
    print(
        f"  Latency (ms): mean={m['mean_latency_ms']:.3f} | "
        f"p50={m['p50_latency_ms']:.3f} | p95={m['p95_latency_ms']:.3f} | "
        f"max={m['max_latency_ms']:.3f}"
    )
    for cat in res["category_breakdown"]:
        print(f"    - {cat['label']}: {cat['correct']}/{cat['total']} ({cat['rate']:.2%})")

    real_holdout = res.get("real_holdout")
    if isinstance(real_holdout, dict):
        rm = real_holdout["metrics"]
        ip = real_holdout["indian_portal"]
        print(
            f"Real-World Holdout: {res['real_benchmark_csv_path']} | "
            f"samples={rm['dataset_size']} ({rm['phishing_count']} phish / {rm['benign_count']} benign)"
        )
        print(
            f"  Accuracy={rm['accuracy']:.4f} | Precision={rm['precision']:.4f} | "
            f"Recall={rm['recall']:.4f} | F1={rm['f1']:.4f} | ROC-AUC={rm['roc_auc']:.4f} | "
            f"FPR={rm['false_positive_rate']:.4f}"
        )
        print(
            f"  Indian Portal Specificity: {ip['allowed']}/{ip['total']} "
            f"({ip['specificity']:.2%}) | Indian Portal FPR={ip['fpr']:.4f}"
        )
        print(
            f"  Latency (ms): mean={rm['mean_latency_ms']:.3f} | "
            f"p50={rm['p50_latency_ms']:.3f} | p95={rm['p95_latency_ms']:.3f} | "
            f"max={rm['max_latency_ms']:.3f}"
        )
        for src_row in real_holdout["source_breakdown"]:
            print(
                f"    - {src_row['label']}: {src_row['correct']}/{src_row['total']} "
                f"({src_row['rate']:.2%})"
            )

    print(f"Sanitizer Adversarial Resilience: {san_ok}/{san_total} cases passed (100% target)")
    print(f"Reports exported: {res['confusion_matrix_path']} and {res['report_path']}")


if __name__ == "__main__":
    main()


# Coded so far: Built Week 4 100-sample benchmark.py evaluating Stage 1 ML accuracy, per-sample latency, and 16 adversarial sanitizer cases.
