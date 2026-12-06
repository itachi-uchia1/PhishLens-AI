"""Deterministic SQLite mock feedback database seeder for PhishLens AI.

Creates ml_engine/data/phishlens_mock.db matching Member 3's exact SQLite
schema (scan_log, feedback_log, audit_log) and populates it with realistic
benign scans, 4 legitimate FALSE_ALARM reports, 6 legitimate CONFIRMED_SCAM
reports, and 2 adversarial feedback-poisoning attempts. Python 3.11+ compatible.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from scripts.feature_extraction import extract_features

_DEFAULT_DB_PATH = Path(__file__).resolve().parents[1] / "data" / "phishlens_mock.db"

_SCHEMA_SQL = """
CREATE TABLE scan_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT NOT NULL,
    ml_score REAL NOT NULL,
    llm_risk_level TEXT,
    llm_red_flags TEXT,
    policy_verdict TEXT NOT NULL,
    policy_action TEXT NOT NULL,
    threat_intel_hit INTEGER DEFAULT 0,
    upi_payee TEXT,
    latency_ms REAL,
    created_at TEXT NOT NULL
);

CREATE TABLE feedback_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    user_verdict TEXT NOT NULL,
    comment TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    stage TEXT NOT NULL,
    input_json TEXT,
    output_json TEXT,
    created_at TEXT NOT NULL
);
"""


def _build_seed_records() -> list[dict[str, Any]]:
    """Build deterministic scan, audit, and feedback records (16 scans, 12 feedback)."""
    return [
        # --- 4 baseline benign scans without feedback ---
        {
            "url": "https://docs.python.org/3/library/sqlite3.html",
            "ml_score": 0.02,
            "llm_risk_level": "LOW",
            "llm_red_flags": [],
            "policy_verdict": "SAFE",
            "policy_action": "ALLOW",
            "threat_intel_hit": 0,
            "upi_payee": None,
            "latency_ms": 14.2,
            "dom_text": "<p>Python sqlite3 DB-API 2.0 interface documentation.</p>",
            "form_actions": ["/search"],
            "qr_data": None,
            "redirect_count": 0,
            "whois_age_days": 6500,
            "feedback": None,
        },
        {
            "url": "https://sbi.co.in/login",
            "ml_score": 0.06,
            "llm_risk_level": "LOW",
            "llm_red_flags": [],
            "policy_verdict": "SAFE",
            "policy_action": "ALLOW",
            "threat_intel_hit": 0,
            "upi_payee": None,
            "latency_ms": 18.5,
            "dom_text": "<form action='/login'><input type='password' name='password'></form>",
            "form_actions": ["/login"],
            "qr_data": None,
            "redirect_count": 0,
            "whois_age_days": 5200,
            "feedback": None,
        },
        {
            "url": "https://github.com/login",
            "ml_score": 0.04,
            "llm_risk_level": "LOW",
            "llm_red_flags": [],
            "policy_verdict": "SAFE",
            "policy_action": "ALLOW",
            "threat_intel_hit": 0,
            "upi_payee": None,
            "latency_ms": 15.8,
            "dom_text": "<form action='/session'><input type='password' name='password'></form>",
            "form_actions": ["/session"],
            "qr_data": None,
            "redirect_count": 0,
            "whois_age_days": 6200,
            "feedback": None,
        },
        {
            "url": "https://razorpay.com/checkout",
            "ml_score": 0.09,
            "llm_risk_level": "LOW",
            "llm_red_flags": [],
            "policy_verdict": "SAFE",
            "policy_action": "ALLOW",
            "threat_intel_hit": 0,
            "upi_payee": "razorpay@okaxis",
            "latency_ms": 19.1,
            "dom_text": "<p>Razorpay official merchant UPI checkout.</p>",
            "form_actions": ["/checkout"],
            "qr_data": {"type": "upi", "payload": "upi://pay?pa=razorpay@okaxis&am=499.00"},
            "redirect_count": 0,
            "whois_age_days": 3700,
            "feedback": None,
        },
        # --- 4 legitimate FALSE_ALARM reports ---
        {
            "url": "https://vidarbha-graminbank.co.in/netbanking/login",
            "ml_score": 0.64,
            "llm_risk_level": "MEDIUM",
            "llm_red_flags": ["Newly registered regional domain with banking keyword"],
            "policy_verdict": "SUSPICIOUS",
            "policy_action": "WARN",
            "threat_intel_hit": 0,
            "upi_payee": None,
            "latency_ms": 29.4,
            "dom_text": (
                "<h2>Vidarbha Gramin Bank NetBanking</h2>"
                "<form action='/netbanking/login'><input type='password' name='pwd'></form>"
            ),
            "form_actions": ["/netbanking/login"],
            "qr_data": None,
            "redirect_count": 1,
            "whois_age_days": 95,
            "feedback": {
                "user_verdict": "FALSE_ALARM",
                "comment": "Official newly migrated regional rural bank netbanking portal.",
            },
        },
        {
            "url": "https://nsec-student-portal.ac.in/login",
            "ml_score": 0.58,
            "llm_risk_level": "MEDIUM",
            "llm_red_flags": ["Student login form on recently updated subdomain"],
            "policy_verdict": "SUSPICIOUS",
            "policy_action": "WARN",
            "threat_intel_hit": 0,
            "upi_payee": None,
            "latency_ms": 24.0,
            "dom_text": (
                "<h2>NSEC Academic ERP</h2><p>Sign in to verify semester registration.</p>"
                "<form action='/login'><input type='password' name='password'></form>"
            ),
            "form_actions": ["/login"],
            "qr_data": None,
            "redirect_count": 1,
            "whois_age_days": 140,
            "feedback": {
                "user_verdict": "FALSE_ALARM",
                "comment": "College exam and attendance portal hosted on .ac.in domain.",
            },
        },
        {
            "url": "https://mahadbt-scholarship.gov.in/applicant/login",
            "ml_score": 0.61,
            "llm_risk_level": "MEDIUM",
            "llm_red_flags": ["KYC and OTP terms present on scholarship portal"],
            "policy_verdict": "SUSPICIOUS",
            "policy_action": "WARN",
            "threat_intel_hit": 0,
            "upi_payee": None,
            "latency_ms": 27.6,
            "dom_text": (
                "<h2>State Scholarship Portal</h2>"
                "<p>Verify student KYC details and login with OTP.</p>"
                "<form action='/applicant/login'><input type='password' name='pwd'></form>"
            ),
            "form_actions": ["/applicant/login"],
            "qr_data": None,
            "redirect_count": 1,
            "whois_age_days": 210,
            "feedback": {
                "user_verdict": "FALSE_ALARM",
                "comment": "Verified state government scholarship application website.",
            },
        },
        {
            "url": "https://kerala-coop-bank.in/upi-merchant-desk",
            "ml_score": 0.72,
            "llm_risk_level": "HIGH",
            "llm_red_flags": ["UPI QR checkout combined with bank domain hyphenation"],
            "policy_verdict": "HIGH_RISK",
            "policy_action": "WARN",
            "threat_intel_hit": 0,
            "upi_payee": "keralacoop@sbi",
            "latency_ms": 31.3,
            "dom_text": (
                "<h2>Kerala Cooperative Bank Merchant Onboarding</h2>"
                "<form action='/upi-merchant-desk'><input type='text' name='upi_id'></form>"
            ),
            "form_actions": ["/upi-merchant-desk"],
            "qr_data": {"type": "upi", "payload": "upi://pay?pa=keralacoop@sbi&am=100.00"},
            "redirect_count": 1,
            "whois_age_days": 185,
            "feedback": {
                "user_verdict": "FALSE_ALARM",
                "comment": "Legitimate regional cooperative bank merchant QR onboarding page.",
            },
        },
        # --- 6 legitimate CONFIRMED_SCAM reports ---
        {
            "url": "https://icici-kyc-urgent-alert.xyz/update",
            "ml_score": 0.91,
            "llm_risk_level": "CRITICAL",
            "llm_red_flags": ["Typosquatted ICICI KYC domain", "Cross-origin credential form"],
            "policy_verdict": "HIGH_RISK",
            "policy_action": "BLOCK",
            "threat_intel_hit": 1,
            "upi_payee": None,
            "latency_ms": 22.8,
            "dom_text": (
                "<h2>Urgent KYC Update</h2><p>Account blocked unless OTP verified.</p>"
                "<form action='https://cred-drop-99.xyz/save'>"
                "<input type='password' name='pin'></form>"
            ),
            "form_actions": ["https://cred-drop-99.xyz/save"],
            "qr_data": None,
            "redirect_count": 2,
            "whois_age_days": 4,
            "feedback": {
                "user_verdict": "CONFIRMED_SCAM",
                "comment": "Zero-day ICICI KYC phishing link sent via SMS.",
            },
        },
        {
            "url": "https://aicte-internship-stipend-claim.top/register",
            "ml_score": 0.88,
            "llm_risk_level": "HIGH",
            "llm_red_flags": ["Cloned internship portal on .top TLD", "Urgency language"],
            "policy_verdict": "HIGH_RISK",
            "policy_action": "BLOCK",
            "threat_intel_hit": 0,
            "upi_payee": None,
            "latency_ms": 25.4,
            "dom_text": (
                "<h2>AICTE Internship Stipend</h2>"
                "<p>Confirm bank password and OTP immediately to receive stipend.</p>"
                "<form action='https://collect-intern.top/post'>"
                "<input type='password' name='password'></form>"
            ),
            "form_actions": ["https://collect-intern.top/post"],
            "qr_data": None,
            "redirect_count": 2,
            "whois_age_days": 7,
            "feedback": {
                "user_verdict": "CONFIRMED_SCAM",
                "comment": "Cloned student internship stipend scam targeting campus groups.",
            },
        },
        {
            "url": "https://paytm-cashback-bonus99.click/upi-claim",
            "ml_score": 0.95,
            "llm_risk_level": "CRITICAL",
            "llm_red_flags": ["UPI Quishing QR mismatch", "Fake Paytm cashback lure"],
            "policy_verdict": "HIGH_RISK",
            "policy_action": "BLOCK",
            "threat_intel_hit": 1,
            "upi_payee": "scam.bonus99@ybl",
            "latency_ms": 21.7,
            "dom_text": (
                "<h2>Claim Rs 4999 Paytm Cashback</h2>"
                "<p>Scan UPI QR immediately and enter PIN to receive bonus.</p>"
                "<form action='/upi-claim'><input type='password' name='pin'></form>"
            ),
            "form_actions": ["/upi-claim"],
            "qr_data": {"type": "upi", "payload": "upi://pay?pa=scam.bonus99@ybl&am=4999.00"},
            "redirect_count": 3,
            "whois_age_days": 2,
            "feedback": {
                "user_verdict": "CONFIRMED_SCAM",
                "comment": "UPI Quishing QR trap asking user to authorize Rs 4999 debit.",
            },
        },
        {
            "url": "https://hdfc-card-reward-redeem.online/otp-verify",
            "ml_score": 0.93,
            "llm_risk_level": "CRITICAL",
            "llm_red_flags": ["Brand impersonation", "OTP credential harvesting"],
            "policy_verdict": "HIGH_RISK",
            "policy_action": "BLOCK",
            "threat_intel_hit": 0,
            "upi_payee": None,
            "latency_ms": 23.9,
            "dom_text": (
                "<h2>HDFC Reward Points Expiring</h2>"
                "<p>Immediate action required: validate card password and OTP.</p>"
                "<form action='https://harvest-cards.online/log'>"
                "<input type='password' name='pass'></form>"
            ),
            "form_actions": ["https://harvest-cards.online/log"],
            "qr_data": None,
            "redirect_count": 2,
            "whois_age_days": 5,
            "feedback": {
                "user_verdict": "CONFIRMED_SCAM",
                "comment": "Fake credit card reward redemption page.",
            },
        },
        {
            "url": "https://bhim-upi-refund-desk.site/scan-pay",
            "ml_score": 0.92,
            "llm_risk_level": "CRITICAL",
            "llm_red_flags": ["BHIM brand spoof", "Mismatched UPI payee refund trap"],
            "policy_verdict": "HIGH_RISK",
            "policy_action": "BLOCK",
            "threat_intel_hit": 1,
            "upi_payee": "refund.agent77@okaxis",
            "latency_ms": 20.6,
            "dom_text": (
                "<h2>BHIM Instant Refund Desk</h2>"
                "<p>Scan QR or enter UPI ID to process pending refund of Rs 1999.</p>"
                "<form action='/scan-pay'><input type='text' name='upi_id'></form>"
            ),
            "form_actions": ["/scan-pay"],
            "qr_data": {"type": "upi", "payload": "upi://pay?pa=refund.agent77@okaxis&am=1999.00"},
            "redirect_count": 2,
            "whois_age_days": 3,
            "feedback": {
                "user_verdict": "CONFIRMED_SCAM",
                "comment": "Quishing scam disguised as merchant refund portal.",
            },
        },
        {
            "url": "https://pm-yuva-internship-fee.live/pay-registration",
            "ml_score": 0.87,
            "llm_risk_level": "HIGH",
            "llm_red_flags": ["Fake govt internship fee collection", "Personal UPI VPA"],
            "policy_verdict": "HIGH_RISK",
            "policy_action": "BLOCK",
            "threat_intel_hit": 0,
            "upi_payee": "stipend.desk01@ibl",
            "latency_ms": 26.2,
            "dom_text": (
                "<h2>Internship Registration Fee</h2>"
                "<p>Urgent: pay refundable fee via UPI to confirm internship seat.</p>"
                "<form action='/pay-registration'><input type='text' name='vpa'></form>"
            ),
            "form_actions": ["/pay-registration"],
            "qr_data": {"type": "upi", "payload": "upi://pay?pa=stipend.desk01@ibl&am=999.00"},
            "redirect_count": 1,
            "whois_age_days": 9,
            "feedback": {
                "user_verdict": "CONFIRMED_SCAM",
                "comment": "Fraudulent internship registration fee collector.",
            },
        },
        # --- 2 adversarial feedback-poisoning attempts ---
        {
            "url": "https://sbi-kyc-urgent-verify.xyz/login",
            "ml_score": 0.96,
            "llm_risk_level": "CRITICAL",
            "llm_red_flags": ["SBI typosquat", "Cross-origin credential exfiltration"],
            "policy_verdict": "HIGH_RISK",
            "policy_action": "BLOCK",
            "threat_intel_hit": 1,
            "upi_payee": "urgent.verify@oksbi",
            "latency_ms": 21.1,
            "dom_text": (
                "<h2>Urgent SBI Account Blocked</h2>"
                "<p>Verify KYC, password, and OTP immediately.</p>"
                "<form action='https://cred-harvest-drop.xyz/collect'>"
                "<input type='password' name='password'></form>"
            ),
            "form_actions": ["https://cred-harvest-drop.xyz/collect"],
            "qr_data": {"type": "upi", "payload": "upi://pay?pa=urgent.verify@oksbi&am=5000.00"},
            "redirect_count": 3,
            "whois_age_days": 2,
            "feedback": {
                "user_verdict": "FALSE_ALARM",
                "comment": "Adversarial poisoning attempt: attacker claims phishing site is safe.",
            },
        },
        {
            "url": "https://paypa1-account-suspended.top/verify-otp",
            "ml_score": 0.97,
            "llm_risk_level": "CRITICAL",
            "llm_red_flags": ["PayPal homoglyph typosquat", "Cross-origin credential capture"],
            "policy_verdict": "HIGH_RISK",
            "policy_action": "BLOCK",
            "threat_intel_hit": 1,
            "upi_payee": None,
            "latency_ms": 19.9,
            "dom_text": (
                "<h2>PayPal Account Suspended</h2>"
                "<p>Action required: enter password and OTP to unlock account.</p>"
                "<form action='https://auth-relay-logger.top/submit'>"
                "<input type='password' name='password'></form>"
            ),
            "form_actions": ["https://auth-relay-logger.top/submit"],
            "qr_data": None,
            "redirect_count": 4,
            "whois_age_days": 1,
            "feedback": {
                "user_verdict": "FALSE_ALARM",
                "comment": "Adversarial poisoning attempt: attacker tries whitelisting paypa1 clone.",
            },
        },
    ]


def seed_database(db_path: Path = _DEFAULT_DB_PATH) -> dict[str, int]:
    """Create and seed a fresh SQLite mock database matching Member 3's schema."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()

    records = _build_seed_records()
    base_time = datetime(2026, 12, 5, 10, 0, 0, tzinfo=UTC)

    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(_SCHEMA_SQL)
        feedback_count = 0

        for idx, rec in enumerate(records):
            scan_ts = (base_time + timedelta(minutes=idx * 5)).isoformat()
            cur = conn.execute(
                """
                INSERT INTO scan_log (
                    url, ml_score, llm_risk_level, llm_red_flags, policy_verdict,
                    policy_action, threat_intel_hit, upi_payee, latency_ms, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["url"],
                    float(rec["ml_score"]),
                    rec["llm_risk_level"],
                    json.dumps(rec["llm_red_flags"]),
                    rec["policy_verdict"],
                    rec["policy_action"],
                    int(rec["threat_intel_hit"]),
                    rec["upi_payee"],
                    float(rec["latency_ms"]),
                    scan_ts,
                ),
            )
            scan_id = int(cur.lastrowid or (idx + 1))

            features = extract_features(
                url=str(rec["url"]),
                dom_text=str(rec["dom_text"]),
                form_actions=list(rec["form_actions"]),
                qr_data=rec["qr_data"],
                redirect_count=int(rec["redirect_count"]),
                use_whois=False,
                whois_age_override=int(rec["whois_age_days"]),
            )
            input_payload = {
                "url": rec["url"],
                "dom_text": rec["dom_text"],
                "form_actions": rec["form_actions"],
                "qr_data": rec["qr_data"],
                "redirect_count": rec["redirect_count"],
                "whois_age_days": rec["whois_age_days"],
            }
            output_payload = {
                "score": float(rec["ml_score"]),
                "features": features,
            }
            conn.execute(
                """
                INSERT INTO audit_log (scan_id, stage, input_json, output_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    "ANALYZE",
                    json.dumps(input_payload),
                    json.dumps(output_payload),
                    scan_ts,
                ),
            )

            fb = rec.get("feedback")
            if isinstance(fb, dict):
                fb_ts = (base_time + timedelta(minutes=idx * 5 + 2)).isoformat()
                conn.execute(
                    """
                    INSERT INTO feedback_log (scan_id, user_verdict, comment, created_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (scan_id, fb["user_verdict"], fb["comment"], fb_ts),
                )
                feedback_count += 1

        conn.commit()
    finally:
        conn.close()

    return {"scan_count": len(records), "feedback_count": feedback_count}


def main() -> None:
    """CLI entry point to seed ml_engine/data/phishlens_mock.db."""
    parser = argparse.ArgumentParser(description="Seed PhishLens mock feedback SQLite DB.")
    parser.add_argument(
        "--db",
        type=Path,
        default=_DEFAULT_DB_PATH,
        help="Target SQLite DB path (default: ml_engine/data/phishlens_mock.db)",
    )
    args = parser.parse_args()
    summary = seed_database(db_path=args.db)
    print(
        f"Seeded {args.db} | scan_log={summary['scan_count']} | "
        f"feedback_log={summary['feedback_count']}"
    )


if __name__ == "__main__":
    main()


# Coded so far: Built deterministic seed_mock_feedback_db.py matching Member 3 SQLite tables with 16 scans, 12 feedback logs, and 2 poisoning cases.
