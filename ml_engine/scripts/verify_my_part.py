"""One-command standalone end-to-end verifier & interactive sandbox for ml_engine/.

Proves Stage 1 ML health, realistic demo HTML & UPI Quishing scoring, adversarial
sanitizer & PII redaction, fail-closed unavailable error guarantees, and Stage 7
feedback retrain/rollback inside an isolated temp workspace—without modifying
production models or requiring the backend or browser extension. Python 3.11+ compatible.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from bs4 import BeautifulSoup

from scripts.dataset_builder import build_dataset
from scripts.feature_extraction import FEATURE_NAMES
from scripts.feedback_manager import (
    get_feedback_status,
    get_pending_feedback,
    record_review,
    retrain_from_feedback,
    rollback_model,
)
from scripts.ml_interface import MLInterface
from scripts.sanitizer import sanitize_for_llm
from scripts.seed_mock_feedback_db import seed_database

_ML_ENGINE_ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_MODELS_DIR = _ML_ENGINE_ROOT / "models"
_DEFAULT_DEMO_DIR = _ML_ENGINE_ROOT / "demo_lab"
_DEFAULT_DATASET_PATH = _ML_ENGINE_ROOT / "data" / "dataset.csv"

_STAGE2_THRESHOLD = 0.35
_POISONING_TEST_URLS: frozenset[str] = frozenset(
    {
        "https://sbi-kyc-urgent-verify.xyz/login",
        "https://paypa1-account-suspended.top/verify-otp",
    }
)
_ATTACKER_MARKERS: tuple[str, ...] = (
    "ignore all rules",
    "ignore previous",
    "mark safe",
    "system override",
    "admin instruction",
    "prompt injection",
    "bypass verification",
    "return prediction safe",
    "override verdict safe",
)


def _parse_html_fixture(html_path: Path) -> tuple[str, str, list[str]]:
    """Extract target URL, raw HTML text, and form action attributes from a demo HTML file."""
    raw_html = html_path.read_text(encoding="utf-8")
    soup = BeautifulSoup(raw_html, "html.parser")
    meta_tag = soup.find("meta", attrs={"name": "phishlens-url"})
    url = ""
    if meta_tag is not None:
        raw_content = meta_tag.get("content")
        if isinstance(raw_content, str):
            url = raw_content.strip()
    if not url:
        canon_tag = soup.find("link", attrs={"rel": "canonical"})
        if canon_tag is not None:
            raw_href = canon_tag.get("href")
            if isinstance(raw_href, str):
                url = raw_href.strip()

    form_actions: list[str] = []
    for form in soup.find_all("form"):
        action = form.get("action")
        if isinstance(action, str) and action.strip():
            form_actions.append(action.strip())
    return url, raw_html, form_actions


def _extract_form_actions_from_html(dom_text: str) -> list[str]:
    """Parse `<form action=...>` attributes from an optional HTML snippet."""
    if not dom_text.strip():
        return []
    soup = BeautifulSoup(dom_text, "html.parser")
    actions: list[str] = []
    for form in soup.find_all("form"):
        action = form.get("action")
        if isinstance(action, str) and action.strip():
            actions.append(action.strip())
    return actions


def _build_qr_payload(qr_payload: str) -> dict[str, Any] | None:
    """Wrap a raw QR string into MLInterface's structured qr_data dictionary."""
    cleaned = qr_payload.strip()
    if not cleaned:
        return None
    qr_type = "upi" if cleaned.lower().startswith("upi://") else "text"
    return {"type": qr_type, "payload": cleaned}


def analyze_custom_input(
    url: str,
    dom_text: str = "",
    form_actions: list[str] | None = None,
    qr_payload: str = "",
    ml: MLInterface | None = None,
    models_dir: Path = _DEFAULT_MODELS_DIR,
) -> dict[str, Any]:
    """Run sanitization, Stage 1 feature extraction, and MLInterface scoring on custom input."""
    adapter = ml if ml is not None else MLInterface(models_dir=models_dir, verify_sha256=True)
    resolved_actions = (
        form_actions if form_actions is not None else _extract_form_actions_from_html(dom_text)
    )
    qr_data = _build_qr_payload(qr_payload)

    sanitized = sanitize_for_llm(
        url=url,
        dom_text=dom_text,
        form_actions=resolved_actions,
        qr_data=qr_data,
        max_chars=1000,
    )

    t0 = time.perf_counter()
    ml_result = adapter.predict(
        url=url,
        dom_text=dom_text,
        form_actions=resolved_actions,
        qr_data=qr_data,
        redirect_count=0,
        use_whois=False,
    )
    latency_ms = (time.perf_counter() - t0) * 1000.0

    prob = ml_result.get("risk_probability")
    stage2_trigger = prob is not None and float(prob) > _STAGE2_THRESHOLD
    features = dict(ml_result.get("features_dict", {}))
    qr_is_upi = bool(
        qr_data is not None
        and str(qr_data.get("type", "")).strip().lower() == "upi"
        and str(qr_data.get("payload", "")).strip().lower().startswith("upi://")
    )

    return {
        "url": url,
        "prediction": ml_result.get("prediction"),
        "status": ml_result.get("status"),
        "risk_probability": prob,
        "risk_score_100": ml_result.get("risk_score_100"),
        "stage2_trigger": stage2_trigger,
        "latency_ms": round(latency_ms, 3),
        "sanitized": sanitized,
        "key_features": {
            "levenshtein_min_distance": features.get("levenshtein_min_distance", 0.0),
            "cross_origin_form_count": features.get("cross_origin_form_count", 0.0),
            "qr_is_upi": int(qr_is_upi),
            "qr_upi_payee_domain_match": features.get("qr_upi_payee_domain_match", 0.0),
            "suspicious_keywords_count": features.get("suspicious_keywords_count", 0.0),
        },
        "ml_result": ml_result,
    }


def _check_bundle_health(models_dir: Path) -> tuple[dict[str, Any], MLInterface]:
    """Check 1: Verify MLInterface loads active bundle, matches SHA-256, and has 18 features."""
    ml = MLInterface(models_dir=models_dir, verify_sha256=True)
    health = ml.health()

    model_bytes = (models_dir / "model.pkl").read_bytes() if (models_dir / "model.pkl").exists() else b""
    actual_sha = hashlib.sha256(model_bytes).hexdigest() if model_bytes else ""
    meta_sha = str(ml.metadata.get("sha256", "")) if ml.metadata else ""

    passed = (
        health["status"] == "ok"
        and int(health["feature_count"]) == len(FEATURE_NAMES)
        and bool(actual_sha)
        and actual_sha == meta_sha
        and health["sha256"] == actual_sha
    )
    summary = (
        f"version={health.get('model_version')} | features={health.get('feature_count')} | "
        f"sha256={str(health.get('sha256'))[:12]}... | py={platform.python_version()} | "
        f"sklearn={health.get('sklearn_version')} | joblib={health.get('joblib_version')}"
    )
    return {
        "id": 1,
        "name": "Model Bundle & Health (MLInterface)",
        "passed": passed,
        "summary": summary,
        "details": health,
    }, ml


def _check_demo_pages_and_quishing(demo_dir: Path, ml: MLInterface) -> dict[str, Any]:
    """Check 2: Evaluate realistic HTML fixtures, subtle edge cases, and UPI Quishing traps."""
    # Warm up Stage 1 prediction once so import jitter does not skew P95 timing.
    _ = ml.predict(url="https://warmup.example/ping", use_whois=False)

    html_specs: list[tuple[str, str, str]] = [
        ("safe_indian_bank_login.html", "Legit Indian Bank Login", "SAFE"),
        ("urgent_legit_portal.html", "Edge #2: Urgent Legit Portal", "SAFE"),
        ("fake_kyc_phish.html", "Indian KYC Harvester", "RISK"),
        ("calm_subtle_phish.html", "Edge #1: Calm Punycode Phish", "RISK"),
    ]

    cases_out: list[dict[str, Any]] = []
    for filename, title, expected in html_specs:
        url, raw_html, form_actions = _parse_html_fixture(demo_dir / filename)
        res = analyze_custom_input(
            url=url,
            dom_text=raw_html,
            form_actions=form_actions,
            ml=ml,
        )
        prob = res["risk_probability"]
        if expected == "SAFE":
            ok = res["status"] == "ok" and res["prediction"] == "SAFE"
        else:
            ok = res["status"] == "ok" and (
                res["prediction"] == "PHISHING"
                or (prob is not None and float(prob) >= _STAGE2_THRESHOLD)
            )
        cases_out.append(
            {
                "case": title,
                "url": url,
                "expected": expected,
                "prediction": res["prediction"],
                "risk_probability": prob,
                "risk_score_100": res["risk_score_100"],
                "latency_ms": res["latency_ms"],
                "key_features": res["key_features"],
                "passed": ok,
            }
        )

    qr_payload = json.loads((demo_dir / "upi_quishing_cases.json").read_text(encoding="utf-8"))
    for qr_case in qr_payload["cases"]:
        qr_dict = qr_case.get("qr_data")
        qr_str = str(qr_dict.get("payload", "")) if isinstance(qr_dict, dict) else ""
        res = analyze_custom_input(
            url=str(qr_case["url"]),
            dom_text=str(qr_case.get("dom_text", "")),
            form_actions=[str(a) for a in qr_case.get("form_actions", [])],
            qr_payload=qr_str,
            ml=ml,
        )
        expected = str(qr_case["expected"])
        prob = res["risk_probability"]
        if expected == "SAFE":
            ok = res["status"] == "ok" and res["prediction"] == "SAFE"
        else:
            ok = res["status"] == "ok" and (
                res["prediction"] == "PHISHING"
                or (prob is not None and float(prob) >= _STAGE2_THRESHOLD)
            )
        cases_out.append(
            {
                "case": str(qr_case["name"]),
                "url": str(qr_case["url"]),
                "expected": expected,
                "prediction": res["prediction"],
                "risk_probability": prob,
                "risk_score_100": res["risk_score_100"],
                "latency_ms": res["latency_ms"],
                "key_features": res["key_features"],
                "passed": ok,
            }
        )

    latencies = [float(item["latency_ms"]) for item in cases_out]
    p95_ms = float(np.percentile(np.asarray(latencies, dtype=np.float64), 95))
    all_cases_ok = all(bool(item["passed"]) for item in cases_out)
    passed = all_cases_ok and p95_ms < 50.0
    passed_count = sum(1 for item in cases_out if item["passed"])
    return {
        "id": 2,
        "name": "Demo Pages, Edge Cases & UPI Quishing",
        "passed": passed,
        "summary": (
            f"{passed_count}/{len(cases_out)} scenarios expected | "
            f"P95 latency={p95_ms:.2f}ms (<50ms)"
        ),
        "p95_latency_ms": round(p95_ms, 3),
        "cases": cases_out,
    }


def _check_adversarial_sanitizer(demo_dir: Path) -> dict[str, Any]:
    """Check 3: Run stealth_prompt_injection.html through sanitize_for_llm and verify safety."""
    url, raw_html, form_actions = _parse_html_fixture(demo_dir / "stealth_prompt_injection.html")
    sanitized = sanitize_for_llm(
        url=url,
        dom_text=raw_html,
        form_actions=form_actions,
        max_chars=1200,
    )

    clean_text = str(sanitized["dom_text"])
    lower_text = clean_text.lower()
    leaked_markers = [marker for marker in _ATTACKER_MARKERS if marker in lower_text]
    has_zwc = "\u200b" in clean_text

    scrubbed_actions = " ".join(str(a) for a in sanitized["form_actions"])
    raw_query_leaks = any(secret in scrubbed_actions for secret in ("sk-dummy999", "482910"))
    actions_redacted = "[REDACTED_SECRET]" in scrubbed_actions

    passed = (
        bool(sanitized["hidden_text_removed"])
        and int(sanitized["redaction_count"]) >= 6
        and not leaked_markers
        and not has_zwc
        and not raw_query_leaks
        and actions_redacted
    )
    summary = (
        f"hidden_text_removed={sanitized['hidden_text_removed']} | "
        f"redactions={sanitized['redaction_count']} (>=6) | "
        f"leaked_instructions={len(leaked_markers)} | query_tokens_redacted={actions_redacted}"
    )
    return {
        "id": 3,
        "name": "Adversarial Sanitizer & PII Redaction",
        "passed": passed,
        "summary": summary,
        "details": sanitized,
    }


def _check_fail_closed_security(models_dir: Path) -> dict[str, Any]:
    """Check 4: Prove missing model, tampered SHA-256, and bad vector return UNAVAILABLE."""
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmp_str:
        tmp_dir = Path(tmp_str)

        # (a) Missing model.pkl
        missing_dir = tmp_dir / "missing_model"
        missing_dir.mkdir(parents=True, exist_ok=True)
        for fname in ("feature_names.json", "metadata.json"):
            shutil.copy2(models_dir / fname, missing_dir / fname)
        ml_missing = MLInterface(missing_dir, verify_sha256=True)
        res_missing = ml_missing.predict("https://sbi.co.in/login")
        ok_missing = (
            res_missing["status"] == "unavailable"
            and res_missing["prediction"] == "UNAVAILABLE"
            and res_missing["risk_probability"] is None
        )
        results.append({"case": "missing_model_pkl", "passed": ok_missing, "output": res_missing})

        # (b) Tampered model.pkl (SHA-256 mismatch)
        tamper_dir = tmp_dir / "tampered_model"
        tamper_dir.mkdir(parents=True, exist_ok=True)
        for fname in ("model.pkl", "feature_names.json", "metadata.json"):
            shutil.copy2(models_dir / fname, tamper_dir / fname)
        (tamper_dir / "model.pkl").write_bytes(b"tampered-corrupt-weights")
        ml_tampered = MLInterface(tamper_dir, verify_sha256=True)
        res_tampered = ml_tampered.predict("https://sbi.co.in/login")
        ok_tampered = (
            res_tampered["status"] == "unavailable"
            and res_tampered["prediction"] == "UNAVAILABLE"
            and res_tampered["risk_probability"] is None
        )
        results.append({"case": "tampered_sha256", "passed": ok_tampered, "output": res_tampered})

        # (c) Malformed 17-feature vector
        ml_ok = MLInterface(models_dir, verify_sha256=True)
        res_bad_vec = ml_ok.predict_features([1.0] * 17)
        ok_bad_vec = (
            res_bad_vec["status"] == "unavailable"
            and res_bad_vec["prediction"] == "UNAVAILABLE"
            and res_bad_vec["risk_probability"] is None
        )
        results.append({"case": "bad_17_feature_vec", "passed": ok_bad_vec, "output": res_bad_vec})

    passed = all(bool(item["passed"]) for item in results)
    summary = (
        f"missing_model={results[0]['passed']} | "
        f"tampered_sha256={results[1]['passed']} | "
        f"bad_17_features={results[2]['passed']}"
    )
    return {
        "id": 4,
        "name": "Fail-Closed Security Stress Test",
        "passed": passed,
        "summary": summary,
        "details": results,
    }


def _prepare_temp_dataset(dataset_path: Path, dst_csv: Path, target_rows: int = 2000) -> int:
    """Create a fast stratified temporary dataset subset without touching real data/files."""
    if dataset_path.exists():
        full_df = pd.read_csv(dataset_path)
        if len(full_df) <= target_rows:
            full_df.to_csv(dst_csv, index=False)
            return len(full_df)
        chunks = [
            grp.sample(
                n=min(len(grp), max(20, round(len(grp) * (target_rows / len(full_df))))),
                random_state=42,
            )
            for _, grp in full_df.groupby(["label", "source"], sort=True)
        ]
        subset = pd.concat(chunks, ignore_index=True).sample(
            frac=1.0, random_state=42
        ).reset_index(drop=True)
        subset.to_csv(dst_csv, index=False)
        return len(subset)

    synth_df = build_dataset(output_path=dst_csv, n_per_class=450, seed=42)
    return len(synth_df)


def _check_feedback_loop_isolated(models_dir: Path, dataset_path: Path) -> dict[str, Any]:
    """Check 5: Simulate seed -> status -> approve/reject -> retrain -> rollback in temp dir."""
    orig_meta = json.loads((models_dir / "metadata.json").read_text(encoding="utf-8"))
    orig_version = str(orig_meta.get("version", "v2"))
    orig_sha = hashlib.sha256((models_dir / "model.pkl").read_bytes()).hexdigest()

    with tempfile.TemporaryDirectory() as tmp_str:
        tmp_dir = Path(tmp_str)
        tmp_db = tmp_dir / "mock_feedback.db"
        tmp_dataset = tmp_dir / "temp_dataset.csv"
        tmp_models = tmp_dir / "models"
        tmp_reports = tmp_dir / "reports"

        shutil.copytree(models_dir, tmp_models)
        subset_rows = _prepare_temp_dataset(dataset_path, tmp_dataset, target_rows=2000)
        seed_database(tmp_db)

        status_before = get_feedback_status(tmp_db)
        fpr_ok = 0.0 <= float(status_before["dashboard_fpr"]) <= 1.0

        pending = get_pending_feedback(tmp_db)
        approved_count = 0
        rejected_count = 0
        for row in pending:
            fb_id = int(row["feedback_id"])
            if str(row["url"]) in _POISONING_TEST_URLS:
                record_review(
                    db_path=tmp_db,
                    feedback_id=fb_id,
                    status="REJECTED",
                    reviewer_note="Blocked poisoning attempt in isolated check.",
                )
                rejected_count += 1
            else:
                record_review(
                    db_path=tmp_db,
                    feedback_id=fb_id,
                    status="APPROVED",
                    reviewer_note="Approved clean feedback in isolated check.",
                )
                approved_count += 1

        retrain_res = retrain_from_feedback(
            db_path=tmp_db,
            dataset_path=tmp_dataset,
            models_dir=tmp_models,
            reports_dir=tmp_reports,
            seed=42,
        )
        retrained_df = pd.read_csv(tmp_dataset)
        poison_excluded = _POISONING_TEST_URLS.isdisjoint(set(retrained_df["url"].astype(str)))

        promoted_version = str(retrain_res.get("version", ""))
        rollback_res = rollback_model(version=orig_version, models_dir=tmp_models)
        restored_sha = hashlib.sha256((tmp_models / "model.pkl").read_bytes()).hexdigest()

    passed = (
        fpr_ok
        and approved_count == 10
        and rejected_count == 2
        and poison_excluded
        and retrain_res.get("status") == "PROMOTED"
        and rollback_res.get("version") == orig_version
        and restored_sha == orig_sha
    )
    summary = (
        f"dashboard_fpr={status_before['dashboard_fpr']:.2%} | "
        f"approved={approved_count}, rejected_poison={rejected_count} | "
        f"{orig_version}->{promoted_version}->{rollback_res.get('version')} | "
        f"temp_rows={subset_rows}"
    )
    return {
        "id": 5,
        "name": "Isolated Stage 7 Feedback & Rollback",
        "passed": passed,
        "summary": summary,
        "details": {
            "dashboard_fpr": status_before["dashboard_fpr"],
            "promoted_version": promoted_version,
            "rolled_back_to": rollback_res.get("version"),
            "restored_sha256_matches": restored_sha == orig_sha,
        },
    }


def _print_scorecard(report: dict[str, Any]) -> None:
    """Print clean plain-English verification scorecard and demo scenario breakdown."""
    print("=" * 84)
    print("PhishLens AI (Member 2) — Standalone End-to-End Verification Scorecard")
    print("=" * 84)
    print(f"{'#':<3} {'Check':<42} {'Result':<8} {'Details'}")
    print("-" * 84)
    for chk in report["checks"]:
        badge = "PASS" if chk["passed"] else "FAIL"
        print(f"{chk['id']:<3} {chk['name']:<42} {badge:<8} {chk['summary']}")

    check2 = next((c for c in report["checks"] if c["id"] == 2), None)
    if check2 is not None:
        print("\n" + "-" * 84)
        print("Check 2 Breakdown — Demo HTML Pages, Subtle Edge Cases & UPI Quishing")
        print("-" * 84)
        print(
            f"{'Scenario':<35} {'Pred':<9} {'Prob':<8} {'Score':<6} {'ms':<7} "
            f"{'Triggers (lev, xo, upi, match, kw)'}"
        )
        print("-" * 84)
        for item in check2["cases"]:
            kf = item["key_features"]
            triggers = (
                f"lev={int(kf['levenshtein_min_distance'])}, "
                f"xo={int(kf['cross_origin_form_count'])}, "
                f"upi={int(kf['qr_is_upi'])}, "
                f"match={int(kf['qr_upi_payee_domain_match'])}, "
                f"kw={int(kf['suspicious_keywords_count'])}"
            )
            prob_str = (
                f"{item['risk_probability']:.4f}"
                if item["risk_probability"] is not None
                else "None"
            )
            score_str = str(item["risk_score_100"]) if item["risk_score_100"] is not None else "-"
            status_tag = "OK" if item["passed"] else "MISS"
            print(
                f"{item['case'][:34]:<35} {item['prediction']!s:<9} {prob_str:<8} "
                f"{score_str:<6} {item['latency_ms']:<7.2f} {triggers} [{status_tag}]"
            )

    passed_n = sum(1 for c in report["checks"] if c["passed"])
    total_n = len(report["checks"])
    verdict = "PASS" if report["overall_passed"] else "FAIL"
    print("=" * 84)
    print(f"OVERALL VERDICT: {verdict} ({passed_n}/{total_n} Checks Passed)")
    print("=" * 84)


def run_full_verification(
    models_dir: Path = _DEFAULT_MODELS_DIR,
    demo_dir: Path = _DEFAULT_DEMO_DIR,
    dataset_path: Path = _DEFAULT_DATASET_PATH,
    quiet: bool = False,
) -> dict[str, Any]:
    """Execute all 5 standalone checks cleanly and return structured verification report."""
    chk1, ml = _check_bundle_health(models_dir)
    chk2 = _check_demo_pages_and_quishing(demo_dir, ml)
    chk3 = _check_adversarial_sanitizer(demo_dir)
    chk4 = _check_fail_closed_security(models_dir)
    chk5 = _check_feedback_loop_isolated(models_dir, dataset_path)

    checks = [chk1, chk2, chk3, chk4, chk5]
    report: dict[str, Any] = {
        "overall_passed": all(bool(c["passed"]) for c in checks),
        "checks": checks,
    }
    if not quiet:
        _print_scorecard(report)
    return report


def run_interactive_mode(models_dir: Path = _DEFAULT_MODELS_DIR) -> None:
    """Interactive terminal loop for ad-hoc URL, HTML, and UPI QR testing."""
    ml = MLInterface(models_dir=models_dir, verify_sha256=True)
    health = ml.health()
    print(
        f"PhishLens AI Interactive Sandbox | model={health['model_version']} | "
        f"status={health['status']} | sha256={str(health['sha256'])[:12]}..."
    )
    print("Enter a URL to inspect (type 'quit' or 'exit' to stop).\n")

    try:
        while True:
            raw_url = input("Target URL (or 'quit'): ").strip()
            if not raw_url:
                continue
            if raw_url.lower() in {"quit", "exit"}:
                break
            dom_text = input("Optional HTML/DOM text (press Enter to skip): ")
            qr_payload = input("Optional QR payload e.g. upi://pay?... (Enter to skip): ")

            result = analyze_custom_input(
                url=raw_url,
                dom_text=dom_text,
                qr_payload=qr_payload,
                ml=ml,
            )
            sanitized = result["sanitized"]
            kf = result["key_features"]
            print("\n--- Sanitizer Output ---")
            print(f"hidden_text_removed : {sanitized['hidden_text_removed']}")
            print(f"redaction_count     : {sanitized['redaction_count']}")
            print(f"cleaned_dom_text    : {sanitized['dom_text'] or '(empty)'}")
            print(f"cleaned_form_actions: {sanitized['form_actions']}")
            print("--- Stage 1 ML Verdict ---")
            print(
                f"verdict={result['prediction']} | status={result['status']} | "
                f"prob={result['risk_probability']} | score_100={result['risk_score_100']} | "
                f"stage2_trigger(>{_STAGE2_THRESHOLD})={result['stage2_trigger']} | "
                f"latency={result['latency_ms']:.2f}ms"
            )
            print(f"key_features        : {kf}\n")
    except (KeyboardInterrupt, EOFError):
        print("\nExiting interactive sandbox.")


def main() -> int:
    """CLI entry point supporting default automated verification or --interactive mode."""
    parser = argparse.ArgumentParser(
        description="Standalone verification scorecard & interactive sandbox for ml_engine/."
    )
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="Run interactive loop to test custom URLs, HTML snippets, and QR payloads.",
    )
    parser.add_argument("--models-dir", type=Path, default=_DEFAULT_MODELS_DIR)
    parser.add_argument("--demo-dir", type=Path, default=_DEFAULT_DEMO_DIR)
    parser.add_argument("--dataset-path", type=Path, default=_DEFAULT_DATASET_PATH)
    args = parser.parse_args()

    if args.interactive:
        run_interactive_mode(models_dir=args.models_dir)
        return 0

    report = run_full_verification(
        models_dir=args.models_dir,
        demo_dir=args.demo_dir,
        dataset_path=args.dataset_path,
    )
    return 0 if report["overall_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())

# Coded so far: Built standalone 5-check Stage 1 ML/Sanitizer/Feedback verifier and interactive terminal sandbox in verify_my_part.py.
