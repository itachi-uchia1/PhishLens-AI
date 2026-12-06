"""Pytest suite for seed_mock_feedback_db.py and feedback_manager.py."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from scripts.dataset_builder import build_dataset
from scripts.feedback_manager import (
    ensure_reviews_table,
    get_feedback_status,
    get_pending_feedback,
    record_review,
    retrain_from_feedback,
    review_interactive,
    rollback_model,
)
from scripts.feedback_manager import (
    main as fm_main,
)
from scripts.seed_mock_feedback_db import seed_database
from scripts.train_model import train_and_export


def _table_schema(conn: sqlite3.Connection, table_name: str) -> list[tuple[Any, ...]]:
    """Return PRAGMA table_info rows for schema invariance assertions."""
    return list(conn.execute(f"PRAGMA table_info({table_name})").fetchall())


def test_seed_db_and_non_intrusive_reviews_table(tmp_path: Path) -> None:
    """Verify Member 3 schema, 12 feedback records, and non-intrusive feedback_reviews."""
    db_path = tmp_path / "mock.db"
    summary = seed_database(db_path)
    assert summary["scan_count"] == 16
    assert summary["feedback_count"] == 12

    conn = sqlite3.connect(db_path)
    try:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert {"scan_log", "feedback_log", "audit_log"}.issubset(tables)

        before_schemas = {
            tbl: _table_schema(conn, tbl) for tbl in ("scan_log", "feedback_log", "audit_log")
        }
        ensure_reviews_table(conn)
        after_schemas = {
            tbl: _table_schema(conn, tbl) for tbl in ("scan_log", "feedback_log", "audit_log")
        }
        assert before_schemas == after_schemas
        assert "feedback_reviews" in {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        verdicts = {
            row[0]
            for row in conn.execute("SELECT DISTINCT policy_verdict FROM scan_log").fetchall()
        }
        assert verdicts.issubset({"SAFE", "SUSPICIOUS", "HIGH_RISK"})
        assert "PHISHING" not in verdicts
    finally:
        conn.close()

    status = get_feedback_status(db_path)
    assert status["total_scans"] == 16
    assert status["total_feedback_logs"] == 12
    assert status["threats_blocked"] == 12
    assert status["flagged_false_alarm_scans"] == 6
    assert status["pending_reviews"] == 12
    assert status["approved_waiting"] == 0
    assert status["dashboard_fpr"] == 0.5
    assert status["overall_false_alarm_rate"] == 0.375


def test_status_handles_zero_threats_and_empty_tables(tmp_path: Path) -> None:
    """Verify Dashboard FPR and Overall FPR safely handle division by zero."""
    empty_db = tmp_path / "empty.db"
    conn = sqlite3.connect(empty_db)
    try:
        conn.executescript(
            """
            CREATE TABLE scan_log (id INTEGER PRIMARY KEY, policy_verdict TEXT);
            CREATE TABLE feedback_log (
                id INTEGER PRIMARY KEY,
                scan_id INTEGER,
                user_verdict TEXT
            );
            """
        )
        conn.commit()
    finally:
        conn.close()

    stats = get_feedback_status(empty_db)
    assert stats["threats_blocked"] == 0
    assert stats["flagged_false_alarm_scans"] == 0
    assert stats["dashboard_fpr"] == 0.0
    assert stats["overall_false_alarm_rate"] == 0.0


def test_dashboard_fpr_bounded_with_duplicate_feedback_per_scan(tmp_path: Path) -> None:
    """Verify Dashboard FPR deduplicates by scan_id and excludes SAFE scans."""
    db_path = tmp_path / "dup_fpr.db"
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(
            """
            CREATE TABLE scan_log (id INTEGER PRIMARY KEY, policy_verdict TEXT);
            CREATE TABLE feedback_log (
                id INTEGER PRIMARY KEY,
                scan_id INTEGER,
                user_verdict TEXT
            );
            INSERT INTO scan_log (id, policy_verdict) VALUES
                (1, 'SUSPICIOUS'),
                (2, 'HIGH_RISK'),
                (3, 'SAFE');
            INSERT INTO feedback_log (id, scan_id, user_verdict) VALUES
                (1, 1, 'FALSE_ALARM'),
                (2, 1, 'FALSE_ALARM'),
                (3, 3, 'FALSE_ALARM');
            """
        )
        conn.commit()
    finally:
        conn.close()

    stats = get_feedback_status(db_path)
    assert stats["threats_blocked"] == 2
    assert stats["flagged_false_alarm_scans"] == 1
    assert stats["dashboard_fpr"] == 0.5
    assert 0.0 <= stats["dashboard_fpr"] <= 1.0


def test_poisoning_defense_versioned_retrain_safety_gate_and_rollback(tmp_path: Path) -> None:
    """Verify poisoning rejection, v1->v2 retrain, promotion gate blocking, and rollback."""
    db_path = tmp_path / "feedback.db"
    seed_database(db_path)

    data_path = tmp_path / "dataset.csv"
    models_dir = tmp_path / "models"
    reports_dir = tmp_path / "reports"

    build_dataset(output_path=data_path, n_per_class=800, seed=42)
    v1_res = train_and_export(
        data_path=data_path,
        models_dir=models_dir,
        reports_dir=reports_dir,
        seed=42,
    )
    v1_sha = str(v1_res["metadata"]["sha256"])
    v1_bytes = (models_dir / "model.pkl").read_bytes()

    pending = get_pending_feedback(db_path)
    assert len(pending) == 12

    poison_urls = {
        "https://sbi-kyc-urgent-verify.xyz/login",
        "https://paypa1-account-suspended.top/verify-otp",
    }
    rejected_urls: set[str] = set()
    approved_urls: set[str] = set()

    for item in pending:
        url = str(item["url"])
        fb_id = int(item["feedback_id"])
        if url in poison_urls:
            record_review(
                db_path=db_path,
                feedback_id=fb_id,
                status="REJECTED",
                reviewer_note="Blocked adversarial FALSE_ALARM poisoning attempt.",
            )
            rejected_urls.add(url)
        else:
            record_review(
                db_path=db_path,
                feedback_id=fb_id,
                status="APPROVED",
                reviewer_note="Human analyst verified.",
            )
            approved_urls.add(url)

    assert len(rejected_urls) == 2
    assert len(approved_urls) == 10

    status_mid = get_feedback_status(db_path)
    assert status_mid["pending_reviews"] == 0
    assert status_mid["approved_waiting"] == 10
    assert status_mid["rejected_count"] == 2

    # Retrain v1 -> v2 using the 10 approved records.
    retrain_res = retrain_from_feedback(
        db_path=db_path,
        dataset_path=data_path,
        models_dir=models_dir,
        reports_dir=reports_dir,
        seed=42,
    )
    assert retrain_res["status"] == "PROMOTED"
    assert retrain_res["version"] == "v2"
    assert retrain_res["feedback_samples_added"] == 10

    retrained_df = pd.read_csv(data_path)
    human_fb_urls = set(
        retrained_df[retrained_df["source"] == "human_feedback"]["url"].astype(str)
    )
    assert human_fb_urls == approved_urls
    assert rejected_urls.isdisjoint(set(retrained_df["url"].astype(str)))

    v2_model_path = models_dir / "model.pkl"
    v2_archive_path = models_dir / "archive" / "model_v2.pkl"
    assert v2_archive_path.exists()
    v2_meta = json.loads((models_dir / "metadata.json").read_text(encoding="utf-8"))
    v2_sha = hashlib.sha256(v2_model_path.read_bytes()).hexdigest()
    assert v2_meta["version"] == "v2"
    assert v2_meta["sha256"] == v2_sha
    assert v2_meta["feedback_samples_added"] == 10

    # Second retrain with no new approved rows must be a safe NO_OP.
    noop_res = retrain_from_feedback(
        db_path=db_path,
        dataset_path=data_path,
        models_dir=models_dir,
        reports_dir=reports_dir,
    )
    assert noop_res["status"] == "NO_OP"

    # Insert one new scan + approved feedback to test Safety Promotion Gate blocking.
    conn = sqlite3.connect(db_path)
    try:
        cur = conn.execute(
            """
            INSERT INTO scan_log (
                url, ml_score, llm_risk_level, llm_red_flags, policy_verdict,
                policy_action, threat_intel_hit, upi_payee, latency_ms, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "https://new-regional-coop.in/login",
                0.62,
                "MEDIUM",
                "[]",
                "SUSPICIOUS",
                "WARN",
                0,
                None,
                20.0,
                "2026-12-05T12:00:00+00:00",
            ),
        )
        new_scan_id = int(cur.lastrowid or 99)
        fb_cur = conn.execute(
            """
            INSERT INTO feedback_log (scan_id, user_verdict, comment, created_at)
            VALUES (?, 'FALSE_ALARM', 'Verified regional co-op', '2026-12-05T12:01:00+00:00')
            """,
            (new_scan_id,),
        )
        new_fb_id = int(fb_cur.lastrowid or 99)
        conn.commit()
    finally:
        conn.close()

    record_review(
        db_path=db_path,
        feedback_id=new_fb_id,
        status="APPROVED",
        reviewer_note="Gate test",
    )

    def degraded_evaluator(staged_csv: Path, seed: int) -> dict[str, Any]:
        return {
            "model": object(),
            "dataset_size": 710,
            "train_size": 568,
            "test_size": 142,
            "accuracy": 0.52,
            "precision": 0.51,
            "recall": 0.50,
            "f1": 0.50,
            "roc_auc": 0.52,
            "false_positive_rate": 0.45,
            "confusion_matrix": np.asarray([[39, 32], [35, 36]], dtype=np.int64),
            "importances": np.full(18, 1.0 / 18.0, dtype=np.float64),
        }

    blocked_res = retrain_from_feedback(
        db_path=db_path,
        dataset_path=data_path,
        models_dir=models_dir,
        reports_dir=reports_dir,
        candidate_evaluator=degraded_evaluator,
    )
    assert blocked_res["status"] == "BLOCKED"
    assert hashlib.sha256(v2_model_path.read_bytes()).hexdigest() == v2_sha
    assert get_feedback_status(db_path)["approved_waiting"] == 1

    # Verify rollback to v1 restores exact bytes and metadata SHA-256.
    rolled_meta = rollback_model(version="v1", models_dir=models_dir)
    assert rolled_meta["version"] == "v1"
    assert rolled_meta["sha256"] == v1_sha
    assert "rolled_back_at" in rolled_meta
    assert (models_dir / "model.pkl").read_bytes() == v1_bytes

    # Verify CLI status and rollback invocation cleanly.
    fm_main(["status", "--db", str(db_path)])
    fm_main(["rollback", "--version", "v2", "--models-dir", str(models_dir)])
    assert hashlib.sha256((models_dir / "model.pkl").read_bytes()).hexdigest() == v2_sha


def test_interactive_review_flow(tmp_path: Path, monkeypatch: Any) -> None:
    """Verify interactive review handles approve, reject, skip, and quit inputs."""
    db_path = tmp_path / "interactive.db"
    seed_database(db_path)

    responses = iter(["a", "Verified portal", "r", "Poisoning", "s", "q"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(responses))
    summary = review_interactive(db_path=db_path)
    assert summary == {"approved": 1, "rejected": 1, "skipped": 1}

    stats = get_feedback_status(db_path)
    assert stats["approved_waiting"] == 1
    assert stats["rejected_count"] == 1
    assert stats["pending_reviews"] == 10


# Coded so far: Added pytest verification for mock DB seeding, schema invariance, poisoning rejection, gated retraining, and rollback.
