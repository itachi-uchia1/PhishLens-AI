"""Human-in-the-Loop Feedback Manager (Stage 7: LEARN) for PhishLens AI.

Integrates non-intrusively with Member 3's SQLite schema (scan_log,
feedback_log, audit_log) by managing human review decisions in a separate
feedback_reviews table, enforcing a Safety Promotion Gate before promoting
retrained models, and supporting archive rollbacks. Python 3.11+ compatible.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sqlite3
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Any

import pandas as pd

from scripts.dataset_builder import DATASET_COLUMNS
from scripts.feature_extraction import extract_domain, extract_registered_domain
from scripts.train_model import evaluate_candidate_model, export_model_bundle

_ML_ENGINE_ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_DB_PATH = _ML_ENGINE_ROOT / "data" / "phishlens_mock.db"
_DEFAULT_DATASET_PATH = _ML_ENGINE_ROOT / "data" / "dataset.csv"
_DEFAULT_MODELS_DIR = _ML_ENGINE_ROOT / "models"
_DEFAULT_REPORTS_DIR = _ML_ENGINE_ROOT / "reports"

_REVIEWS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS feedback_reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feedback_id INTEGER UNIQUE NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('APPROVED', 'REJECTED')),
    resolved_label INTEGER NOT NULL CHECK (resolved_label IN (0, 1)),
    reviewer_note TEXT,
    reviewed_at TEXT NOT NULL,
    consumed_in_version TEXT
);
"""

_VERDICT_TO_LABEL: dict[str, int] = {
    "FALSE_ALARM": 0,
    "CONFIRMED_SCAM": 1,
}
_VERSION_TAG_RE = re.compile(r"^v?(\d+)$")


def ensure_reviews_table(conn: sqlite3.Connection) -> None:
    """Create the companion feedback_reviews table without altering Member 3 tables."""
    conn.execute(_REVIEWS_TABLE_SQL)
    conn.commit()


def _connect(db_path: Path) -> sqlite3.Connection:
    """Open a SQLite connection with Row factory and ensure feedback_reviews exists."""
    if not db_path.exists():
        msg = f"Database not found: {db_path}"
        raise FileNotFoundError(msg)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    ensure_reviews_table(conn)
    return conn


def get_feedback_status(db_path: Path = _DEFAULT_DB_PATH) -> dict[str, Any]:
    """Compute scan, feedback, review, and false-alarm summary metrics."""
    conn = _connect(db_path)
    try:
        total_scans = int(conn.execute("SELECT COUNT(*) FROM scan_log").fetchone()[0])
        total_feedback = int(conn.execute("SELECT COUNT(*) FROM feedback_log").fetchone()[0])
        false_alarms = int(
            conn.execute(
                "SELECT COUNT(*) FROM feedback_log WHERE user_verdict = 'FALSE_ALARM'"
            ).fetchone()[0]
        )
        flagged_false_alarms = int(
            conn.execute(
                """
                SELECT COUNT(DISTINCT fl.scan_id)
                FROM feedback_log fl
                JOIN scan_log sl ON sl.id = fl.scan_id
                WHERE fl.user_verdict = 'FALSE_ALARM'
                  AND sl.policy_verdict IN ('SUSPICIOUS', 'HIGH_RISK')
                """
            ).fetchone()[0]
        )
        threats_blocked = int(
            conn.execute(
                "SELECT COUNT(*) FROM scan_log "
                "WHERE policy_verdict IN ('SUSPICIOUS', 'HIGH_RISK')"
            ).fetchone()[0]
        )
        pending_reviews = int(
            conn.execute(
                """
                SELECT COUNT(*)
                FROM feedback_log fl
                LEFT JOIN feedback_reviews fr ON fr.feedback_id = fl.id
                WHERE fr.id IS NULL
                """
            ).fetchone()[0]
        )
        approved_waiting = int(
            conn.execute(
                """
                SELECT COUNT(*) FROM feedback_reviews
                WHERE status = 'APPROVED' AND consumed_in_version IS NULL
                """
            ).fetchone()[0]
        )
        approved_consumed = int(
            conn.execute(
                """
                SELECT COUNT(*) FROM feedback_reviews
                WHERE status = 'APPROVED' AND consumed_in_version IS NOT NULL
                """
            ).fetchone()[0]
        )
        rejected_count = int(
            conn.execute(
                "SELECT COUNT(*) FROM feedback_reviews WHERE status = 'REJECTED'"
            ).fetchone()[0]
        )
    finally:
        conn.close()

    dashboard_fpr = (flagged_false_alarms / threats_blocked) if threats_blocked > 0 else 0.0
    overall_fpr = (false_alarms / total_scans) if total_scans > 0 else 0.0
    return {
        "total_scans": total_scans,
        "total_feedback_logs": total_feedback,
        "threats_blocked": threats_blocked,
        "pending_reviews": pending_reviews,
        "approved_waiting": approved_waiting,
        "approved_consumed": approved_consumed,
        "rejected_count": rejected_count,
        "false_alarm_reports": false_alarms,
        "flagged_false_alarm_scans": flagged_false_alarms,
        "dashboard_fpr": round(dashboard_fpr, 6),
        "overall_false_alarm_rate": round(overall_fpr, 6),
        "user_reported_fpr": round(overall_fpr, 6),
    }


def print_status_table(db_path: Path = _DEFAULT_DB_PATH) -> dict[str, Any]:
    """Print a clean formatted summary table of feedback review metrics."""
    stats = get_feedback_status(db_path)
    dashboard_fpr_display = (
        f"{stats['dashboard_fpr']:.2%} "
        f"({stats['flagged_false_alarm_scans']}/{stats['threats_blocked']})"
        if stats["threats_blocked"] > 0
        else "0.00% (0/0)"
    )
    overall_fpr_display = (
        f"{stats['overall_false_alarm_rate']:.2%} "
        f"({stats['false_alarm_reports']}/{stats['total_scans']})"
        if stats["total_scans"] > 0
        else "0.00% (0/0)"
    )
    rows = [
        ("Total Scans (scan_log)", str(stats["total_scans"])),
        ("Total Feedback Logs (feedback_log)", str(stats["total_feedback_logs"])),
        ("Threats Flagged (SUSPICIOUS/HIGH_RISK)", str(stats["threats_blocked"])),
        ("Pending Reviews", str(stats["pending_reviews"])),
        ("Approved (Waiting to Retrain)", str(stats["approved_waiting"])),
        ("Approved (Already Consumed)", str(stats["approved_consumed"])),
        ("Rejected (Blocked / Invalid)", str(stats["rejected_count"])),
        ("Dashboard FPR (FALSE_ALARM / threats_blocked)", dashboard_fpr_display),
        ("Overall FALSE_ALARM Rate (FALSE_ALARM / total_scans)", overall_fpr_display),
    ]
    label_width = max(len(label) for label, _ in rows) + 2
    border = "+" + "-" * (label_width + 2) + "+" + "-" * 24 + "+"
    print(f"PhishLens Feedback Status ({db_path})")
    print(border)
    print(f"| {'Metric':<{label_width}} | {'Value':<22} |")
    print(border)
    for label, val in rows:
        print(f"| {label:<{label_width}} | {val:<22} |")
    print(border)
    return stats


def get_pending_feedback(db_path: Path = _DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    """Return unreviewed feedback items joined with scan_log context."""
    conn = _connect(db_path)
    try:
        cursor = conn.execute(
            """
            SELECT
                fl.id AS feedback_id,
                fl.scan_id AS scan_id,
                sl.url AS url,
                sl.ml_score AS ml_score,
                sl.policy_verdict AS policy_verdict,
                sl.policy_action AS policy_action,
                sl.upi_payee AS upi_payee,
                fl.user_verdict AS user_verdict,
                fl.comment AS comment,
                fl.created_at AS created_at
            FROM feedback_log fl
            JOIN scan_log sl ON sl.id = fl.scan_id
            LEFT JOIN feedback_reviews fr ON fr.feedback_id = fl.id
            WHERE fr.id IS NULL
            ORDER BY fl.id ASC
            """
        )
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()


def record_review(
    db_path: Path,
    feedback_id: int,
    status: str,
    reviewer_note: str = "",
    resolved_label_override: int | None = None,
) -> dict[str, Any]:
    """Persist an APPROVED or REJECTED decision into feedback_reviews."""
    normalized_status = status.strip().upper()
    if normalized_status not in {"APPROVED", "REJECTED"}:
        msg = f"Invalid review status '{status}'. Expected APPROVED or REJECTED."
        raise ValueError(msg)

    conn = _connect(db_path)
    try:
        row = conn.execute(
            "SELECT id, user_verdict FROM feedback_log WHERE id = ?",
            (int(feedback_id),),
        ).fetchone()
        if row is None:
            msg = f"Feedback record id={feedback_id} not found."
            raise ValueError(msg)

        existing = conn.execute(
            "SELECT consumed_in_version FROM feedback_reviews WHERE feedback_id = ?",
            (int(feedback_id),),
        ).fetchone()
        if existing is not None and existing["consumed_in_version"] is not None:
            msg = (
                f"Feedback id={feedback_id} was already consumed in "
                f"{existing['consumed_in_version']}."
            )
            raise ValueError(msg)

        if resolved_label_override is not None:
            if resolved_label_override not in (0, 1):
                msg = "resolved_label_override must be 0 or 1."
                raise ValueError(msg)
            resolved_label = int(resolved_label_override)
        else:
            verdict = str(row["user_verdict"]).strip().upper()
            if verdict not in _VERDICT_TO_LABEL:
                msg = f"Unsupported user_verdict '{verdict}' on feedback_id={feedback_id}."
                raise ValueError(msg)
            resolved_label = _VERDICT_TO_LABEL[verdict]

        reviewed_at = datetime.now(UTC).isoformat()
        conn.execute(
            """
            INSERT INTO feedback_reviews (
                feedback_id, status, resolved_label, reviewer_note, reviewed_at, consumed_in_version
            ) VALUES (?, ?, ?, ?, ?, NULL)
            ON CONFLICT(feedback_id) DO UPDATE SET
                status = excluded.status,
                resolved_label = excluded.resolved_label,
                reviewer_note = excluded.reviewer_note,
                reviewed_at = excluded.reviewed_at
            """,
            (int(feedback_id), normalized_status, resolved_label, reviewer_note.strip(), reviewed_at),
        )
        conn.commit()
    finally:
        conn.close()

    return {
        "feedback_id": int(feedback_id),
        "status": normalized_status,
        "resolved_label": resolved_label,
        "reviewer_note": reviewer_note.strip(),
        "reviewed_at": reviewed_at,
    }


def review_interactive(db_path: Path = _DEFAULT_DB_PATH) -> dict[str, int]:
    """Run interactive CLI review prompt over all pending feedback items."""
    pending = get_pending_feedback(db_path)
    if not pending:
        print("No pending feedback records to review.")
        return {"approved": 0, "rejected": 0, "skipped": 0}

    counts = {"approved": 0, "rejected": 0, "skipped": 0}
    total = len(pending)
    for idx, item in enumerate(pending, start=1):
        print("-" * 72)
        print(f"[{idx}/{total}] Feedback ID: {item['feedback_id']} | Scan ID: {item['scan_id']}")
        print(f"URL:            {item['url']}")
        print(
            f"ML Score:       {item['ml_score']} | "
            f"Policy: {item['policy_verdict']} ({item['policy_action']})"
        )
        print(f"User Verdict:   {item['user_verdict']} | UPI Payee: {item['upi_payee']}")
        print(f"Comment:        {item['comment'] or '(none)'}")

        while True:
            choice = input("Decision ([a] Approve / [r] Reject / [s] Skip / [q] Quit): ").strip()
            lowered = choice.lower()
            if lowered in {"a", "r", "s", "q"}:
                break
            print("Please enter a, r, s, or q.")

        if lowered == "q":
            print("Exiting review session.")
            break
        if lowered == "s":
            counts["skipped"] += 1
            continue

        note = input("Optional reviewer note (Enter to skip): ").strip()
        status = "APPROVED" if lowered == "a" else "REJECTED"
        record_review(
            db_path=db_path,
            feedback_id=int(item["feedback_id"]),
            status=status,
            reviewer_note=note,
        )
        if status == "APPROVED":
            counts["approved"] += 1
        else:
            counts["rejected"] += 1

    print(
        f"Review complete: approved={counts['approved']}, "
        f"rejected={counts['rejected']}, skipped={counts['skipped']}."
    )
    return counts


def _safe_parse_json_dict(raw_text: str | None) -> dict[str, Any]:
    """Safely parse a JSON object string, returning {} on error or non-dict."""
    if not raw_text:
        return {}
    try:
        parsed = json.loads(raw_text)
    except (json.JSONDecodeError, TypeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _coerce_non_neg_int(val: Any) -> int:
    """Safely convert a JSON numeric/string value into a non-negative integer."""
    if isinstance(val, bool) or not isinstance(val, (int, float, str)):
        return 0
    try:
        return max(0, int(float(val)))
    except ValueError:
        return 0


def _recover_dataset_rows(conn: sqlite3.Connection) -> tuple[list[int], list[dict[str, Any]]]:
    """Fetch unconsumed APPROVED reviews and reconstruct dataset-compatible rows."""
    rows = conn.execute(
        """
        SELECT
            fr.feedback_id AS feedback_id,
            fr.resolved_label AS resolved_label,
            sl.id AS scan_id,
            sl.url AS url,
            sl.upi_payee AS upi_payee,
            al.input_json AS input_json,
            al.output_json AS output_json
        FROM feedback_reviews fr
        JOIN feedback_log fl ON fl.id = fr.feedback_id
        JOIN scan_log sl ON sl.id = fl.scan_id
        LEFT JOIN audit_log al
            ON al.id = (
                SELECT al2.id
                FROM audit_log al2
                WHERE al2.scan_id = sl.id AND al2.stage = 'ANALYZE'
                ORDER BY al2.id DESC
                LIMIT 1
            )
        WHERE fr.status = 'APPROVED' AND fr.consumed_in_version IS NULL
        ORDER BY fr.feedback_id ASC
        """
    ).fetchall()

    feedback_ids: list[int] = []
    recovered: list[dict[str, Any]] = []
    for row in rows:
        feedback_ids.append(int(row["feedback_id"]))
        input_data = _safe_parse_json_dict(row["input_json"])
        output_data = _safe_parse_json_dict(row["output_json"])
        logged_features = output_data.get("features")
        feat_dict = logged_features if isinstance(logged_features, dict) else {}

        dom_text = str(input_data.get("dom_text", ""))
        raw_forms = input_data.get("form_actions")
        form_actions = [str(a) for a in raw_forms] if isinstance(raw_forms, list) else []

        qr_data: dict[str, Any] | None = None
        raw_qr = input_data.get("qr_data")
        if isinstance(raw_qr, dict):
            qr_data = raw_qr
        elif row["upi_payee"]:
            qr_data = {"type": "upi", "payload": f"upi://pay?pa={row['upi_payee']}"}

        redirect_raw = input_data.get("redirect_count", feat_dict.get("redirect_count", 0))
        whois_raw = input_data.get("whois_age_days", feat_dict.get("whois_age_days", 0))

        redirect_count = _coerce_non_neg_int(redirect_raw)
        whois_age_days = _coerce_non_neg_int(whois_raw)

        clean_url = str(row["url"]).strip()
        recovered.append(
            {
                "url": clean_url,
                "dom_text": dom_text,
                "form_actions_json": json.dumps(form_actions),
                "qr_data_json": json.dumps(qr_data) if qr_data is not None else "",
                "redirect_count": redirect_count,
                "whois_age_days": whois_age_days,
                "label": int(row["resolved_label"]),
                "source": "human_feedback",
                "domain_group": extract_registered_domain(clean_url) or extract_domain(clean_url),
            }
        )
    return feedback_ids, recovered


def _merge_feedback_into_dataset(
    dataset_path: Path,
    feedback_rows: list[dict[str, Any]],
) -> pd.DataFrame:
    """Merge human_feedback rows into dataset DataFrame, updating duplicate URLs cleanly."""
    if dataset_path.exists():
        base_df = pd.read_csv(dataset_path)
        if "domain_group" not in base_df.columns:
            base_df["domain_group"] = [
                extract_registered_domain(str(u)) or extract_domain(str(u))
                for u in base_df["url"]
            ]
    else:
        base_df = pd.DataFrame(columns=DATASET_COLUMNS)

    fb_df = pd.DataFrame(feedback_rows, columns=DATASET_COLUMNS)
    if base_df.empty:
        return fb_df.drop_duplicates(subset=["url"], keep="last").reset_index(drop=True)

    # Remove prior entries with matching URLs so human-verified labels take precedence.
    fb_urls = set(fb_df["url"].astype(str))
    filtered_base = base_df[~base_df["url"].astype(str).isin(fb_urls)]
    merged = pd.concat([filtered_base, fb_df], ignore_index=True)
    return merged.drop_duplicates(subset=["url"], keep="last").reset_index(drop=True)


def _read_active_metadata(models_dir: Path) -> dict[str, Any] | None:
    """Read active models/metadata.json if present."""
    meta_path = models_dir / "metadata.json"
    if not meta_path.exists():
        return None
    try:
        parsed = json.loads(meta_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None
    return parsed if isinstance(parsed, dict) else None


def retrain_from_feedback(
    db_path: Path = _DEFAULT_DB_PATH,
    dataset_path: Path = _DEFAULT_DATASET_PATH,
    models_dir: Path = _DEFAULT_MODELS_DIR,
    reports_dir: Path = _DEFAULT_REPORTS_DIR,
    min_recall_tolerance: float = 0.01,
    min_f1_tolerance: float = 0.01,
    force: bool = False,
    seed: int = 42,
    candidate_evaluator: Callable[[Path, int], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Retrain Stage 1 model from approved unconsumed feedback with promotion gating."""
    conn = _connect(db_path)
    try:
        feedback_ids, recovered_rows = _recover_dataset_rows(conn)
    finally:
        conn.close()

    if not recovered_rows:
        print("No unconsumed APPROVED feedback records found; skipping retraining.")
        return {"status": "NO_OP", "feedback_samples_added": 0}

    merged_df = _merge_feedback_into_dataset(dataset_path, recovered_rows)

    evaluator = candidate_evaluator if candidate_evaluator is not None else evaluate_candidate_model
    with tempfile.TemporaryDirectory() as tmp_dir:
        staged_csv = Path(tmp_dir) / "staged_dataset.csv"
        merged_df.to_csv(staged_csv, index=False)
        candidate = evaluator(staged_csv, seed)

    new_recall = float(candidate["recall"])
    new_f1 = float(candidate["f1"])
    active_meta = _read_active_metadata(models_dir)

    if active_meta is not None and not force:
        old_recall = float(active_meta.get("recall", 0.0))
        old_f1 = float(active_meta.get("f1", 0.0))
        recall_ok = new_recall >= (old_recall - float(min_recall_tolerance))
        f1_ok = new_f1 >= (old_f1 - float(min_f1_tolerance))
        if not (recall_ok and f1_ok):
            reason = (
                f"Promotion BLOCKED by Safety Gate: "
                f"new_recall={new_recall:.4f} (min={old_recall - min_recall_tolerance:.4f}), "
                f"new_f1={new_f1:.4f} (min={old_f1 - min_f1_tolerance:.4f})."
            )
            print(reason)
            return {
                "status": "BLOCKED",
                "reason": reason,
                "feedback_samples_added": 0,
                "candidate_recall": new_recall,
                "candidate_f1": new_f1,
            }

    dataset_path.parent.mkdir(parents=True, exist_ok=True)
    merged_df.to_csv(dataset_path, index=False)

    export_result = export_model_bundle(
        candidate=candidate,
        models_dir=models_dir,
        reports_dir=reports_dir,
        extra_metadata={"feedback_samples_added": len(recovered_rows)},
    )
    new_version = str(export_result["metadata"]["version"])

    conn = _connect(db_path)
    try:
        placeholders = ",".join("?" for _ in feedback_ids)
        conn.execute(
            f"UPDATE feedback_reviews SET consumed_in_version = ? "
            f"WHERE feedback_id IN ({placeholders})",
            [new_version, *feedback_ids],
        )
        conn.commit()
    finally:
        conn.close()

    print(
        f"Model {new_version} PROMOTED | feedback_samples_added={len(recovered_rows)} | "
        f"recall={new_recall:.4f} | f1={new_f1:.4f} | "
        f"sha256={export_result['metadata']['sha256']}"
    )
    return {
        "status": "PROMOTED",
        "version": new_version,
        "feedback_samples_added": len(recovered_rows),
        "export_result": export_result,
    }


def _normalize_version_tag(version: str) -> str:
    """Normalize a version string such as '1' or 'v1' into 'v1'."""
    match = _VERSION_TAG_RE.match(version.strip().lower())
    if not match:
        msg = f"Invalid version format '{version}'. Expected e.g. 'v1' or '1'."
        raise ValueError(msg)
    return f"v{int(match.group(1))}"


def rollback_model(
    version: str,
    models_dir: Path = _DEFAULT_MODELS_DIR,
) -> dict[str, Any]:
    """Restore an archived model version to models/model.pkl and update metadata.json."""
    version_tag = _normalize_version_tag(version)
    archive_path = models_dir / "archive" / f"model_{version_tag}.pkl"
    if not archive_path.exists():
        msg = f"Archived model not found: {archive_path}"
        raise FileNotFoundError(msg)

    models_dir.mkdir(parents=True, exist_ok=True)
    active_model_path = models_dir / "model.pkl"
    shutil.copy2(archive_path, active_model_path)

    digest = sha256(active_model_path.read_bytes()).hexdigest()
    rolled_back_at = datetime.now(UTC).isoformat()

    existing_meta = _read_active_metadata(models_dir) or {}
    existing_meta["version"] = version_tag
    existing_meta["sha256"] = digest
    existing_meta["rolled_back_at"] = rolled_back_at

    meta_path = models_dir / "metadata.json"
    meta_path.write_text(json.dumps(existing_meta, indent=2) + "\n", encoding="utf-8")

    print(f"Rolled back active model to {version_tag} | sha256={digest}")
    return existing_meta


def _build_parser() -> argparse.ArgumentParser:
    """Construct CLI parser for status, review, retrain, and rollback subcommands."""
    parser = argparse.ArgumentParser(
        description="PhishLens AI Stage 7 Human-in-the-Loop Feedback Manager."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    status_p = subparsers.add_parser("status", help="Show feedback and review status summary.")
    status_p.add_argument("--db", type=Path, default=_DEFAULT_DB_PATH)

    review_p = subparsers.add_parser("review", help="Interactively review pending feedback items.")
    review_p.add_argument("--db", type=Path, default=_DEFAULT_DB_PATH)

    retrain_p = subparsers.add_parser(
        "retrain", help="Retrain Stage 1 Random Forest using approved unconsumed feedback."
    )
    retrain_p.add_argument("--db", type=Path, default=_DEFAULT_DB_PATH)
    retrain_p.add_argument("--dataset", type=Path, default=_DEFAULT_DATASET_PATH)
    retrain_p.add_argument("--models-dir", type=Path, default=_DEFAULT_MODELS_DIR)
    retrain_p.add_argument("--reports-dir", type=Path, default=_DEFAULT_REPORTS_DIR)
    retrain_p.add_argument("--min-recall-tolerance", type=float, default=0.01)
    retrain_p.add_argument("--min-f1-tolerance", type=float, default=0.01)
    retrain_p.add_argument("--force", action="store_true")
    retrain_p.add_argument("--seed", type=int, default=42)

    rollback_p = subparsers.add_parser(
        "rollback", help="Restore an archived model version to models/model.pkl."
    )
    rollback_p.add_argument("--version", required=True, help="Target version tag (e.g., v1)")
    rollback_p.add_argument("--models-dir", type=Path, default=_DEFAULT_MODELS_DIR)

    return parser


def main(argv: list[str] | None = None) -> None:
    """CLI entry point for feedback_manager subcommands."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "status":
        print_status_table(db_path=args.db)
    elif args.command == "review":
        review_interactive(db_path=args.db)
    elif args.command == "retrain":
        retrain_from_feedback(
            db_path=args.db,
            dataset_path=args.dataset,
            models_dir=args.models_dir,
            reports_dir=args.reports_dir,
            min_recall_tolerance=args.min_recall_tolerance,
            min_f1_tolerance=args.min_f1_tolerance,
            force=args.force,
            seed=args.seed,
        )
    elif args.command == "rollback":
        rollback_model(version=args.version, models_dir=args.models_dir)


if __name__ == "__main__":
    main()


# Coded so far: Built non-intrusive Stage 7 feedback_manager.py with status, interactive/programmatic review, gated retraining, and rollback.
