"""Pytest suite for ml_engine/scripts/benchmark.py."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pandas as pd
import pytest

from scripts.benchmark import _verify_model_sha256, run_benchmark

_ML_ENGINE_ROOT = Path(__file__).resolve().parents[1]


def test_benchmark_100_samples_latency_and_sanitizer_resilience(tmp_path: Path) -> None:
    """Run full benchmark into tmp_path and verify ML metrics, latency, and sanitizer."""
    bench_csv = tmp_path / "benchmark_100.csv"
    reports_dir = tmp_path / "reports"
    models_dir = _ML_ENGINE_ROOT / "models"

    result = run_benchmark(
        benchmark_csv=bench_csv,
        models_dir=models_dir,
        reports_dir=reports_dir,
    )

    df = pd.read_csv(bench_csv)
    assert len(df) == 100
    assert df["label"].value_counts().to_dict() == {0: 50, 1: 50}
    assert (df["category"] == "quishing_upi").sum() == 15
    assert (df["category"] == "standard_phishing").sum() == 35

    metrics = result["metrics"]
    assert metrics["accuracy"] >= 0.90
    assert metrics["recall"] >= 0.90
    assert metrics["p95_latency_ms"] < 50.0

    sanitizer_rows = result["sanitizer_results"]
    assert len(sanitizer_rows) == 16
    assert all(row["passed"] for row in sanitizer_rows)

    cm_png = reports_dir / "final_confusion_matrix.png"
    md_report = reports_dir / "benchmark_results.md"
    assert cm_png.exists() and cm_png.stat().st_size > 0
    assert md_report.exists() and md_report.stat().st_size > 0

    report_text = md_report.read_text(encoding="utf-8")
    for section_marker in (
        "Stage 1 ML Benchmark Metrics & Latency",
        "Attack Category Breakdown",
        "Sanitizer Prompt-Injection & PII Resilience (16/16 Passed)",
        "Active Model Metadata",
    ):
        assert section_marker in report_text


def test_verify_model_sha256_detects_tampering(tmp_path: Path) -> None:
    """Verify SHA-256 verification fails if model.pkl bytes do not match metadata.json."""
    models_dir = tmp_path / "models"
    models_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(_ML_ENGINE_ROOT / "models" / "model.pkl", models_dir / "model.pkl")

    bad_meta = {"version": "v1", "sha256": "0" * 64}
    (models_dir / "metadata.json").write_text(json.dumps(bad_meta), encoding="utf-8")

    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        _verify_model_sha256(models_dir / "model.pkl", models_dir / "metadata.json")


# Coded so far: Added pytest verification for the 100-sample Stage 1 ML benchmark, <50ms P95 latency, 10/10 sanitizer resilience, and SHA-256 tamper check.
