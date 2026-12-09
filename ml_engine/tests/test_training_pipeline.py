"""End-to-end pytest suite for dataset_builder and train_model pipelines."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from scripts.dataset_builder import DATASET_COLUMNS, build_dataset
from scripts.feature_extraction import FEATURE_NAMES, extract_feature_vector
from scripts.ml_interface import compute_canonical_feature_names_sha256
from scripts.train_model import train_and_export


def test_dataset_builder_schema_balance_and_external_merge(tmp_path: Path) -> None:
    """Verify dataset schema, balanced classes, deterministic seed, and external CSV merge."""
    out_csv = tmp_path / "dataset.csv"
    df_first = build_dataset(output_path=out_csv, n_per_class=250, seed=42)
    assert list(df_first.columns) == DATASET_COLUMNS
    assert len(df_first) == 500
    assert df_first["label"].value_counts().to_dict() == {0: 250, 1: 250}
    assert (df_first["source"] == "synthetic_quishing_upi").sum() >= 50

    # Verify deterministic reproducibility with identical seed.
    out_csv_2 = tmp_path / "dataset_repeat.csv"
    df_second = build_dataset(output_path=out_csv_2, n_per_class=250, seed=42)
    pd.testing.assert_frame_equal(df_first, df_second)

    # Test external CSV cleaning, label normalization, and deduplication.
    external_csv = tmp_path / "external_urls.csv"
    existing_url = str(df_first.iloc[0]["url"])
    pd.DataFrame(
        [
            {"url": "  https://ext-benign.example.org/docs  ", "label": "benign"},
            {"url": "https://ext-phish.example.xyz/kyc", "label": "phishing"},
            {"url": "https://ext-phish.example.xyz/kyc", "label": 1},  # duplicate
            {"url": existing_url, "label": 1},  # overlaps starter dataset
            {"url": "   ", "label": 1},  # empty URL dropped
            {"url": "https://invalid-label.example.org", "label": "unknown"},  # invalid label
        ]
    ).to_csv(external_csv, index=False)

    merged_csv = tmp_path / "merged.csv"
    merged_df = build_dataset(
        output_path=merged_csv,
        n_per_class=250,
        seed=42,
        external_csv=external_csv,
    )
    assert len(merged_df) == 502
    assert "https://ext-benign.example.org/docs" in set(merged_df["url"])
    assert "https://ext-phish.example.xyz/kyc" in set(merged_df["url"])
    ext_rows = merged_df[merged_df["source"] == "external_csv"]
    assert len(ext_rows) == 2
    assert set(ext_rows["form_actions_json"]) == {"[]"}


def test_end_to_end_training_bundle_and_inference_contract(tmp_path: Path) -> None:
    """Verify model training, bundle export, SHA-256 integrity, and Member 3 contract."""
    data_path = tmp_path / "dataset.csv"
    models_dir = tmp_path / "models"
    reports_dir = tmp_path / "reports"

    build_dataset(output_path=data_path, n_per_class=450, seed=42)
    result = train_and_export(
        data_path=data_path,
        models_dir=models_dir,
        reports_dir=reports_dir,
        seed=42,
    )

    model_path = models_dir / "model.pkl"
    archive_path = models_dir / "archive" / "model_v1.pkl"
    feature_names_path = models_dir / "feature_names.json"
    metadata_path = models_dir / "metadata.json"
    cm_plot_path = reports_dir / "confusion_matrix_v1.png"
    fi_plot_path = reports_dir / "feature_importance_v1.png"
    versions_csv_path = reports_dir / "model_versions.csv"

    for artifact in (
        model_path,
        archive_path,
        feature_names_path,
        metadata_path,
        cm_plot_path,
        fi_plot_path,
        versions_csv_path,
    ):
        assert artifact.exists(), f"Missing expected artifact: {artifact}"
        assert artifact.stat().st_size > 0

    exported_features = json.loads(feature_names_path.read_text(encoding="utf-8"))
    assert exported_features == FEATURE_NAMES

    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    expected_keys = {
        "version",
        "trained_at",
        "sha256",
        "python_version",
        "sklearn_version",
        "joblib_version",
        "dataset_size",
        "train_size",
        "test_size",
        "accuracy",
        "precision",
        "recall",
        "f1",
        "roc_auc",
        "false_positive_rate",
    }
    assert expected_keys.issubset(metadata.keys())
    actual_sha256 = hashlib.sha256(model_path.read_bytes()).hexdigest()
    assert metadata["sha256"] == actual_sha256
    assert b"\r" not in feature_names_path.read_bytes()
    assert metadata["feature_names_sha256"] == compute_canonical_feature_names_sha256(
        feature_names_path
    )
    assert result["metadata"]["version"] == "v1"

    versions_df = pd.read_csv(versions_csv_path)
    assert len(versions_df) == 1
    assert versions_df.iloc[0]["sha256"] == actual_sha256

    # Verify Member 3 inference contract via joblib.load + (1, 18) numpy input.
    loaded_model = joblib.load(model_path)
    assert hasattr(loaded_model, "predict_proba")

    benign_vec = extract_feature_vector(
        url="https://sbi.co.in/login",
        dom_text="<form action='/login'><input type='password' name='password'></form>",
        form_actions=["/login"],
        qr_data=None,
        redirect_count=0,
        use_whois=False,
        whois_age_override=4500,
    )
    phish_vec = extract_feature_vector(
        url="https://sbi-kyc-urgent-verify.xyz/kyc/update?otp=1",
        dom_text=(
            "<h2>Urgent Account Blocked</h2>"
            "<p>Verify KYC and OTP immediately or account will be suspended.</p>"
            "<form action='https://cred-harvest-drop.xyz/collect'>"
            "<input type='password' name='pin'></form>"
        ),
        form_actions=["https://cred-harvest-drop.xyz/collect"],
        qr_data={"type": "upi", "payload": "upi://pay?pa=urgent.verify@ybl&am=4999.0"},
        redirect_count=2,
        use_whois=False,
        whois_age_override=3,
    )

    x_benign = np.asarray([benign_vec], dtype=np.float64)
    x_phish = np.asarray([phish_vec], dtype=np.float64)
    assert x_benign.shape == (1, len(exported_features))

    benign_prob = float(loaded_model.predict_proba(x_benign)[0][1])
    phish_prob = float(loaded_model.predict_proba(x_phish)[0][1])

    assert 0.0 <= benign_prob <= 1.0
    assert 0.0 <= phish_prob <= 1.0
    assert benign_prob < 0.35, f"Expected benign prob < 0.35, got {benign_prob:.4f}"
    assert phish_prob > 0.70, f"Expected phishing prob > 0.70, got {phish_prob:.4f}"

    # Verify single-prediction inference latency < 50ms.
    start = time.perf_counter()
    _ = float(loaded_model.predict_proba(x_phish)[0][1])
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    assert elapsed_ms < 50.0, f"Single inference took {elapsed_ms:.2f}ms"


# Coded so far: Added end-to-end pytest coverage for dataset generation, external CSV merging, model bundle export, SHA-256 verification, and <50ms inference latency.
