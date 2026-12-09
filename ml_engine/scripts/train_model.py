"""Stage 1 Random Forest training pipeline and Member 3 bundle exporter.

Reads ml_engine/data/dataset.csv, extracts the exact 18 features via
scripts.feature_extraction (zero train-serve skew), evaluates on a stratified
80/20 split, exports the model delivery bundle, and generates evaluation charts.
Python 3.11+ compatible.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import platform
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import matplotlib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import (
    GroupShuffleSplit,
    StratifiedGroupKFold,
    StratifiedKFold,
    train_test_split,
)

from .feature_extraction import (
    FEATURE_NAMES,
    extract_domain,
    extract_feature_vector,
    extract_registered_domain,
)
from .ml_interface import canonicalize_feature_names_bytes

_ML_ENGINE_ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_DATA_PATH = _ML_ENGINE_ROOT / "data" / "dataset.csv"
_DEFAULT_MODELS_DIR = _ML_ENGINE_ROOT / "models"
_DEFAULT_REPORTS_DIR = _ML_ENGINE_ROOT / "reports"
_ARCHIVE_VERSION_RE = re.compile(r"^model_v(\d+)\.pkl$")

_TRACKING_COLUMNS: list[str] = [
    "version",
    "timestamp",
    "sha256",
    "dataset_size",
    "accuracy",
    "precision",
    "recall",
    "f1",
    "fpr",
]


def _safe_json_list(raw_val: Any) -> list[str]:
    """Parse a JSON list of form action strings safely."""
    if raw_val is None or (isinstance(raw_val, float) and np.isnan(raw_val)):
        return []
    if isinstance(raw_val, list):
        return [str(item) for item in raw_val]
    text = str(raw_val).strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return []
    if isinstance(parsed, list):
        return [str(item) for item in parsed]
    return []


def _safe_json_dict(raw_val: Any) -> dict[str, Any] | None:
    """Parse an optional JSON dictionary (e.g., QR payload) safely."""
    if raw_val is None or (isinstance(raw_val, float) and np.isnan(raw_val)):
        return None
    if isinstance(raw_val, dict):
        return raw_val
    text = str(raw_val).strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _safe_int(raw_val: Any, default: int = 0) -> int:
    """Safely coerce a numeric field to non-negative int."""
    if raw_val is None or (isinstance(raw_val, float) and np.isnan(raw_val)):
        return default
    try:
        return max(0, int(float(raw_val)))
    except (TypeError, ValueError):
        return default


def parse_version_number(version: int | str | None) -> int | None:
    """Parse integer or 'vN' version tag into a positive integer version number."""
    if version is None:
        return None
    if isinstance(version, bool):
        msg = f"Invalid model version type: {version!r}"
        raise TypeError(msg)
    if isinstance(version, int):
        if version < 1:
            msg = f"Model version must be >= 1, got {version}"
            raise ValueError(msg)
        return version
    text = str(version).strip().lower()
    if text.startswith("v"):
        text = text[1:].strip()
    if not text.isdigit():
        msg = f"Invalid model version string: {version!r}. Expected e.g. 'v2' or '2'."
        raise ValueError(msg)
    parsed = int(text)
    if parsed < 1:
        msg = f"Model version must be >= 1, got {version!r}"
        raise ValueError(msg)
    return parsed


def _next_version_number(archive_dir: Path, explicit_version: int | None) -> int:
    """Determine the numeric model version, auto-incrementing when omitted."""
    if explicit_version is not None:
        return max(1, int(explicit_version))
    if not archive_dir.exists():
        return 1
    existing_versions: list[int] = []
    for entry in archive_dir.iterdir():
        match = _ARCHIVE_VERSION_RE.match(entry.name)
        if match:
            existing_versions.append(int(match.group(1)))
    return (max(existing_versions) + 1) if existing_versions else 1


def build_feature_matrix(df: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
    """Extract the 18-feature matrix and binary label array from a dataset DataFrame."""
    feature_rows: list[list[float]] = []
    labels: list[int] = []

    for _, row in df.iterrows():
        url = "" if pd.isna(row.get("url")) else str(row["url"])
        dom_text = "" if pd.isna(row.get("dom_text")) else str(row["dom_text"])
        form_actions = _safe_json_list(row.get("form_actions_json"))
        qr_data = _safe_json_dict(row.get("qr_data_json"))
        redirect_count = _safe_int(row.get("redirect_count"), default=0)
        whois_age = _safe_int(row.get("whois_age_days"), default=0)

        vec = extract_feature_vector(
            url=url,
            dom_text=dom_text,
            form_actions=form_actions,
            qr_data=qr_data,
            redirect_count=redirect_count,
            use_whois=False,
            whois_age_override=whois_age,
        )
        feature_rows.append(vec)
        labels.append(int(row["label"]))

    x_mat = np.asarray(feature_rows, dtype=np.float64)
    y_vec = np.asarray(labels, dtype=np.int64)
    return x_mat, y_vec


def _save_confusion_matrix_plot(
    cm: np.ndarray,
    output_path: Path,
    version_tag: str,
    accuracy: float,
    fpr: float,
) -> None:
    """Render and save a labeled confusion matrix PNG chart."""
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import seaborn as sns

    fig, ax = plt.subplots(figsize=(6.5, 5.2), dpi=200)
    totals = cm.sum() if cm.sum() > 0 else 1
    annot = np.empty_like(cm, dtype=object)
    for row_idx in range(cm.shape[0]):
        for col_idx in range(cm.shape[1]):
            count = int(cm[row_idx, col_idx])
            pct = (count / totals) * 100.0
            annot[row_idx, col_idx] = f"{count}\n({pct:.1f}%)"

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
        f"PhishLens Stage 1 Confusion Matrix ({version_tag})\n"
        f"Accuracy={accuracy:.4f} | FPR={fpr:.4f}"
    )
    ax.set_xlabel("Model Prediction")
    ax.set_ylabel("Ground Truth")
    fig.tight_layout()
    fig.savefig(output_path, dpi=200)
    plt.close(fig)


def _save_feature_importance_plot(
    importances: np.ndarray,
    feature_names: list[str],
    output_path: Path,
    version_tag: str,
) -> None:
    """Render and save a horizontal bar chart of all 18 feature importances."""
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    order = np.argsort(importances)
    sorted_names = [feature_names[idx] for idx in order]
    sorted_vals = [float(importances[idx]) for idx in order]

    fig, ax = plt.subplots(figsize=(8.5, 6.5), dpi=200)
    bars = ax.barh(sorted_names, sorted_vals, color="#2b6cb0")
    max_val = max(sorted_vals) if sorted_vals else 1.0
    ax.set_xlim(0.0, max(0.05, max_val * 1.18))
    for bar, val in zip(bars, sorted_vals, strict=True):
        ax.text(
            val + (max_val * 0.015),
            bar.get_y() + (bar.get_height() / 2.0),
            f"{val:.4f}",
            va="center",
            fontsize=8,
        )
    ax.set_title(f"PhishLens Stage 1 Feature Importance ({version_tag})")
    ax.set_xlabel("Random Forest Mean Decrease in Impurity")
    ax.set_ylabel("Feature")
    fig.tight_layout()
    fig.savefig(output_path, dpi=200)
    plt.close(fig)


def _append_version_tracking(
    csv_path: Path,
    row_data: dict[str, Any],
) -> None:
    """Append a model evaluation row to model_versions.csv, writing header if new."""
    file_exists = csv_path.exists() and csv_path.stat().st_size > 0
    with csv_path.open("a", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=_TRACKING_COLUMNS)
        if not file_exists:
            writer.writeheader()
        writer.writerow({col: row_data[col] for col in _TRACKING_COLUMNS})


def extract_domain_groups(df: pd.DataFrame) -> np.ndarray:
    """Return non-empty registered-domain group identifiers for domain-disjoint CV/splits."""
    has_group_col = "domain_group" in df.columns
    groups: list[str] = []
    for idx, (_, row) in enumerate(df.iterrows()):
        raw_group = ""
        if has_group_col and not pd.isna(row.get("domain_group")):
            raw_group = str(row["domain_group"]).strip().lower()
        if raw_group:
            groups.append(raw_group)
            continue
        url = "" if pd.isna(row.get("url")) else str(row["url"])
        reg = extract_registered_domain(url) or extract_domain(url)
        groups.append(reg if reg else f"row_{idx}")
    return np.asarray(groups, dtype=object)


def _build_random_forest(seed: int = 42) -> RandomForestClassifier:
    """Build Stage 1 Random Forest classifier with reproducible hyperparameters."""
    return RandomForestClassifier(
        n_estimators=100,
        max_depth=14,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=seed,
        n_jobs=-1,
    )


def _compute_dataset_breakdown(df: pd.DataFrame, groups: np.ndarray) -> dict[str, Any]:
    """Compute real vs. synthetic vs. feedback dataset provenance counts."""
    source_counts: dict[str, int] = {}
    real_count = 0
    synthetic_count = 0
    human_feedback_count = 0
    other_count = 0

    if "source" in df.columns:
        raw_sources = df["source"].fillna("unknown").astype(str)
    else:
        raw_sources = pd.Series(["unknown"] * len(df))

    for src in raw_sources:
        cleaned = src.strip() or "unknown"
        source_counts[cleaned] = source_counts.get(cleaned, 0) + 1
        if cleaned in {
            "openphish",
            "urlhaus",
            "phishing_database",
            "phishunt",
            "tranco",
            "external_csv",
        }:
            real_count += 1
        elif cleaned.startswith("synthetic_"):
            synthetic_count += 1
        elif cleaned == "human_feedback":
            human_feedback_count += 1
        else:
            other_count += 1

    return {
        "real_count": real_count,
        "synthetic_count": synthetic_count,
        "human_feedback_count": human_feedback_count,
        "other_count": other_count,
        "unique_domain_groups": len(np.unique(groups)) if len(groups) > 0 else 0,
        "source_counts": dict(sorted(source_counts.items())),
    }


def _compute_binary_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_prob: np.ndarray,
) -> dict[str, Any]:
    """Compute core binary classification metrics including ROC-AUC and FPR."""
    accuracy = float(accuracy_score(y_true, y_pred))
    precision = float(precision_score(y_true, y_pred, zero_division=0))
    recall = float(recall_score(y_true, y_pred, zero_division=0))
    f1 = float(f1_score(y_true, y_pred, zero_division=0))
    roc_auc = float(roc_auc_score(y_true, y_prob)) if len(np.unique(y_true)) == 2 else 0.0
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, _fn, _tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    return {
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "roc_auc": roc_auc,
        "fpr": fpr,
        "confusion_matrix": cm,
    }


def _run_stratified_group_cv(
    x_mat: np.ndarray,
    y_vec: np.ndarray,
    groups: np.ndarray,
    seed: int = 42,
    n_splits: int = 5,
) -> dict[str, Any]:
    """Run domain-grouped stratified K-fold CV and aggregate mean/std validation metrics."""
    unique_groups = len(np.unique(groups))
    class_counts = np.bincount(y_vec, minlength=2)
    min_class_count = int(min(class_counts[0], class_counts[1]))

    if unique_groups >= n_splits and min_class_count >= n_splits:
        splitter: Any = StratifiedGroupKFold(n_splits=n_splits)
        split_iter = list(splitter.split(x_mat, y_vec, groups=groups))
    else:
        fallback_splits = max(2, min(n_splits, min_class_count))
        splitter = StratifiedKFold(n_splits=fallback_splits, shuffle=True, random_state=seed)
        split_iter = list(splitter.split(x_mat, y_vec))

    accs: list[float] = []
    f1s: list[float] = []
    aucs: list[float] = []
    fprs: list[float] = []

    for fold_train_idx, fold_val_idx in split_iter:
        if len(np.unique(y_vec[fold_train_idx])) < 2 or len(np.unique(y_vec[fold_val_idx])) < 2:
            continue
        fold_model = _build_random_forest(seed)
        fold_model.fit(x_mat[fold_train_idx], y_vec[fold_train_idx])
        y_pred = fold_model.predict(x_mat[fold_val_idx])
        y_prob = fold_model.predict_proba(x_mat[fold_val_idx])[:, 1]
        metrics = _compute_binary_metrics(y_vec[fold_val_idx], y_pred, y_prob)
        accs.append(float(metrics["accuracy"]))
        f1s.append(float(metrics["f1"]))
        aucs.append(float(metrics["roc_auc"]))
        fprs.append(float(metrics["fpr"]))

    return {
        "cv_folds": len(accs),
        "cv_accuracy_mean": round(float(np.mean(accs)), 6) if accs else 0.0,
        "cv_accuracy_std": round(float(np.std(accs)), 6) if accs else 0.0,
        "cv_f1_mean": round(float(np.mean(f1s)), 6) if f1s else 0.0,
        "cv_roc_auc_mean": round(float(np.mean(aucs)), 6) if aucs else 0.0,
        "cv_fpr_mean": round(float(np.mean(fprs)), 6) if fprs else 0.0,
    }


def _split_domain_disjoint(
    x_mat: np.ndarray,
    y_vec: np.ndarray,
    groups: np.ndarray,
    seed: int = 42,
) -> tuple[np.ndarray, np.ndarray, str]:
    """Create a domain-disjoint 80/20 split using StratifiedGroupKFold with GroupShuffle fallback."""
    n_samples = len(y_vec)
    unique_groups = len(np.unique(groups))

    if unique_groups >= 5:
        sgkf = StratifiedGroupKFold(n_splits=5)
        for train_idx, test_idx in sgkf.split(x_mat, y_vec, groups=groups):
            if len(np.unique(y_vec[train_idx])) == 2 and len(np.unique(y_vec[test_idx])) == 2:
                return train_idx, test_idx, "stratified_group_kfold"

    if unique_groups >= 2:
        gss = GroupShuffleSplit(n_splits=5, test_size=0.20, random_state=seed)
        for train_idx, test_idx in gss.split(x_mat, y_vec, groups=groups):
            if len(np.unique(y_vec[train_idx])) == 2 and len(np.unique(y_vec[test_idx])) == 2:
                return train_idx, test_idx, "group_shuffle_split"

    indices = np.arange(n_samples)
    train_idx, test_idx = train_test_split(
        indices,
        test_size=0.20,
        stratify=y_vec,
        random_state=seed,
    )
    return train_idx, test_idx, "stratified_train_test_split_fallback"


def evaluate_candidate_model(
    data_path: Path = _DEFAULT_DATA_PATH,
    seed: int = 42,
) -> dict[str, Any]:
    """Train a candidate Random Forest on a domain-disjoint 80/20 split plus 5-fold group CV."""
    df = pd.read_csv(data_path)
    x_mat, y_vec = build_feature_matrix(df)
    groups = extract_domain_groups(df)
    dataset_breakdown = _compute_dataset_breakdown(df, groups)
    cv_metrics = _run_stratified_group_cv(x_mat, y_vec, groups, seed=seed, n_splits=5)

    train_idx, test_idx, split_strategy = _split_domain_disjoint(
        x_mat, y_vec, groups, seed=seed
    )
    domain_overlap_count = (
        len(set(groups[train_idx]) & set(groups[test_idx]))
        if split_strategy != "stratified_train_test_split_fallback"
        else 0
    )

    x_train, x_test = x_mat[train_idx], x_mat[test_idx]
    y_train, y_test = y_vec[train_idx], y_vec[test_idx]

    model = _build_random_forest(seed)
    model.fit(x_train, y_train)
    # Disable parallel joblib dispatch after training so single-row inference stays <5ms.
    model.n_jobs = 1

    y_pred = model.predict(x_test)
    y_prob = model.predict_proba(x_test)[:, 1]
    holdout_metrics = _compute_binary_metrics(y_test, y_pred, y_prob)
    importances = np.asarray(model.feature_importances_, dtype=np.float64)

    return {
        "model": model,
        "dataset_size": len(df),
        "train_size": len(y_train),
        "test_size": len(y_test),
        "accuracy": float(holdout_metrics["accuracy"]),
        "precision": float(holdout_metrics["precision"]),
        "recall": float(holdout_metrics["recall"]),
        "f1": float(holdout_metrics["f1"]),
        "roc_auc": float(holdout_metrics["roc_auc"]),
        "false_positive_rate": float(holdout_metrics["fpr"]),
        "confusion_matrix": holdout_metrics["confusion_matrix"],
        "importances": importances,
        "split_strategy": split_strategy,
        "domain_overlap_count": domain_overlap_count,
        "cv_metrics": cv_metrics,
        "dataset_breakdown": dataset_breakdown,
    }


def export_model_bundle(
    candidate: dict[str, Any],
    models_dir: Path = _DEFAULT_MODELS_DIR,
    reports_dir: Path = _DEFAULT_REPORTS_DIR,
    version: int | str | None = None,
    extra_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Export an evaluated candidate model bundle, charts, and version history row."""
    archive_dir = models_dir / "archive"
    models_dir.mkdir(parents=True, exist_ok=True)
    archive_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)

    parsed_version = parse_version_number(version)
    version_num = _next_version_number(archive_dir, parsed_version)
    version_tag = f"v{version_num}"
    trained_at = datetime.now(UTC).isoformat()

    model = candidate["model"]
    accuracy = float(candidate["accuracy"])
    precision = float(candidate["precision"])
    recall = float(candidate["recall"])
    f1 = float(candidate["f1"])
    roc_auc = float(candidate["roc_auc"])
    fpr = float(candidate["false_positive_rate"])
    dataset_size = int(candidate["dataset_size"])
    train_size = int(candidate["train_size"])
    test_size = int(candidate["test_size"])
    cm = candidate["confusion_matrix"]
    importances = np.asarray(candidate["importances"], dtype=np.float64)

    model_path = models_dir / "model.pkl"
    archive_model_path = archive_dir / f"model_{version_tag}.pkl"
    joblib.dump(model, model_path)
    shutil.copy2(model_path, archive_model_path)

    sha256_digest = hashlib.sha256(model_path.read_bytes()).hexdigest()

    feature_names_path = models_dir / "feature_names.json"
    feature_names_path.write_text(
        json.dumps(FEATURE_NAMES, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    _, feature_names_sha256 = canonicalize_feature_names_bytes(feature_names_path.read_bytes())

    classes_list = [int(c) for c in getattr(model, "classes_", [0, 1])]
    metadata: dict[str, Any] = {
        "version": version_tag,
        "trained_at": trained_at,
        "sha256": sha256_digest,
        "feature_names_sha256": feature_names_sha256,
        "serialization_format": "joblib",
        "python_version": platform.python_version(),
        "sklearn_version": str(sklearn.__version__),
        "joblib_version": str(joblib.__version__),
        "feature_count": len(FEATURE_NAMES),
        "classes": classes_list,
        "class_mapping": {"0": "benign", "1": "phishing"},
        "supports_predict_proba": bool(hasattr(model, "predict_proba")),
        "dataset_size": dataset_size,
        "train_size": train_size,
        "test_size": test_size,
        "accuracy": round(accuracy, 6),
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
        "roc_auc": round(roc_auc, 6),
        "false_positive_rate": round(fpr, 6),
        "split_strategy": str(candidate.get("split_strategy", "stratified_group_kfold")),
        "domain_overlap_count": int(candidate.get("domain_overlap_count", 0)),
    }
    cv_metrics = candidate.get("cv_metrics")
    if isinstance(cv_metrics, dict):
        metadata.update(cv_metrics)
    dataset_breakdown = candidate.get("dataset_breakdown")
    if isinstance(dataset_breakdown, dict):
        metadata["dataset_breakdown"] = dataset_breakdown
    if extra_metadata:
        metadata.update(extra_metadata)

    metadata_path = models_dir / "metadata.json"
    metadata_path.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")

    cm_plot_path = reports_dir / f"confusion_matrix_{version_tag}.png"
    fi_plot_path = reports_dir / f"feature_importance_{version_tag}.png"
    _save_confusion_matrix_plot(cm, cm_plot_path, version_tag, accuracy, fpr)
    _save_feature_importance_plot(importances, FEATURE_NAMES, fi_plot_path, version_tag)

    _append_version_tracking(
        reports_dir / "model_versions.csv",
        {
            "version": version_tag,
            "timestamp": trained_at,
            "sha256": sha256_digest,
            "dataset_size": dataset_size,
            "accuracy": round(accuracy, 6),
            "precision": round(precision, 6),
            "recall": round(recall, 6),
            "f1": round(f1, 6),
            "fpr": round(fpr, 6),
        },
    )

    ranked_features = sorted(
        zip(FEATURE_NAMES, [float(val) for val in importances], strict=True),
        key=lambda item: item[1],
        reverse=True,
    )

    return {
        "metadata": metadata,
        "model_path": str(model_path),
        "archive_model_path": str(archive_model_path),
        "confusion_matrix_path": str(cm_plot_path),
        "feature_importance_path": str(fi_plot_path),
        "top_features": ranked_features[:5],
    }


def train_and_export(
    data_path: Path = _DEFAULT_DATA_PATH,
    models_dir: Path = _DEFAULT_MODELS_DIR,
    reports_dir: Path = _DEFAULT_REPORTS_DIR,
    version: int | str | None = None,
    seed: int = 42,
) -> dict[str, Any]:
    """Train Stage 1 Random Forest, evaluate on 20% holdout, and export bundle."""
    candidate = evaluate_candidate_model(data_path=data_path, seed=seed)
    return export_model_bundle(
        candidate=candidate,
        models_dir=models_dir,
        reports_dir=reports_dir,
        version=version,
    )


def main() -> None:
    """CLI entry point for training and exporting the Stage 1 Random Forest bundle."""
    parser = argparse.ArgumentParser(description="Train PhishLens AI Stage 1 Random Forest.")
    parser.add_argument(
        "--data",
        type=Path,
        default=_DEFAULT_DATA_PATH,
        help="Input dataset CSV path (default: ml_engine/data/dataset.csv)",
    )
    parser.add_argument(
        "--models-dir",
        type=Path,
        default=_DEFAULT_MODELS_DIR,
        help="Output models directory (default: ml_engine/models)",
    )
    parser.add_argument(
        "--reports-dir",
        type=Path,
        default=_DEFAULT_REPORTS_DIR,
        help="Output reports directory (default: ml_engine/reports)",
    )
    parser.add_argument(
        "--version",
        type=str,
        default=None,
        help="Optional version override such as '2' or 'v2' (auto-increments if omitted)",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed (default: 42)",
    )
    args = parser.parse_args()

    result = train_and_export(
        data_path=args.data,
        models_dir=args.models_dir,
        reports_dir=args.reports_dir,
        version=args.version,
        seed=args.seed,
    )
    meta = result["metadata"]
    print(f"Model Bundle Exported: {meta['version']} | sha256={meta['sha256']}")
    print(
        f"Dataset: total={meta['dataset_size']} | "
        f"train={meta['train_size']} | test={meta['test_size']} | "
        f"split={meta.get('split_strategy', 'unknown')}"
    )
    breakdown = meta.get("dataset_breakdown")
    if isinstance(breakdown, dict):
        print(
            f"Provenance: real={breakdown.get('real_count', 0)} | "
            f"synthetic={breakdown.get('synthetic_count', 0)} | "
            f"human_feedback={breakdown.get('human_feedback_count', 0)} | "
            f"unique_domains={breakdown.get('unique_domain_groups', 0)}"
        )
    print(f"Accuracy:  {meta['accuracy']:.4f}")
    print(f"Precision: {meta['precision']:.4f}")
    print(f"Recall:    {meta['recall']:.4f}")
    print(f"F1-Score:  {meta['f1']:.4f}")
    print(f"ROC-AUC:   {meta['roc_auc']:.4f}")
    print(f"FPR:       {meta['false_positive_rate']:.4f}")
    if "cv_accuracy_mean" in meta:
        print(
            f"5-Fold Domain-Grouped CV: "
            f"Acc={meta['cv_accuracy_mean']:.4f}+/-{meta['cv_accuracy_std']:.4f} | "
            f"F1={meta['cv_f1_mean']:.4f} | "
            f"ROC-AUC={meta['cv_roc_auc_mean']:.4f} | "
            f"FPR={meta['cv_fpr_mean']:.4f}"
        )
    print("Top 5 Features:")
    for feat_name, score in result["top_features"]:
        print(f"  - {feat_name}: {score:.4f}")


if __name__ == "__main__":
    main()


# Coded so far: Built Stage 1 Random Forest training pipeline, Member 3 bundle exporter, evaluation charts, and version history tracking.
