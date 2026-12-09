"""Dedicated Stage 1 ML inference adapter for PhishLens AI.

Decouples production/backend inference from training scripts (train_model.py,
dataset_builder.py), enforces artifact SHA-256 and feature-schema validation,
and obeys Section 8 fail-closed security rules (errors never become SAFE).
Python 3.11+ compatible.
"""

from __future__ import annotations

import hashlib
import json
import math
import platform
import warnings
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import sklearn

from .feature_extraction import FEATURE_NAMES, extract_features

_DEFAULT_MODELS_DIR = Path(__file__).resolve().parents[1] / "models"


def canonicalize_feature_names_bytes(raw_bytes: bytes) -> tuple[str, str]:
    """Decode strict UTF-8, normalize CRLF/CR line endings to LF, and compute SHA-256."""
    decoded = raw_bytes.decode("utf-8", errors="strict")
    normalized_text = decoded.replace("\r\n", "\n").replace("\r", "\n")
    digest = hashlib.sha256(normalized_text.encode("utf-8")).hexdigest()
    return normalized_text, digest


def compute_canonical_feature_names_sha256(feature_names_path: Path) -> str:
    """Return the canonical LF-normalized UTF-8 SHA-256 digest for feature_names.json."""
    _, digest = canonicalize_feature_names_bytes(feature_names_path.read_bytes())
    return digest


def _validate_feature_names_payload(
    loaded_features: object,
) -> tuple[list[str] | None, str | None]:
    """Validate structure, uniqueness, membership, and ordering of feature names."""
    if not isinstance(loaded_features, list) or not all(
        isinstance(name, str) and bool(name.strip()) for name in loaded_features
    ):
        return (
            None,
            "Invalid feature_names.json structure; expected a JSON list of feature names.",
        )

    validated = [str(name) for name in loaded_features]
    if len(set(validated)) != len(validated):
        return None, "feature_names.json contains duplicate feature names."

    expected_set = set(FEATURE_NAMES)
    loaded_set = set(validated)
    missing = [name for name in FEATURE_NAMES if name not in loaded_set]
    extra = [name for name in validated if name not in expected_set]
    if missing and extra:
        msg = (
            "feature_names.json contains modified or mismatched feature names "
            f"(missing={missing}, extra={extra})."
        )
        return None, msg
    if missing:
        return None, f"feature_names.json is missing required features: {missing}."
    if extra:
        return None, f"feature_names.json contains unexpected extra features: {extra}."
    if validated != FEATURE_NAMES:
        return (
            None,
            "feature_names.json feature ordering does not match the 18-feature contract.",
        )
    return validated, None


class MLInterface:
    """Thread-safe, fail-closed inference adapter around the Stage 1 model bundle."""

    def __init__(
        self,
        models_dir: Path | str = _DEFAULT_MODELS_DIR,
        verify_sha256: bool = True,
        strict_version_check: bool = False,
    ) -> None:
        raw_path = Path(models_dir)
        self.models_dir = raw_path.parent if raw_path.suffix.lower() == ".pkl" else raw_path
        self.verify_sha256 = bool(verify_sha256)
        self.strict_version_check = bool(strict_version_check)
        self.is_ready: bool = False
        self.load_error: str | None = None
        self.model: Any = None
        self.model_version: str | None = None
        self.model_sha256: str | None = None
        self.feature_names_sha256: str | None = None
        self.expected_features: list[str] = []
        self.metadata: dict[str, Any] = {}
        self.version_warnings: list[str] = []
        self._phishing_class_index: int = 1
        self._load_and_validate()

    @classmethod
    def from_model_path(
        cls,
        model_path: Path | str,
        verify_sha256: bool = True,
        strict_version_check: bool = False,
    ) -> MLInterface:
        """Instantiate MLInterface from either a model file path or bundle directory."""
        return cls(
            models_dir=model_path,
            verify_sha256=verify_sha256,
            strict_version_check=strict_version_check,
        )

    def _load_and_validate(self) -> None:
        """Load model bundle and verify checksums, feature schema, and versions."""
        model_path = self.models_dir / "model.pkl"
        features_path = self.models_dir / "feature_names.json"
        metadata_path = self.models_dir / "metadata.json"

        for req_path, label in (
            (metadata_path, "metadata.json"),
            (features_path, "feature_names.json"),
            (model_path, "model.pkl"),
        ):
            if not req_path.exists():
                self.load_error = f"Missing required ML artifact: {label}."
                return

        try:
            meta_raw = json.loads(metadata_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            self.load_error = "Failed to parse metadata.json."
            return
        if not isinstance(meta_raw, dict):
            self.load_error = "Invalid metadata.json structure."
            return
        self.metadata = meta_raw
        raw_ver = meta_raw.get("version")
        self.model_version = str(raw_ver) if raw_ver is not None else None

        try:
            actual_sha256 = hashlib.sha256(model_path.read_bytes()).hexdigest()
        except OSError:
            self.load_error = "Unable to read model.pkl bytes."
            return
        self.model_sha256 = actual_sha256

        expected_sha = str(meta_raw.get("sha256", ""))
        if self.verify_sha256 and actual_sha256 != expected_sha:
            self.load_error = "Model SHA-256 checksum mismatch against metadata.json."
            return

        try:
            features_bytes = features_path.read_bytes()
        except OSError:
            self.load_error = "Unable to read feature_names.json bytes."
            return

        try:
            normalized_features_text, canonical_features_sha256 = (
                canonicalize_feature_names_bytes(features_bytes)
            )
        except UnicodeDecodeError:
            self.feature_names_sha256 = None
            self.load_error = "Invalid UTF-8 encoding in feature_names.json."
            return

        self.feature_names_sha256 = canonical_features_sha256

        try:
            loaded_features = json.loads(normalized_features_text)
        except json.JSONDecodeError:
            self.load_error = "Failed to parse feature_names.json."
            return

        validated_features, feature_schema_error = _validate_feature_names_payload(loaded_features)
        if feature_schema_error is not None or validated_features is None:
            self.load_error = feature_schema_error or "Invalid feature_names.json payload."
            return

        if self.verify_sha256:
            expected_features_sha = meta_raw.get("feature_names_sha256")
            if not isinstance(expected_features_sha, str) or not expected_features_sha.strip():
                self.load_error = "Missing or invalid feature_names_sha256 in metadata.json."
                return
            if self.feature_names_sha256 != expected_features_sha:
                self.load_error = "feature_names.json SHA-256 mismatch against metadata.json."
                return

        self.expected_features = validated_features

        ser_fmt = meta_raw.get("serialization_format")
        if ser_fmt is not None and str(ser_fmt).strip().lower() != "joblib":
            self.load_error = f"Unsupported model serialization_format: {ser_fmt}."
            return

        meta_py = meta_raw.get("python_version")
        runtime_py = platform.python_version()
        if meta_py:
            meta_py_mm = ".".join(str(meta_py).split(".")[:2])
            runtime_py_mm = ".".join(runtime_py.split(".")[:2])
            if meta_py_mm != runtime_py_mm:
                self.version_warnings.append(
                    f"Python minor version mismatch: trained={meta_py}, runtime={runtime_py}"
                )
        meta_sklearn = meta_raw.get("sklearn_version")
        if meta_sklearn and str(meta_sklearn) != str(sklearn.__version__):
            self.version_warnings.append(
                f"scikit-learn version mismatch: trained={meta_sklearn}, "
                f"runtime={sklearn.__version__}"
            )
        meta_joblib = meta_raw.get("joblib_version")
        if meta_joblib and str(meta_joblib) != str(joblib.__version__):
            self.version_warnings.append(
                f"joblib version mismatch: trained={meta_joblib}, runtime={joblib.__version__}"
            )

        if self.strict_version_check and self.version_warnings:
            self.load_error = "; ".join(self.version_warnings)
            return

        try:
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                model = joblib.load(model_path)
            for warn in caught:
                self.version_warnings.append(str(warn.message))
        except Exception:  # noqa: BLE001 - corrupt pickles must fail closed cleanly
            self.load_error = "Failed to load serialized model.pkl artifact."
            return

        if self.strict_version_check and self.version_warnings:
            self.load_error = "; ".join(self.version_warnings)
            return

        if not hasattr(model, "predict_proba"):
            self.load_error = "Loaded model artifact lacks predict_proba method."
            return

        n_features_in = getattr(model, "n_features_in_", len(FEATURE_NAMES))
        if int(n_features_in) != len(FEATURE_NAMES):
            self.load_error = (
                f"Loaded model expects {n_features_in} features, "
                f"contract requires {len(FEATURE_NAMES)}."
            )
            return

        raw_classes = getattr(model, "classes_", None)
        if raw_classes is None:
            self.load_error = "Loaded model artifact lacks classes_ attribute."
            return
        classes_list = [int(c) for c in raw_classes]
        if set(classes_list) != {0, 1} or len(classes_list) != 2:
            self.load_error = f"Unexpected model classes_: {classes_list}. Expected [0, 1]."
            return
        self._phishing_class_index = classes_list.index(1)

        self.model = model
        self.is_ready = True
        self.load_error = None

    def _unavailable_response(self, error_msg: str) -> dict[str, Any]:
        """Return explicit fail-closed unavailable response (never SAFE)."""
        return {
            "status": "unavailable",
            "risk_probability": None,
            "risk_score_100": None,
            "prediction": "UNAVAILABLE",
            "model_version": self.model_version,
            "feature_vector": [],
            "features_dict": {},
            "error": error_msg,
        }

    def health(self) -> dict[str, Any]:
        """Report model readiness, checksum, runtime versions, and any load error."""
        raw_classes = getattr(self.model, "classes_", []) if self.model is not None else []
        return {
            "status": "ok" if self.is_ready else "unavailable",
            "model_version": self.model_version,
            "sha256": self.model_sha256,
            "feature_names_sha256": self.feature_names_sha256,
            "serialization_format": self.metadata.get("serialization_format", "joblib"),
            "python_version": platform.python_version(),
            "sklearn_version": str(sklearn.__version__),
            "joblib_version": str(joblib.__version__),
            "trained_python_version": self.metadata.get("python_version"),
            "trained_sklearn_version": self.metadata.get("sklearn_version"),
            "trained_joblib_version": self.metadata.get("joblib_version"),
            "runtime_compatible": bool(self.is_ready and not self.version_warnings),
            "supports_predict_proba": bool(
                self.model is not None and hasattr(self.model, "predict_proba")
            ),
            "classes": [int(c) for c in raw_classes],
            "class_mapping": {"0": "benign", "1": "phishing"},
            "feature_count": len(self.expected_features) if self.is_ready else 0,
            "version_warnings": list(self.version_warnings),
            "error": self.load_error,
        }

    def predict_features(self, features: list[float]) -> dict[str, Any]:
        """Score a pre-extracted 18-feature vector aligned with FEATURE_NAMES."""
        if not self.is_ready or self.model is None:
            return self._unavailable_response(self.load_error or "ML model is unavailable.")

        if not isinstance(features, (list, tuple)) or len(features) != len(FEATURE_NAMES):
            got_len = len(features) if isinstance(features, (list, tuple)) else "invalid"
            return self._unavailable_response(
                f"Expected {len(FEATURE_NAMES)} features, got {got_len}."
            )

        clean_vec: list[float] = []
        for val in features:
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                return self._unavailable_response("Feature vector contains non-numeric values.")
            fval = float(val)
            if not math.isfinite(fval):
                return self._unavailable_response("Feature vector contains non-finite values.")
            clean_vec.append(fval)

        try:
            x_arr = np.asarray([clean_vec], dtype=np.float64)
            probs = self.model.predict_proba(x_arr)
            prob = float(probs[0][self._phishing_class_index])
        except Exception:  # noqa: BLE001 - inference errors must fail closed as unavailable
            return self._unavailable_response("Stage 1 ML inference failed.")

        if not math.isfinite(prob):
            return self._unavailable_response("Model produced non-finite probability output.")

        bounded_prob = max(0.0, min(1.0, prob))
        features_dict = {
            name: float(val) for name, val in zip(FEATURE_NAMES, clean_vec, strict=True)
        }
        return {
            "status": "ok",
            "risk_probability": round(bounded_prob, 6),
            "risk_score_100": round(bounded_prob * 100),
            "prediction": "PHISHING" if bounded_prob >= 0.5 else "SAFE",
            "model_version": str(self.model_version or "unknown"),
            "feature_vector": clean_vec,
            "features_dict": features_dict,
            "error": None,
        }

    def predict(
        self,
        url: str,
        dom_text: str = "",
        form_actions: list[str] | None = None,
        qr_data: dict[str, Any] | None = None,
        redirect_count: int = 0,
        use_whois: bool = False,
        whois_age_override: int | None = None,
    ) -> dict[str, Any]:
        """Extract all 18 features from page context and return Stage 1 prediction."""
        if not self.is_ready or self.model is None:
            return self._unavailable_response(self.load_error or "ML model is unavailable.")

        try:
            extracted = extract_features(
                url=url,
                dom_text=dom_text,
                form_actions=form_actions,
                qr_data=qr_data,
                redirect_count=redirect_count,
                use_whois=use_whois,
                whois_age_override=whois_age_override,
            )
            ordered_vec = [float(extracted[name]) for name in FEATURE_NAMES]
        except Exception:  # noqa: BLE001 - feature extraction errors fail closed
            return self._unavailable_response("Stage 1 feature extraction failed.")

        return self.predict_features(ordered_vec)


# Coded so far: Built fail-closed MLInterface inference adapter with SHA-256 checksum, schema verification, and UNAVAILABLE error handling.
