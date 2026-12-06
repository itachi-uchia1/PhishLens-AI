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
import warnings
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import sklearn

from scripts.feature_extraction import FEATURE_NAMES, extract_features

_DEFAULT_MODELS_DIR = Path(__file__).resolve().parents[1] / "models"


class MLInterface:
    """Thread-safe, fail-closed inference adapter around the Stage 1 model bundle."""

    def __init__(
        self,
        models_dir: Path | str = _DEFAULT_MODELS_DIR,
        verify_sha256: bool = True,
    ) -> None:
        self.models_dir = Path(models_dir)
        self.verify_sha256 = bool(verify_sha256)
        self.is_ready: bool = False
        self.load_error: str | None = None
        self.model: Any = None
        self.model_version: str | None = None
        self.model_sha256: str | None = None
        self.expected_features: list[str] = []
        self.metadata: dict[str, Any] = {}
        self.version_warnings: list[str] = []
        self._load_and_validate()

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
            loaded_features = json.loads(features_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            self.load_error = "Failed to parse feature_names.json."
            return
        if not isinstance(loaded_features, list) or loaded_features != FEATURE_NAMES:
            self.load_error = "feature_names.json does not match expected 18-feature contract."
            return
        self.expected_features = [str(name) for name in loaded_features]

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

        try:
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                model = joblib.load(model_path)
            for warn in caught:
                self.version_warnings.append(str(warn.message))
        except Exception:  # noqa: BLE001 - corrupt pickles must fail closed cleanly
            self.load_error = "Failed to load serialized model.pkl artifact."
            return

        if not hasattr(model, "predict_proba"):
            self.load_error = "Loaded model artifact lacks predict_proba method."
            return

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
        return {
            "status": "ok" if self.is_ready else "unavailable",
            "model_version": self.model_version,
            "sha256": self.model_sha256,
            "sklearn_version": str(sklearn.__version__),
            "joblib_version": str(joblib.__version__),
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
            prob = float(probs[0][1])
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
