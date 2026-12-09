"""Fail-closed Stage 1 ML inference adapter boundary (artifact loading deferred).

Compatibility note for future ML plug-in:
The existing ML artifact (ml_engine/models/model.pkl) was trained under
Python 3.14.7, scikit-learn 1.9.1, and joblib 1.6.0, whereas this backend runtime
targets Python 3.11.15 with scikit-learn 1.5.0 and joblib 1.4.2.
This adapter intentionally never force-loads incompatible pickled model files;
uninjected calls fail closed as ``MLPredictionStatus.UNAVAILABLE`` without returning
any zero-risk or ``"SAFE"`` score.
"""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Callable, Mapping
from typing import Any, Literal

from app.config import Settings, get_settings
from app.schemas.policy import MLPredictionResult, MLPredictionStatus
from app.schemas.sanitization import SanitizationResult, SanitizerInputType
from app.services.llm_base import redact_sensitive_error_text

MLPredictorCallable = Callable[..., Any]


class MLInferenceAdapter:
    """Typed, injectable fail-closed Stage 1 ML boundary for the scan pipeline."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        predictor: MLPredictorCallable | None = None,
        load_error: str | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._predictor = predictor
        self._load_error = load_error

    @property
    def is_ready(self) -> bool:
        """Return True only when a compatible predictor dependency has been supplied."""
        return self._predictor is not None and self._load_error is None

    @property
    def readiness_state(self) -> Literal["ready", "placeholder", "unavailable"]:
        """Report accurate readiness without claiming compatibility from raw disk artifacts."""
        if self._load_error:
            return "unavailable"
        if self._predictor is not None:
            return "ready"
        return "placeholder"

    async def predict(
        self,
        *,
        normalized_url: str | None,
        sanitized: SanitizationResult,
        target_type: SanitizerInputType,
        timeout_seconds: float = 5.0,
    ) -> MLPredictionResult:
        """Execute Stage 1 ML scoring safely, failing closed on missing/invalid/errored models."""
        if self._load_error:
            return MLPredictionResult(
                status=MLPredictionStatus.UNAVAILABLE,
                error_detail=redact_sensitive_error_text(self._load_error, max_length=280),
            )
        if self._predictor is None:
            return MLPredictionResult(
                status=MLPredictionStatus.UNAVAILABLE,
                error_detail=(
                    "Stage 1 ML model loading is deferred due to artifact compatibility; "
                    "no predictor is active."
                ),
            )

        try:
            raw_call = self._predictor(
                normalized_url=normalized_url,
                sanitized=sanitized,
                target_type=target_type,
            )
            if inspect.isawaitable(raw_call):
                raw_outcome = await asyncio.wait_for(raw_call, timeout=max(0.5, timeout_seconds))
            else:
                raw_outcome = raw_call
        except TimeoutError:
            return MLPredictionResult(
                status=MLPredictionStatus.UNAVAILABLE,
                error_detail="Stage 1 ML predictor timed out.",
            )
        except Exception as exc:
            return MLPredictionResult(
                status=MLPredictionStatus.UNAVAILABLE,
                error_detail=redact_sensitive_error_text(
                    f"Stage 1 ML predictor failed ({type(exc).__name__}).",
                    max_length=280,
                ),
            )

        if isinstance(raw_outcome, MLPredictionResult):
            return raw_outcome
        if isinstance(raw_outcome, Mapping):
            return MLPredictionResult.from_ml_interface(raw_outcome)
        return MLPredictionResult(
            status=MLPredictionStatus.INVALID,
            error_detail="ML predictor returned an unsupported payload type.",
        )


async def load_model_placeholder(model_path: str) -> bool:
    """Placeholder startup hook; does not force-load incompatible model artifacts."""
    _ = model_path
    return False


async def unload_model_placeholder() -> None:
    """Placeholder shutdown hook for releasing ML model state."""
    return None


async def predict_phishing_placeholder(url: str) -> float:
    """Legacy Prompt 1 placeholder entrypoint; deferred to full artifact compatibility."""
    _ = url
    raise NotImplementedError(
        "ML inference service is a Prompt 1 placeholder and not yet implemented."
    )


# What we have coded so far: Implemented fail-closed MLInferenceAdapter boundary.
