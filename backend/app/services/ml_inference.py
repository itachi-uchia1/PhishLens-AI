"""Placeholder ML inference adapter (deferred beyond Prompt 1).

Compatibility note for future ML plug-in:
The existing ML artifact (ml_engine/models/model.pkl) was trained under
Python 3.14.7, scikit-learn 1.9.1, and joblib 1.6.0, whereas the Prompt 1
backend scaffold targets Python 3.11.15 with scikit-learn 1.5.0 and joblib 1.4.2.
Do not load real model artifacts until version compatibility is resolved.
"""

from __future__ import annotations


async def load_model_placeholder(model_path: str) -> bool:
    """Placeholder startup hook for future ML model loading."""
    _ = model_path
    return False


async def unload_model_placeholder() -> None:
    """Placeholder shutdown hook for releasing ML model state."""
    return None


async def predict_phishing_placeholder(url: str) -> float:
    """Placeholder inference entrypoint; deferred to ML integration milestone."""
    raise NotImplementedError(
        "ML inference service is a Prompt 1 placeholder and not yet implemented."
    )


# What we have coded so far: Created ML inference placeholder hooks in app/services/ml_inference.py.
