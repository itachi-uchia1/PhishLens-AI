"""API router package for PhishLens AI backend."""

from app.api.analyze import router as analyze_router
from app.api.feedback import router as feedback_router
from app.api.health import router as health_router
from app.api.integrations import router as integrations_router
from app.api.stats import router as stats_router

__all__ = [
    "analyze_router",
    "feedback_router",
    "health_router",
    "integrations_router",
    "stats_router",
]

# What we have coded so far: Exported health and v1 placeholder routers in app/api/__init__.py.
