# PhishLens AI v2 — Backend Setup & Architecture Guide

> Note: Existing repository placeholder [backend/README.md](../README.md) was preserved untouched per project rules. This document serves as the Prompt 1 backend engineering guide inside `backend/docs/`.

## 1. Overview

This directory contains the **FastAPI Backend Foundation** for **PhishLens AI v2**, a hybrid phishing and quishing defence system combining a Chrome Manifest V3 extension, a Scikit-learn Stage 1 ML engine, Threat Intelligence, sanitized LLM contextual analysis, deterministic Policy Guard enforcement, and SQLite persistence.

## 2. High-Level Architecture (Prompt 1 Scaffold)

```text
backend/
├── app/
│   ├── main.py              # FastAPI app, lifespan hooks, CORS, latency middleware, /dashboard mount
│   ├── config.py            # Pydantic Settings (.env loading, frozen trusted-set properties)
│   ├── api/                 # Versioned route modules (/health, /ready, /api/v1/* placeholders)
│   ├── schemas/             # Pydantic request, response, and dashboard schemas
│   ├── services/            # Sanitizer, ML inference, threat intel, LLM, Policy Guard, QR parser (placeholders)
│   ├── database/            # SQLAlchemy async session, ORM models, CRUD (placeholders)
│   ├── utils/               # Logging utility (active) + domain / feature-extraction placeholders
│   └── static/              # Placeholder dashboard.html mounted at /dashboard
├── models/                  # Reserved for model artifacts (ignored in Git via .gitignore; .gitkeep tracked)
├── tests/                   # Pytest suite, conftest.py, and fixtures/
├── docs/                    # Backend setup and architecture docs
├── Dockerfile               # Multi-stage Python 3.11 slim image (non-root user, port 8000)
├── pyproject.toml           # Ruff, MyPy (disallow_untyped_defs), and Pytest configuration
├── requirements.txt         # Runtime & QA baseline dependencies (Python 3.11)
└── requirements-dev.txt     # Development/test dependencies (pytest-mock)
```

## 3. Current Implementation Status

### Implemented in Prompt 1
- Pydantic Settings configuration (`app/config.py`) with `.env` support, `SecretStr` optional API keys, `ML_THRESHOLD` validation, and immutable `frozenset` trusted-domain/UPI-payee properties.
- FastAPI application skeleton (`app/main.py`) with lifespan startup/shutdown hooks, CORS middleware, request logging + `X-Process-Time-Ms` latency middleware, and static dashboard mount at `/dashboard`.
- Liveness and readiness endpoints (`GET /health`, `GET /ready`) and root endpoint (`GET /`).
- Structured logging helper (`app/utils/logging.py`).
- Multi-stage non-root `Dockerfile`, `pyproject.toml`, `.env.example`, and `backend/.gitignore`.

### Explicitly Deferred Placeholders (Not Yet Implemented)
- **Database (`app/database/`):** `models.py`, `crud.py`, `session.py` — deferred to database persistence milestone.
- **ML Inference (`app/services/ml_inference.py`):** Model loading and Stage 1 inference are intentionally placeholders.
  - **Known Compatibility Note:** The existing `ml_engine/models/model.pkl` artifact was trained under `Python 3.14.7`, `scikit-learn==1.9.1`, and `joblib==1.6.0`, whereas the Prompt 1 backend baseline uses `Python 3.11.15`, `scikit-learn==1.5.0`, and `joblib==1.4.2`. This version compatibility gap must be resolved explicitly during the ML integration milestone before loading real `.pkl` artifacts.
- **Threat Intelligence (`app/services/threat_intel.py`):** Deferred to future prompt.
- **LLM Contextual Analyzer (`app/services/llm_analyzer.py`):** Deferred to future prompt.
- **Sanitizer (`app/services/sanitizer.py`):** Deferred to future prompt.
- **Policy Guard (`app/services/policy_guard.py`):** Deferred to future prompt.
- **QR/UPI Parser (`app/services/qr_parser.py`):** Deferred to future prompt.
- **API Endpoints (`app/api/analyze.py`, `feedback.py`, `stats.py`):** Placeholder stubs returning HTTP `501 Not Implemented` (fail-closed).
- **Dashboard (`app/static/dashboard.html`):** Static HTML placeholder; live telemetry/Chart.js frontend rendering deferred.

## 4. Prerequisites

- **Python:** `3.11` (project uses `.venv` at repository root with `Python 3.11.15`).
- **Package Installer:** `uv` (or `pip` inside a standard virtualenv).

## 5. Environment Setup & Dependency Installation

From the repository root (`PhishLens-AI/`):

1. Copy `backend/.env.example` to `backend/.env` locally (never commit `.env` or real credentials):
   ```bash
   cp backend/.env.example backend/.env
   ```
2. Install Prompt 1 dependencies into `.venv`:
   ```bash
   uv pip install --python .venv/bin/python -r backend/requirements.txt -r backend/requirements-dev.txt
   ```

> **Dependency Revisions Applied:**
> - Removed `chartjs==0.0.1` (Chart.js is a client-side JS library, not a required backend Python package).
> - Removed `httpx-mock==0.22.0`; basic HTTP/unit mocking uses Python stdlib `unittest.mock` (`respx` to be evaluated later if needed).

## 6. Running the FastAPI Server

From `backend/`:

```bash
../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

- **Liveness:** `http://127.0.0.1:8000/health`
- **Readiness:** `http://127.0.0.1:8000/ready`
- **Swagger UI:** `http://127.0.0.1:8000/docs`
- **Dashboard Placeholder:** `http://127.0.0.1:8000/dashboard`

## 7. Quality & Test Commands

From `backend/`:

```bash
../.venv/bin/ruff check .
../.venv/bin/mypy app tests
../.venv/bin/pytest
```
