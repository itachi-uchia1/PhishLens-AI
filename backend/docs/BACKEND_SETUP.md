# PhishLens AI v2 — Backend Setup & Architecture Guide

> Note: Existing repository files ([backend/README.md](../README.md), [backend/greetings.txt](../greetings.txt), [backend/hello.py](../hello.py), and [backend/hi.py](../hi.py)) are preserved untouched.

## 1. Overview

This directory contains the **FastAPI Backend** for **PhishLens AI v2**, a hybrid phishing and quishing defence system combining a Chrome Manifest V3 extension, a Scikit-learn Stage 1 ML engine, Threat Intelligence, sanitized LLM contextual analysis, deterministic Policy Guard enforcement, and asynchronous SQLite persistence.

## 2. Directory Architecture

```text
backend/
├── app/
│   ├── main.py              # FastAPI app, lifespan DB init/shutdown, CORS, latency middleware, /dashboard mount
│   ├── config.py            # Pydantic Settings (.env loading, resolved SQLite path, frozen trusted sets)
│   ├── api/                 # /health, fail-closed /ready, and /api/v1/* placeholders
│   ├── schemas/             # Pydantic request, response, and dashboard schemas
│   ├── database/            # SQLAlchemy 2.0 ORM models, async session DI, CRUD layer
│   ├── services/            # Sanitizer, ML inference, threat intel, LLM, Policy Guard, QR parser (placeholders)
│   ├── utils/               # Logging utility (active) + domain / feature-extraction placeholders
│   └── static/              # Placeholder dashboard.html mounted at /dashboard
├── alembic/                 # Async Alembic migration environment and versioned revisions
├── alembic.ini              # Alembic configuration
├── models/                  # Reserved for model artifacts (ignored in Git; .gitkeep tracked)
├── tests/                   # Pytest suite, isolated conftest.py, and fixtures/
├── docs/                    # Backend architecture and setup documentation
├── Dockerfile               # Multi-stage Python 3.11 slim image (non-root user, port 8000)
├── pyproject.toml           # Ruff, MyPy (disallow_untyped_defs), and Pytest configuration
├── requirements.txt         # Runtime, database, Alembic, and QA dependencies (Python 3.11)
└── requirements-dev.txt     # Development/test extras (pytest-mock)
```

## 3. Asynchronous Database Architecture (Prompt 2)

### Database Engine & Location
- **Driver & ORM:** SQLAlchemy `2.0.35` (`sqlalchemy[asyncio]` + `greenlet==3.5.6`) with `aiosqlite==0.20.0`.
- **Environment Variable:** `DATABASE_URL` (default in `.env.example` and `app/config.py`: `sqlite+aiosqlite:///./phishlens.db`).
- **Consistent Path Resolution:** Relative SQLite paths in `DATABASE_URL` (such as `./phishlens.db`) are resolved deterministically against `backend/` (`app/config.py:Settings.resolved_database_url`), so starting Uvicorn or Alembic from any working directory always opens the single file `backend/phishlens.db`.
- **SQLite Integrity Pragmas:** Every DBAPI connection enables `PRAGMA foreign_keys=ON` and `PRAGMA busy_timeout=5000` via an engine `connect` listener in `app/database/session.py`.

### ORM Models & Relationships (`app/database/models.py`)
1. **`Scan` (`scans`):** Core scan summary (`id`, `submitted_url`, `normalized_target`, `scan_type`, `risk_score` bounded `[0.0, 100.0]`, `final_decision`, `scan_status`, `model_version`, `created_at`, `updated_at`).
2. **`ScanDetail` (`scan_details`):** Categorized stage details tied many-to-one with `Scan` (`scan_id` FK `ON DELETE CASCADE`, `analysis_category`, `result_summary`, `ml_score`, `threat_intel_summary`, `llm_summary`, `feature_summary`, `qr_upi_summary`, `decision_explanation`, `created_at`) — without storing full page DOM or unnecessary PII.
3. **`Feedback` (`feedback`):** User/analyst feedback (`id`, optional `scan_id` FK `ON DELETE SET NULL`, `feedback_type`, `user_feedback_value`, `notes`, `created_at`).
4. **`AuditLog` (`audit_logs`):** Non-sensitive decision/action audit log (`id`, `event_category`, optional `scan_id` FK `ON DELETE SET NULL`, `action_summary`, `metadata_json`, `created_at`).
5. **`ThreatCache` (`threat_cache`):** Lookup cache (`id`, `normalized_indicator`, `threat_source`, `threat_classification`, `lookup_result`, `checked_at`, `expires_at`, `created_at`, `updated_at`) with unique constraint `(normalized_indicator, threat_source)`.
6. **`SystemEvent` (`system_events`):** Lifecycle and operational event records (`id`, `event_type`, `event_summary`, `severity`, `metadata_json`, `created_at`).

### Lifespan Initialization, Readiness, & Session Dependency
- **Startup (`app/main.py` lifespan):** Calls `init_database(settings)` which constructs a single `AsyncEngine` + `async_sessionmaker`, creates tables in dev/test when `DATABASE_AUTO_CREATE=True`, verifies live connectivity (`SELECT 1`), and asserts `PRAGMA foreign_keys == 1`. Startup errors propagate visibly rather than producing a falsely healthy state.
- **Shutdown:** Calls `close_database()`, disposing the `AsyncEngine` cleanly.
- **Readiness (`GET /ready`):** Executes a live `verify_database_health()` check on every probe and returns **HTTP `503 Service Unavailable`** (fail-closed) if the database is uninitialized or unreachable.
- **FastAPI Session DI (`get_db_session`):** Yields a fresh per-request `AsyncSession` from the centralized `async_sessionmaker`, rolls back on exception, and always closes the session safely without sharing sessions across concurrent requests.

### How Future Services & Routes Should Use the Database Dependency
Future routers (`app/api/analyze.py`, `feedback.py`, `stats.py`) and service modules should accept `session: AsyncSession` via FastAPI dependency injection (`Annotated[AsyncSession, Depends(get_db_session)]`) and delegate persistence exclusively to `app/database/crud.py`:

```python
from typing import Annotated
from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.crud import create_scan, create_scan_detail
from app.database.session import get_db_session

async def example_route(
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> None:
    scan = await create_scan(
        session,
        submitted_url="https://example.test/login",
        normalized_target="example.test",
        risk_score=10.0,
        final_decision="ALLOW",
        scan_status="COMPLETED",
        commit=False,
    )
    await create_scan_detail(
        session,
        scan_id=scan.id,
        analysis_category="policy_guard",
        decision_explanation="Atomic transaction example.",
        commit=True,
    )
```

### Alembic Migrations vs. `create_all`
`Base.metadata.create_all` is convenient for fresh local development/test bootstrapping (`ENVIRONMENT=development|test`), **not** a substitute for schema migrations (`create_all` does not alter existing tables or track schema history). Use Alembic for schema evolution and production deployments (`ENVIRONMENT=production` disables auto-create):

From `backend/`:
```bash
# Apply existing migrations to the configured database
../.venv/bin/alembic upgrade head

# Generate a new migration after editing app/database/models.py
../.venv/bin/alembic revision --autogenerate -m "describe_change"

# Roll back one migration step
../.venv/bin/alembic downgrade -1
```

### Inspecting the SQLite Database with DB Browser for SQLite
1. Launch **DB Browser for SQLite**.
2. Click **Open Database** and select `backend/phishlens.db` (created once the backend starts or `alembic upgrade head` runs).
3. Use the **Database Structure** tab to inspect the six application tables (`scans`, `scan_details`, `feedback`, `audit_logs`, `threat_cache`, `system_events`), indexes, and foreign keys (plus `alembic_version` when using Alembic).
4. Use the **Browse Data** tab or **Execute SQL** tab (e.g., `PRAGMA foreign_keys;`) to inspect rows safely without committing credentials or test DB files to Git (`*.db` is ignored in `backend/.gitignore`).

## 4. Current Implementation Status

### Implemented
- Pydantic Settings configuration (`app/config.py`) with `.env` support, `SecretStr` masking, frozen trusted properties, and deterministic SQLite path resolution.
- FastAPI lifespan (`app/main.py`), CORS middleware, latency middleware (`X-Process-Time-Ms`), `/health`, fail-closed `/ready`, and `/dashboard` static placeholder mount.
- Asynchronous SQLite + SQLAlchemy 2.0 foundation (`app/database/models.py`, `session.py`, `crud.py`), Alembic configuration (`alembic.ini`, `alembic/`), and structured logging (`app/utils/logging.py`).

### Explicitly Deferred Placeholders (Not Yet Implemented)
- **ML Inference (`app/services/ml_inference.py`):** Deferred (model artifact compatibility note: `ml_engine/models/model.pkl` trained under `Python 3.14.7`, `scikit-learn==1.9.1`, `joblib==1.6.0` vs backend `Python 3.11.15`, `scikit-learn==1.5.0`, `joblib==1.4.2`).
- **Threat Intelligence (`app/services/threat_intel.py`), LLM Analyzer (`app/services/llm_analyzer.py`), Sanitizer (`app/services/sanitizer.py`), Policy Guard (`app/services/policy_guard.py`), QR/UPI Parser (`app/services/qr_parser.py`):** Placeholders raising `NotImplementedError`.
- **Versioned APIs (`app/api/analyze.py`, `feedback.py`, `stats.py`):** Fail-closed HTTP `501 Not Implemented` stubs.
- **Dashboard (`app/static/dashboard.html`):** Static HTML placeholder.

## 5. Threat Intelligence & Safe Browsing v5 Protobuf Provenance

Google Safe Browsing v5 (`GET /v5/hashes:search`, No-Storage Real-Time Mode) remains **disabled by default** (`SAFE_BROWSING_ENABLED=False` and `GoogleSafeBrowsingClient.is_enabled -> False`) pending live API verification approval, while URLhaus remains operational.

### Verified Upstream Schema Source

- **Repository:** `googleapis/googleapis` (`https://github.com/googleapis/googleapis`)
- **File path:** `google/security/safebrowsing/v5/safebrowsing.proto`
- **Verified snapshot commit:** `4d8abb3f02f14d2906b2bb1f478e17afd95ec4fc` (commit date `2025-10-08T21:29:12Z`)
- **Latest commit modifying `safebrowsing.proto`:** `15c2796558c56d399130d3b9bf8adf053cca4c69` (commit date `2025-07-07T22:47:27Z`)

### Implemented Package, Messages & Enums (`app/services/safe_browsing_proto.py`)

- **Package & Syntax:** `google.security.safebrowsing.v5` (`proto3`), importing `google/protobuf/duration.proto` (`google.protobuf.Duration`)
- **`ThreatType` enum:**
  - `THREAT_TYPE_UNSPECIFIED = 0`
  - `MALWARE = 1`
  - `SOCIAL_ENGINEERING = 2`
  - `UNWANTED_SOFTWARE = 3`
  - `POTENTIALLY_HARMFUL_APPLICATION = 4`
- **`ThreatAttribute` enum:**
  - `THREAT_ATTRIBUTE_UNSPECIFIED = 0`
  - `CANARY = 1`
  - `FRAME_ONLY = 2`
- **`SearchHashesResponse` message:**
  - `repeated FullHash full_hashes = 1`
  - `google.protobuf.Duration cache_duration = 2`
- **`FullHash` message:**
  - `bytes full_hash = 1` (32-byte SHA-256 digest)
  - `repeated FullHashDetail full_hash_details = 2`
- **`FullHash.FullHashDetail` nested message:**
  - `ThreatType threat_type = 1`
  - `repeated ThreatAttribute attributes = 2`

### Descriptor Maintenance Policy

- Python protobuf descriptors in `app/services/safe_browsing_proto.py` are **dynamically constructed at runtime** via `google.protobuf.descriptor_pb2` and `message_factory.GetMessageClass` rather than compiled `.pb2.py` stubs, and must remain strictly aligned with the verified upstream `.proto` definition above.
- **Maintenance rule:** Before adding, renaming, or altering any protobuf message, field number, field type, or enum value in `app/services/safe_browsing_proto.py`, re-audit the upstream `googleapis/googleapis` `google/security/safebrowsing/v5/safebrowsing.proto` definition directly, record the new verified full commit SHA and commit date in this section, and re-run the Safe Browsing protobuf and integration test suites.

### LLM Sanitization Provenance Lifecycle (`app/services/llm_base.py`)

- `InputSanitizationService` and `build_llm_analysis_request()` bind `SanitizationResult` and `LLMAnalysisRequest` using per-process CSPRNG (`secrets.token_bytes(32)`) HMAC-SHA256 seals stored in `PrivateAttr` fields (`_sanitizer_seal`, `_provenance_seal`).
- Seals are intentionally ephemeral per process: valid seals do not survive process restarts and are not shared across independent worker processes (`uvicorn --workers N`). Each worker process must sanitize, seal, and construct provider-bound payloads (`prepare_llm_request_payload()` / `build_prompt_envelope()`) locally in memory.
- Future `LLMProvider` adapters must consume only verified payloads produced by `prepare_llm_request_payload()` or `build_prompt_envelope()`.

### NVIDIA NIM Advisory LLM Configuration (`app/config.py`, `.env.example`)

- **Default Model & Endpoint:** `NVIDIA_NIM_MODEL=nvidia/nemotron-3.5-bolt-e4b` at `NVIDIA_NIM_BASE_URL=https://integrate.api.nvidia.com/v1`.
- **Disabled by Default:** Both `NVIDIA_NIM_ENABLED=False` and `OPENROUTER_ENABLED=False` remain disabled by default; LLM output is strictly advisory (`advisory_only=True`, `can_authorize_safe=False`) and cannot override Policy Guard.

## 6. Prerequisites, Setup & Validation Commands

From repository root (`PhishLens-AI/`):
```bash
cp backend/.env.example backend/.env
uv pip install --python .venv/bin/python -r backend/requirements-dev.txt
```

From `backend/`:
```bash
../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
../.venv/bin/ruff check .
../.venv/bin/mypy app tests
../.venv/bin/pytest
```
