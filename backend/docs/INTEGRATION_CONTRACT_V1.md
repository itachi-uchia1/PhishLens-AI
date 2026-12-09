# PhishLens AI — Integration Contract V1

**Document Status:** Authoritative Team Integration Specification (Contract V1)  
**Contract Version:** `1.0` (`/api/v1`)  
**Observed Backend Version:** `0.1.0-scaffold` (`backend/app/config.py`)  
**Document Owner:** Backend Lead (Member 1)  
**Target Consumers:**
1. Browser Extension Developer (Member 3 — `extension/`)
2. Email Engine Developer (Proposed Connector — not yet present in repo)
3. ML Engineer (Member 2 — `ml_engine/`)

---

## 1. Purpose, Architecture Authority & Status Vocabulary

### 1.1 Integration Hub Architecture

The **FastAPI Backend (`backend/`)** is the central integration hub and authoritative security orchestration layer for PhishLens AI. All client channels (Chrome Manifest V3 extension, proposed Email Engine) and analysis providers (ML inference, Threat Intelligence, Sanitizer, LLM Contextual Analyzer, QR/UPI parser, SQLite persistence) integrate through contracts owned by the backend.

**Non-Negotiable Architectural Invariants:**
1. **Single Decision Authority:** The backend's deterministic **Policy Guard** owns the final decision (`ALLOW`, `WARN`, `BLOCK`). ML probabilities, LLM advisories, email spam hints, and browser heuristics are **evidence inputs**, never final authorization.
2. **Fail-Closed Posture:** Missing decisions, backend outages, timeouts, persistence failures, malformed payloads, or unavailable ML/Threat-Intel/LLM services must **never** silently degrade into `ALLOW` / `SAFE`.
3. **Module Independence:** Extension, Email Engine, and ML Engine teams must integrate strictly through this contract without reading or coupling to one another's internal source code.
4. **No Unsanitized External Transmission:** Webpage DOM, email bodies, and form actions must be stripped of hidden prompt-injection vectors and PII-redacted before any external LLM provider call.

### 1.2 Mandatory Feature Status Vocabulary

Every endpoint, schema, adapter, and behavior in this document carries one of the exact six statuses below:

| Status | Meaning |
| :--- | :--- |
| `IMPLEMENTED_AND_TESTED` | Verified in repository source code and covered by automated tests in that module. |
| `IMPLEMENTED_NOT_FULLY_TESTED` | Implemented in repository source code, but lacking full automated test coverage for all contract paths. |
| `PROPOSED_NOT_IMPLEMENTED` | Defined as the authoritative V1 integration target; **not yet implemented** in FastAPI backend or connector code. |
| `MOCK_ONLY` | Exists only as a local development mock server or seeded mock artifact (`extension/mocks/`, `ml_engine/scripts/seed_mock_feedback_db.py`); not production backend code. |
| `BLOCKED` | Blocked by a verified technical/security incompatibility that must be resolved before plug-in. |
| `NOT_SUPPORTED` | Intentionally unsupported or absent in the current codebase (e.g., WebSockets, production client auth). |

---

## 2. Verified Current Implementation Matrix (Ground Truth Audit)

> **Important:** The FastAPI backend is currently at **Prompt 1 HTTP Scaffold (`0.1.0-scaffold`)**. Do not treat `PROPOSED_NOT_IMPLEMENTED` or `MOCK_ONLY` interfaces as active backend routes.

### 2.1 FastAPI Backend Endpoints (`backend/app/`)

| Method & Path | Observed Behavior in Source | Source Reference | Status |
| :--- | :--- | :--- | :--- |
| `GET /` | Returns `RootResponse` (`service`, `version`, `status="scaffold"`, `docs_url`, `health_url`, `ready_url`, `dashboard_url`). | [main.py](../app/main.py), [response.py](../app/schemas/response.py) | `IMPLEMENTED_AND_TESTED` |
| `GET /health` | Returns `HealthResponse` (`status="ok"`, `service="phishlens-backend"`, `version`, `environment`). | [health.py](../app/api/health.py) | `IMPLEMENTED_AND_TESTED` |
| `GET /ready` | Returns `ReadinessResponse` (`status="scaffold_ready"`, `http_ready=True`, `database_initialized=False`, `ml_model_loaded=False`, `subsystems.api="ready"`, all 7 other subsystems `"placeholder"`). | [health.py](../app/api/health.py), [main.py](../app/main.py) | `IMPLEMENTED_AND_TESTED` |
| `GET /docs` | FastAPI OpenAPI / Swagger UI. | [main.py](../app/main.py), [test_scaffold.py](../tests/test_scaffold.py) | `IMPLEMENTED_AND_TESTED` |
| `GET /dashboard`, `/dashboard/`, `/dashboard/dashboard.html` | Serves static HTML placeholder page; live telemetry charts/APIs deferred. | [main.py](../app/main.py), [dashboard.html](../app/static/dashboard.html) | `IMPLEMENTED_AND_TESTED` (placeholder UI) |
| `POST /api/v1/analyze` | **Stub:** Validates `AnalyzePlaceholderRequest(url: str min_length=1)` and returns HTTP `501` `PlaceholderServiceResponse(ok=False, status="not_implemented", detail=...)`. | [analyze.py](../app/api/analyze.py), [request.py](../app/schemas/request.py) | `IMPLEMENTED_AND_TESTED` (501 stub) / `PROPOSED_NOT_IMPLEMENTED` (pipeline) |
| `POST /api/v1/feedback` | **Stub:** Validates `FeedbackPlaceholderRequest(user_action: str min_length=1)` and returns HTTP `501` `PlaceholderServiceResponse`. | [feedback.py](../app/api/feedback.py), [request.py](../app/schemas/request.py) | `IMPLEMENTED_AND_TESTED` (501 stub) / `PROPOSED_NOT_IMPLEMENTED` (persistence) |
| `GET /api/v1/stats` | **Stub:** Returns HTTP `501` `PlaceholderServiceResponse`. | [stats.py](../app/api/stats.py) | `IMPLEMENTED_AND_TESTED` (501 stub) / `PROPOSED_NOT_IMPLEMENTED` (aggregation) |
| `GET /api/v1/scans/{scan_id}` | Proposed scan retrieval endpoint by ID with client access control. Does not exist in `backend/app/api/`. | — | `PROPOSED_NOT_IMPLEMENTED` |
| `POST /api/v1/email/analyze` (or `scan_type="email"` on `POST /api/v1/analyze`) | Proposed email-engine integration endpoint (this contract standardizes on unified `POST /api/v1/analyze` with `scan_type="email"`). | — | `PROPOSED_NOT_IMPLEMENTED` |
| WebSocket / SSE endpoints | No WebSocket routes exist anywhere in `backend/app/`. | — | `NOT_SUPPORTED` |

### 2.2 Backend Subsystems, Services & Infrastructure

| Component | Verified Code State | Source Reference | Status |
| :--- | :--- | :--- | :--- |
| Settings & Config | `Settings` (`SecretStr` masking, `ML_THRESHOLD=0.35`, `trusted_domains`, `trusted_upi_payees`, `CORS_ORIGINS`). | [config.py](../app/config.py) | `IMPLEMENTED_AND_TESTED` |
| Request Latency Middleware | Logs method, path, status, latency; injects `X-Process-Time-Ms` response header. | [main.py](../app/main.py) | `IMPLEMENTED_AND_TESTED` |
| Structured Logging | `configure_logging`, `get_logger` under `phishlens` logger; no dedicated redaction filter tested yet. | [logging.py](../app/utils/logging.py) | `IMPLEMENTED_NOT_FULLY_TESTED` |
| `ScanPipelineService` | Not present in repository (`backend/app/services/` has no pipeline orchestrator). | — | `PROPOSED_NOT_IMPLEMENTED` |
| Policy Guard | `evaluate_policy_placeholder()` raises `NotImplementedError`. | [policy_guard.py](../app/services/policy_guard.py) | `PROPOSED_NOT_IMPLEMENTED` |
| Sanitizer Service | `sanitize_context_placeholder()` raises `NotImplementedError` (real sanitizer exists in `ml_engine/scripts/sanitizer.py`). | [sanitizer.py](../app/services/sanitizer.py) | `PROPOSED_NOT_IMPLEMENTED` |
| Threat Intelligence | `check_threat_intel_placeholder()` raises `NotImplementedError`. Keys configured as optional `SecretStr`. | [threat_intel.py](../app/services/threat_intel.py) | `PROPOSED_NOT_IMPLEMENTED` |
| LLM Analyzer | `analyze_with_llm_placeholder()` raises `NotImplementedError`. NIM URL/model configured in `config.py`. | [llm_analyzer.py](../app/services/llm_analyzer.py) | `PROPOSED_NOT_IMPLEMENTED` |
| ML Inference Adapter | `load_model_placeholder()` returns `False`; `predict_phishing_placeholder(url)` raises `NotImplementedError`. | [ml_inference.py](../app/services/ml_inference.py) | `BLOCKED` / `PROPOSED_NOT_IMPLEMENTED` |
| QR/UPI Parser | `parse_qr_upi_placeholder()` raises `NotImplementedError`. | [qr_parser.py](../app/services/qr_parser.py) | `PROPOSED_NOT_IMPLEMENTED` |
| Database ORM & CRUD | `PlaceholderDatabaseModels`, `create_scan_record_placeholder()`, `init_database_placeholder()` returns `False`. | [models.py](../app/database/models.py), [crud.py](../app/database/crud.py), [session.py](../app/database/session.py) | `PROPOSED_NOT_IMPLEMENTED` |
| Domain & Feature Utils | `normalize_hostname()` and `extract_backend_features()` raise `NotImplementedError`. | [domain.py](../app/utils/domain.py), [feature_extraction.py](../app/utils/feature_extraction.py) | `PROPOSED_NOT_IMPLEMENTED` |
| Client Authentication | Zero auth checks exist. CORS defaults to `127.0.0.1:8000` & `localhost:8000`, `allow_headers=["Content-Type","Accept"]`. | [main.py](../app/main.py), [config.py](../app/config.py) | `NOT_SUPPORTED` (Security Blocker) |

### 2.3 Cross-Module Components (Extension, Email Engine, ML Engine)

| Module / Interface | Verified State | Source Reference | Status |
| :--- | :--- | :--- | :--- |
| Extension Mock ML Server | Node HTTP server on `127.0.0.1:8001/predict` using `lib/heuristics.js`. | [ml-server.mjs](../../extension/mocks/ml-server.mjs) | `MOCK_ONLY` |
| Extension Mock Backend | Node HTTP server on `127.0.0.1:8000/api/feedback` writing `feedback-log.json` and serving `test-pages/`. | [backend-server.mjs](../../extension/mocks/backend-server.mjs) | `MOCK_ONLY` |
| Extension MV3 Runtime | Built & tested against local mocks (`extension/config.js` points to `:8001/predict` and `:8000/api/feedback`, NOT `/api/v1/*`). | [background.js](../../extension/background.js), [content.js](../../extension/content.js), [config.js](../../extension/config.js) | `IMPLEMENTED_AND_TESTED` (vs mocks) / `PROPOSED_NOT_IMPLEMENTED` (vs FastAPI V1) |
| Email Engine & Adapter | No email engine code, adapter, route, or mock exists in repository (`NOT_IMPLEMENTED`). | — | `PROPOSED_NOT_IMPLEMENTED` |
| ML Engine (`MLInterface`, `sanitizer.py`, `feature_extraction.py`, `model.pkl` `v2`) | Tested standalone in `ml_engine/` (`35/35 pytest` reported in `HANDOFF.md`), trained on Python `3.14.7`, `scikit-learn==1.9.1`, `joblib==1.6.0`. | [ml_interface.py](../../ml_engine/scripts/ml_interface.py), [metadata.json](../../ml_engine/models/metadata.json) | `IMPLEMENTED_AND_TESTED` (standalone) / `BLOCKED` (backend runtime mismatch) |
| Mock SQLite Feedback DB | Seed script matching intended `scan_log`, `feedback_log`, `audit_log` + `feedback_reviews` schema. | [seed_mock_feedback_db.py](../../ml_engine/scripts/seed_mock_feedback_db.py), [feedback_manager.py](../../ml_engine/scripts/feedback_manager.py) | `MOCK_ONLY` |

> **Backend Test Environment Note:** At inspection time, the repository root `.venv` contains Python `3.14.7` without `fastapi` installed, and `backend/.venv` does not exist on disk. Running `pytest` inside `backend/` failed with `ModuleNotFoundError: No module named 'fastapi'`. Backend scaffold tests in [test_scaffold.py](../tests/test_scaffold.py) must be executed in a Python `3.11` environment built from [requirements.txt](../requirements.txt) and [requirements-dev.txt](../requirements-dev.txt).

---

## 3. Common Integration Envelope (`PROPOSED_NOT_IMPLEMENTED`)

**Current Backend Reality:** `POST /api/v1/analyze` currently accepts only `AnalyzePlaceholderRequest` (`{"url": "<non-empty string>"}`) and returns HTTP `501`.

**Target V1 Integration Gateway Contract:** All client scan requests to `POST /api/v1/analyze` must wrap channel-specific data inside the **Common Integration Envelope**. Browser extension and email engine payloads intentionally use **different discriminated `payload` schemas** so neither channel is forced to synthesize irrelevant fields.

### 3.1 Envelope Field Specification

| Field | Type | Required | Format & Validation Rules | Purpose & Persistence / Logging |
| :--- | :--- | :--- | :--- | :--- |
| `api_version` | `string` | Required | Exact `"1.0"` (minor-compatible `^1\.\d+$` within `/api/v1`). Reject unknown versions with `400`/`422`. | Contract version negotiation. Persist & log. |
| `client_id` | `string` | Required | `^[a-z0-9][a-z0-9._-]{2,63}$` (e.g. `"chrome-ext-v1"`, `"email-gw-prod-01"`). Must match authenticated identity once auth is active. | Client access control, rate limiting, audit attribution. Persist & log. |
| `request_id` | `string` | Required | Unique per HTTP attempt: `^[A-Za-z0-9._:-]{8,128}$` (recommended UUIDv4 or `req-<uuid>`). | Per-attempt tracing in HTTP logs and error responses. Log & echo. |
| `correlation_id` | `string` | Required | Trace ID spanning initial scan, retries, QR child scans, and feedback: `^[A-Za-z0-9._:-]{8,128}$`. | Cross-stage and cross-request correlation. Persist & log. |
| `idempotency_key` | `string` | Conditionally Required | `^[A-Za-z0-9._:-]{8,128}$`. **Required** for `scan_type="email"`, `POST /api/v1/feedback`, and retryable scan calls; optional for single non-retried browser checks. | Prevents duplicate scan/feedback persistence on client retries. Persist in dedupe index. |
| `source_channel` | `string` | Required | Enum: `"browser_extension"` \| `"email_engine"` \| `"web_portal"` \| `"cli_internal"`. | Channel-specific validation, policy profile, and telemetry slicing. Persist & log. |
| `scan_type` | `string` | Required | Enum: `"url"` \| `"page"` \| `"qr_code"` \| `"email"`. Must be compatible with `source_channel` (e.g. `"email"` requires `"email_engine"`). | Selects payload discriminator schema and pipeline stages. Persist & log. |
| `timestamp` | `string` | Required | ISO-8601 UTC timestamp with `Z` or `+00:00` offset (e.g. `"2026-12-09T04:30:00Z"`). Proposed max clock skew: `+-300s`. | Replay window / ordering check. Persist & log. |
| `payload` | `object` | Required | Discriminated JSON object matching `scan_type` (Section 4 for browser `url`/`page`/`qr_code`; Section 5 for `email`). Max total body `256 KiB` (browser) / `512 KiB` (email). | Channel evidence payload. Never log raw sensitive fields. |

### 3.2 Realistic Common Envelope JSON Examples (`PROPOSED_NOT_IMPLEMENTED`)

#### Example A — Browser Extension Page Scan (`source_channel: "browser_extension"`, `scan_type: "page"`)

```json
{
  "api_version": "1.0",
  "client_id": "chrome-ext-v1",
  "request_id": "req-7c9f2e14-6b1a-4d30-9f5c-3e8471a20111",
  "correlation_id": "corr-9b22d8a0-1c4f-4a1e-8e23-1029384756ab",
  "idempotency_key": "idem-tab42-1733718600-a1b2c3",
  "source_channel": "browser_extension",
  "scan_type": "page",
  "timestamp": "2026-12-09T04:30:00Z",
  "payload": {
    "target_url": "https://sbi-kyc-urgent-verify.test/kyc/update",
    "source_page_url": null,
    "page_title": "Urgent Account Blocked — Verify KYC",
    "dom_html_excerpt": "<h2>Urgent Account Blocked</h2><form action=\"https://cred-drop.test/collect\"><input type=\"password\" name=\"password\"></form>",
    "visible_text_excerpt": "Urgent Account Blocked. Verify KYC, password, and OTP immediately.",
    "dom_signals": {
      "form_count": 1,
      "form_actions": ["https://cred-drop.test/collect"],
      "cross_origin_form_count": 1,
      "has_password_field": true,
      "has_pin_input": true,
      "has_upi_form": false,
      "upi_links": [],
      "sensitive_input_count": 2,
      "submit_control_count": 1,
      "external_iframe_count": 0,
      "hidden_input_count": 1,
      "suspicious_keywords": ["urgent", "blocked", "verify", "kyc", "password", "otp"]
    },
    "qr_payload": null,
    "redirect_count": 2
  }
}
```

#### Example B — Browser Extension QR Code Scan (`source_channel: "browser_extension"`, `scan_type: "qr_code"`)

```json
{
  "api_version": "1.0",
  "client_id": "chrome-ext-v1",
  "request_id": "req-3f11a098-44b2-4e79-a081-5d9102bc3312",
  "correlation_id": "corr-9b22d8a0-1c4f-4a1e-8e23-1029384756ab",
  "idempotency_key": "idem-qr-8821902-c4d5e6",
  "source_channel": "browser_extension",
  "scan_type": "qr_code",
  "timestamp": "2026-12-09T04:30:12Z",
  "payload": {
    "target_url": null,
    "source_page_url": "https://bhim-refund-claim.test/scan",
    "page_title": "BHIM Instant Refund",
    "dom_html_excerpt": null,
    "visible_text_excerpt": "Urgent action required: scan UPI QR and enter OTP to claim refund.",
    "dom_signals": {
      "form_count": 1,
      "form_actions": ["https://quish-drop.test/save"],
      "cross_origin_form_count": 1,
      "has_password_field": true,
      "has_pin_input": true,
      "has_upi_form": true,
      "upi_links": [],
      "sensitive_input_count": 2,
      "submit_control_count": 1,
      "external_iframe_count": 0,
      "hidden_input_count": 0,
      "suspicious_keywords": ["urgent", "action required", "upi", "otp", "refund"]
    },
    "qr_payload": {
      "scheme": "upi",
      "raw_content": "upi://pay?pa=scam.collect01@ybl&pn=UrgentRefund&am=4999.0&cu=INR",
      "source_label": "page_canvas",
      "upi": {
        "payee_vpa": "scam.collect01@ybl",
        "payee_name": "UrgentRefund",
        "amount": 4999.0,
        "currency": "INR"
      }
    },
    "redirect_count": 0
  }
}
```

#### Example C — Email Engine Scan (`source_channel: "email_engine"`, `scan_type: "email"`)

```json
{
  "api_version": "1.0",
  "client_id": "email-gw-smtp-01",
  "request_id": "req-a44c81e2-290b-4f88-90aa-887766554433",
  "correlation_id": "corr-msg-f18c9b2e4d0a",
  "idempotency_key": "idem-email-sha256-f18c9b2e4d0a9123",
  "source_channel": "email_engine",
  "scan_type": "email",
  "timestamp": "2026-12-09T04:31:05Z",
  "payload": {
    "message_ref": "sha256:f18c9b2e4d0a9123456789abcdef0123456789abcdef0123456789abcdef0123",
    "sender": {
      "display_name": "SBI KYC Desk",
      "address": "alerts@sbi-kyc-urgent-verify.test",
      "domain": "sbi-kyc-urgent-verify.test",
      "envelope_from": "bounce@mailer-relay.test"
    },
    "reply_to": [
      {
        "display_name": "Support",
        "address": "collect@cred-drop.test",
        "domain": "cred-drop.test"
      }
    ],
    "subject": "Urgent: Account Suspended — Verify KYC Immediately",
    "sanitized_content": "Dear Customer, your account is suspended. Complete KYC within 24 hours at https://sbi-kyc-urgent-verify.test/kyc/update. OTP [REDACTED_OTP].",
    "extracted_urls": [
      {
        "url": "https://sbi-kyc-urgent-verify.test/kyc/update",
        "anchor_text": "Verify KYC Now",
        "source_location": "body_html"
      }
    ],
    "attachments": [
      {
        "filename": "kyc_qr_notice.png",
        "declared_mime_type": "image/png",
        "detected_mime_type": "image/png",
        "size_bytes": 18432,
        "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "contains_qr": true,
        "extracted_qr_payloads": [
          "https://sbi-kyc-urgent-verify.test/kyc/update"
        ]
      }
    ],
    "auth_signals": {
      "spf": "fail",
      "dkim": "none",
      "dmarc": "fail",
      "arc": "none",
      "authentication_results_present": true
    },
    "email_engine_signals": {
      "upstream_score": 0.88,
      "flags": ["reply_to_domain_mismatch", "dmarc_fail"]
    }
  }
}
```

---

## 4. Browser Extension Integration Contract

### 4.1 Verified Current Extension Behavior vs. FastAPI Backend

Inspection of [extension/config.js](../../extension/config.js), [extension/background.js](../../extension/background.js), [extension/content.js](../../extension/content.js), [extension/lib/analyzer.js](../../extension/lib/analyzer.js), and [extension/lib/heuristics.js](../../extension/lib/heuristics.js) confirms critical gaps between what the extension does today against mocks and what V1 requires against the FastAPI backend:

| Capability / Signal | Extension Current Behavior (vs Mocks) | Reaches FastAPI Backend Today? | Target V1 Backend Status |
| :--- | :--- | :--- | :--- |
| Target URL (`url`) | Sent to `ML_API_URL` (`127.0.0.1:8001/predict`). | Only field accepted by `AnalyzePlaceholderRequest` (returns `501`). | `PROPOSED_NOT_IMPLEMENTED` |
| Page Title (`title`) & `protocol` | Sent to mock ML (`:8001/predict`). | **No** (not in `AnalyzePlaceholderRequest`). | `PROPOSED_NOT_IMPLEMENTED` |
| Lexical `url_features` | 8 URL features computed in `lib/analyzer.js` and sent to mock ML. | **No**. | `PROPOSED_NOT_IMPLEMENTED` (backend recomputes authoritatively) |
| DOM/Form Signals (`features`) | `has_password_input`, `has_password_field`, `has_pin_input`, `has_upi_form`, `upi_links`, `sensitive_input_count`, `form_count`, `cross_origin_form_count`, `submit_control_count`, `external_form_actions`, `external_iframe_count`, `suspicious_keywords`, `suspicious_keywords_count`, `urgency_score_hint`, `link_count`, `hidden_input_count`, `text_sample` (800 chars `innerText`). | **No**. | `PROPOSED_NOT_IMPLEMENTED` |
| Sanitized HTML / `<form>` tags | **Not sent** by extension (`content.js` only sends plain `innerText` `text_sample` and *external* form actions). | **No** (`ml_engine/scripts/feature_extraction.py` expects HTML `dom_text` & all `form_actions`!). | `PROPOSED_NOT_IMPLEMENTED` (Schema alignment required) |
| `source_page_url` | Sent only on `scan_type: "qr_code"` to mock ML (`:8001/predict`). | **No**. | `PROPOSED_NOT_IMPLEMENTED` |
| Page QR Candidates & Decoded Payloads | Decoded offline in `offscreen.js`; `upi://pay` & dangerous schemes (`javascript:`, `data:text/html`, `intent:`, `file:`, USSD `tel:`) evaluated **only locally** in `lib/analyzer.js`. | **No** (never sent to backend!). | `PROPOSED_NOT_IMPLEMENTED` |
| `redirect_count` | **Not tracked or sent** by extension. | **No**. | `PROPOSED_NOT_IMPLEMENTED` |
| Request/Correlation/Idempotency IDs | Extension sends `request_id` (`scan-...` or `qr-...`) only to mock ML; `correlation_id`, `idempotency_key`, `client_id`, `api_version` do not exist. | **No**. | `PROPOSED_NOT_IMPLEMENTED` |
| Decision Mapping | Extension reads `risk_score` & applies local `THRESHOLDS` (`40`/`75`) and local `TRUSTED_ALLOWLIST_SUFFIXES` (`google.com`, `github.com`, etc.). | **No** (`final_decision` does not exist yet). | `PROPOSED_NOT_IMPLEMENTED` |

> **Critical Schema Alignment Warning (Extension DOM vs. ML Feature Extractor):**
> Currently `extension/content.js` sends only `external_form_actions` (not same-origin `/login` actions) and plain `innerText` (`text_sample`). However, [feature_extraction.py](../../ml_engine/scripts/feature_extraction.py) computes `form_count = len(form_actions)` and checks `dom_text` with regex `_PASSWORD_INPUT_RE` (`<input ... type="password">`) and `_UPI_DOM_RE`. Under V1, the extension must send bounded **sanitized/structural DOM HTML excerpt** (`dom_html_excerpt`) AND **all `form_actions`** (plus explicit boolean/count `dom_signals`) so backend Stage 1 ML and Stage 2 LLM receive accurate non-skewed inputs.

### 4.2 Browser Payload Schema (`scan_type`: `"url"` | `"page"` | `"qr_code"`) — `PROPOSED_NOT_IMPLEMENTED`

| Payload Field | Type | Required When | Validation / Size Limit | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `target_url` | `string \| null` | Required for `"url"` & `"page"`; Required for `"qr_code"` when QR is a URL; `null` for non-URL/UPI/text QR. | Max `2048` chars; must be `http://`, `https://`, or `file://` (non-analyzable internal schemes `chrome://`, `edge://`, `about:` are excluded locally). | Never trust content-script `window.location` blindly; `background.js` must bind page URL from `sender.tab.url`! |
| `source_page_url` | `string \| null` | **Required** for `"qr_code"` (active tab URL where QR appeared, or `""`/`null` for popup image upload); Optional referrer/page URL for `"url"`/`"page"`. | Max `2048` chars; strip query secrets if referrer. | Enables `qr_upi_payee_domain_match` and quishing context. |
| `page_title` | `string \| null` | Optional (recommended for `"page"`). | Max `512` chars. | Used in keyword/context analysis. |
| `dom_html_excerpt` | `string \| null` | Conditionally required for `"page"` (when DOM accessible). | Max `65536` bytes (`64 KiB`); bounded structural/form/visible HTML slice; NO base64 images or scripts. | Backend runs `sanitizer.py` before LLM & feature extraction. |
| `visible_text_excerpt` | `string \| null` | Optional (fallback/complement to `dom_html_excerpt`). | Max `4000` chars. | Bounded visible text. |
| `dom_signals` | `object \| null` | Conditionally required for `"page"`. | Contains `form_count` (`int>=0`), `form_actions` (`list[str]`, max 50 items, max 500 chars each), `cross_origin_form_count` (`int>=0`), `has_password_field` (`bool`), `has_pin_input` (`bool`), `has_upi_form` (`bool`), `upi_links` (`list[str]`, max 10), `sensitive_input_count` (`int>=0`), `submit_control_count` (`int>=0`), `external_iframe_count` (`int>=0`), `hidden_input_count` (`int>=0`), `suspicious_keywords` (`list[str]`, max 50). | Do not send raw password/OTP/PIN input field **values** (`input.value` must NEVER be read or transmitted!). |
| `qr_payload` | `object \| null` | **Required** when `scan_type == "qr_code"`. | `{scheme: string, raw_content: string (max 4096 chars), source_label: string, upi: {payee_vpa, payee_name, amount, currency} \| null}`. | Offscreen `jsQR`/`BarcodeDetector` decoding stays local; decoded payload goes to backend for authoritative decision! |
| `redirect_count` | `integer` | Optional (default `0`). | `0 <= redirect_count <= 50`. | Count of HTTP/navigation redirects observed by `webNavigation`/tab history if available. |

### 4.3 Scan Submission, Retrieval & Authoritative Decision Mapping

1. **Scan Submission (`POST /api/v1/analyze` — `PROPOSED_NOT_IMPLEMENTED`):**
   - Extension `background.js` sends the Common Integration Envelope to the backend endpoint configured in `extension/config.js`.
   - Backend runs: `Validate -> Normalize -> Sanitize -> Threat Intel + ML + (conditional) LLM + Policy Guard -> Persist -> Respond`.
2. **Scan Result Retrieval (`GET /api/v1/scans/{scan_id}` — `PROPOSED_NOT_IMPLEMENTED`):**
   - Used by popup re-hydration or audit verification if `scan_id` is cached in `chrome.storage.session` without full body or after service-worker restart.
   - Must pass `X-Client-ID` / auth token matching the scan's owning `client_id`.
3. **Authoritative Decision Mapping (Mandatory Extension Behavior):**

| Backend `final_decision` | Extension Verdict / Badge | Extension UI & Defense Behavior |
| :--- | :--- | :--- |
| `"ALLOW"` | Safe (`badge=""`) | Zero DOM mutations (`content.js` removes any prior warning/lock). Show clean state in popup. |
| `"WARN"` | Caution (`badge="?"`, `#F59E0B`) | Mount dismissible top-right amber caution banner (`phishlens-suspicious-banner`); **do not** lock form inputs. Show flags & `decision_explanation` in popup. |
| `"BLOCK"` | Critical Shield (`badge="!"`, `#EF4444`) | Mount full-screen red Shadow DOM shield (`phishlens-shield-host`), disable password/PIN/OTP/submit inputs (`MutationObserver` guarded), block `submit` & `Enter`, require explicit checkbox acknowledgement for `"Override & Unlock"` (which posts `user_action: "override"` feedback). |

4. **Mandatory Fail-Closed Rules When Backend Is Unavailable or Invalid:**
   - **Never Fail Open:** If `POST /api/v1/analyze` fails (connection refused, DNS error, `401`/`403`/`422`/`500`/`501`/`503`, timeout `> 4500 ms`, malformed JSON, or missing/unknown `final_decision`), the extension **MUST NOT** treat the page as `ALLOW` / `SAFE`.
   - **Required Fallback Behavior:** Present an explicit **Unverified / Warning** state (`analysis_status: "UNVERIFIED"`, amber caution badge `?` or warning banner explaining `"Backend security verification unavailable"`). If local heuristic emergency fallback detects critical signals while backend is down, it may **escalate** to caution/shield protection, **but must still mark the result unverified** and **must NEVER downgrade or override** a backend `WARN` or `BLOCK`.
   - **Prohibition on Local Overrides:** Extension `lib/heuristics.js` currently includes `TRUSTED_ALLOWLIST_SUFFIXES` and `resolveVerdict(score, {40, 75})`. Under Contract V1:
     - Local allowlists **MUST NOT** bypass backend scanning or override a backend `WARN`/`BLOCK`.
     - Numeric `risk_score` thresholds **MUST NOT** override `final_decision` when a valid backend `final_decision` is present.

### 4.4 Duplicate Navigation & Stale Response Handling

1. **Tab URL Binding:** `background.js` must bind `target_url` from `sender.tab.url` (not untrusted page-script strings) and track a monotonic per-tab `navigation_seq` / `request_id` on `chrome.tabs.onUpdated`.
2. **In-Flight Deduplication:** Rapid duplicate triggers for the same `(tabId, canonical target_url, scan_type)` share one in-flight `Promise` (unless `forceRefresh=true`), avoiding duplicate backend calls.
3. **Stale Response Guard:** Before `content.js` or `background.js` applies any async response (including background QR page sweeps), it MUST verify:
   - `response.request_id` matches the active scan attempt (or latest scan for that tab URL), AND
   - Current `tab.url` / `window.location.href` still equals the scanned `target_url`.
   - Late responses from a previous page navigation must be discarded cleanly without mutating the active DOM.
4. **Cache Invalidation:** Session cache TTL (`CONFIG.CACHE_TTL_MS = 15000`) is keyed by `tabId` + exact `url` and cleared immediately on tab navigation (`status === "loading"` with new URL), tab close (`tabs.onRemoved`), or explicit Rescan (`forceRefresh: true`).

---

## 5. Email Engine Integration Contract (`PROPOSED_NOT_IMPLEMENTED` — Not Implemented)

> **Status Notice:** **`PROPOSED_NOT_IMPLEMENTED` (Not implemented).** No email engine, mailbox poller, SMTP/IMAP/Graph/Gmail connector, or backend email schema exists anywhere in the PhishLens AI repository today. This section defines the contract that must be implemented before Email Engine integration begins.

### 5.1 Design Rule: Dedicated Schema & Evidence-Only Signals

- The Email Engine **MUST NOT** reuse a URL-only schema (like `AnalyzePlaceholderRequest`) because phishing emails rely on sender/reply-to spoofing, authentication failures (`SPF`/`DKIM`/`DMARC`), social-engineering text, and QR/attachment lures even before links are clicked.
- The Email Engine submits `source_channel: "email_engine"`, `scan_type: "email"` to `POST /api/v1/analyze` (`PROPOSED_NOT_IMPLEMENTED`).
- Any upstream verdict, spam score, or classifier tags supplied in `email_engine_signals` are treated strictly as **supporting evidence**, never final authorization.

### 5.2 Email Payload Field Specification (`payload` for `scan_type: "email"`)

| Field | Type | Required | Max Size / Bounds | Sanitization Requirements | Persist? | Log? |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `message_ref` | `string` | Required | `256` chars | Must be a safe opaque reference or salted/SHA-256 hash of `Message-ID`; **never** raw mailbox tokens or access URLs. | Yes | Yes |
| `sender` | `object` | Required | `address` <= `320`, `display_name` <= `256`, `domain` <= `253`, `envelope_from` <= `320` | Strip invisible Unicode/bidi controls; normalize domain lowercase IDNA/punycode. | Domain & mismatch flags only (minimize raw PII) | Domain only (redact local-part in INFO logs) |
| `reply_to` | `array[object]` | Optional (default `[]`) | Max `5` items; same field bounds as `sender` | Normalize domains; flag mismatch vs `sender.domain`. | Domain & mismatch flags only | Domain only |
| `subject` | `string` | Required | `512` chars | Strip invisible Unicode/bidi controls; run `mask_pii()` before LLM or storage. | Redacted excerpt or hash only | Redacted / truncated only (no secrets/OTPs) |
| `sanitized_content` | `string` | Required | Max `65536` bytes (`64 KiB`) inbound; truncated to `4000` chars before LLM | Strip HTML scripts, styles, CSS-hidden text, zero-width/bidi controls; run `mask_pii()` (passwords, OTPs, bearer tokens, cards, PAN, 12-digit IDs). | **NO raw complete email content** unless explicitly approved retention policy exists; store redacted summary/hash only. | **Never** log full body; metadata/redaction count only |
| `extracted_urls` | `array[object]` | Required (may be `[]`) | Max `50` items; `url` <= `2048` chars, `anchor_text` <= `256`, `source_location` enum (`body_text`\|`body_html`\|`attachment_qr`\|`header`) | Strip invisible Unicode; scrub known secret query params (`token`, `password`, `otp`, `api_key`, `auth`); normalize hostnames. | Normalized domains/URLs per retention policy (scrub query secrets) | Hostnames / scan IDs; scrub query secrets |
| `attachments` | `array[object]` | Optional (default `[]`) | Max `25` metadata items; `filename` <= `255`, `sha256` `64` hex chars, `extracted_qr_payloads` max `10` per attachment (`<= 4096` chars each). **Zero raw file bytes.** | Sanitize filenames against path traversal/control chars; verify MIME vs magic-byte mismatch metadata only. | Metadata & hashes only (never raw attachment bytes) | Metadata & SHA-256 only |
| `auth_signals` | `object` | Required | Enum values per field: `pass`\|`fail`\|`softfail`\|`neutral`\|`none`\|`temperror`\|`permerror`\|`unknown` | Structural enum results only (`spf`, `dkim`, `dmarc`, `arc`, `authentication_results_present: bool`). **Zero raw headers containing session tokens/keys.** | Yes (enums only) | Yes (enums only) |
| `email_engine_signals` | `object \| null` | Optional | `upstream_score` `[0.0, 1.0]`, `flags` max `25` strings (`<= 64` chars) | Evidence hint only; cannot lower or override Policy Guard. | Optional audit JSON | Summary only |

### 5.3 Strict Email Security & Privacy Prohibitions

1. **No Raw Mailbox Credentials:** Payloads must **never** include IMAP/SMTP passwords, OAuth2 access/refresh tokens, Microsoft Graph / Gmail bearer tokens, session cookies, or API secrets.
2. **No Complete Raw Email Persistence:** The backend must **never** persist complete raw RFC 5322 `.eml` messages, full HTML bodies, or raw binary attachments unless a formally approved data-retention policy and encrypted storage contract exist.
3. **No Raw Attachment Binaries:** QR extraction from image/PDF attachments happens inside the Email Engine (or a dedicated isolated sandboxed parser); only attachment metadata and decoded QR strings are transmitted in the JSON scan envelope.

### 5.4 Email Engine Response Mapping (`PROPOSED_NOT_IMPLEMENTED`)

The Email Engine consumes the Normalized Response Contract (Section 7):
- `final_decision: "ALLOW"` & `incomplete_analysis: false` -> Deliver normally.
- `final_decision: "WARN"` (or `incomplete_analysis: true`) -> Tag subject/header with caution banner, strip/disable active links or route to user-review hold according to mailbox policy.
- `final_decision: "BLOCK"` -> Quarantine / block delivery and surface `reasons`, `decision_explanation`, and `scan_id` to SOC/quarantine queue.
- Backend unavailable / timeout / `5xx` -> **Fail closed:** Hold/quarantine or defer mail delivery (`4xx SMTP tempfail` / quarantine tag), **never** auto-deliver as `ALLOW`.

---

## 6. ML Engine Contract

### 6.1 Verified Interface & Implementation Status

The Stage 1 ML Engine lives in `ml_engine/` and exposes its production inference contract through `MLInterface` in [ml_interface.py](../../ml_engine/scripts/ml_interface.py), backed by [feature_extraction.py](../../ml_engine/scripts/feature_extraction.py), [sanitizer.py](../../ml_engine/scripts/sanitizer.py), and the model bundle under `ml_engine/models/`.

- **Standalone Status (`ml_engine/`):** `IMPLEMENTED_AND_TESTED` (verified via [test_ml_interface.py](../../ml_engine/tests/test_ml_interface.py) and [sample_io.json](../../ml_engine/contracts/sample_io.json)).
- **Backend Integration Status (`backend/`):** **`BLOCKED`** (runtime incompatibility + placeholder adapter in [ml_inference.py](../app/services/ml_inference.py)).

### 6.2 Exact 18-Feature Order & Data Types (Verified)

Verified identically in [feature_names.json](../../ml_engine/models/feature_names.json) and `FEATURE_NAMES` in [feature_extraction.py](../../ml_engine/scripts/feature_extraction.py):

| Index | Exact Feature Name | Type | Extraction Source & Semantics |
| :---: | :--- | :--- | :--- |
| 1 | `url_length` | `float` | `float(len(safe_url))` — total trimmed URL character length. |
| 2 | `domain_length` | `float` | `float(len(domain))` — normalized hostname length (lowercase, trailing dot removed, IDN-encoded, leading `www.` stripped). |
| 3 | `subdomain_count` | `float` | Subdomain label count above registered domain (accounts for 18 `_MULTI_PART_TLDS` like `.co.in`, `.gov.in`, `.co.uk`; `0.0` for IP literals). |
| 4 | `dot_count` | `float` | `float(safe_url.count("."))` — total dots in full trimmed URL. |
| 5 | `hyphen_count` | `float` | `float(safe_url.count("-"))` — total hyphens in full trimmed URL. |
| 6 | `at_symbol_count` | `float` | `float(safe_url.count("@"))` — count of `@` symbols in URL. |
| 7 | `ip_literal` | `float` | `1.0` if normalized domain is a valid IPv4 or IPv6 literal, else `0.0`. |
| 8 | `suspicious_keywords_count` | `float` | Count of matched terms from the exact 27-term `SUSPICIOUS_KEYWORDS` list across invisible-Unicode-stripped `url + " " + dom_text` (case-insensitive substring match). |
| 9 | `shannon_entropy` | `float` | Shannon entropy $-\sum p \log_2(p)$ over characters of `safe_url` (`0.0` if empty). |
| 10 | `levenshtein_min_distance` | `float` | Minimum Levenshtein edit distance from main domain label (and Punycode/NFKC/homoglyph-folded skeleton) to the 20 `TOP_BRANDS`; returns `>= 1.0` if Unicode/homoglyph obfuscation detected. |
| 11 | `whois_age_days` | `float` | Domain age in days (`>= 0.0`). Uses `whois_age_override` if passed, else live WHOIS (`3.0s` timeout, `3600s` TTL cache) if `use_whois=True`, else `0.0`. |
| 12 | `form_count` | `float` | `float(len(form_actions))` — number of form action entries provided. |
| 13 | `cross_origin_form_count` | `float` | Count of `form_actions` starting with `http://`, `https://`, or `//` whose normalized domain differs from page `domain`. |
| 14 | `has_password_field` | `float` | `1.0` if `_PASSWORD_INPUT_RE` matches `<input ... type=password | name=pass|password>` in `dom_text`, else `0.0`. |
| 15 | `has_upi_form` | `float` | `1.0` if `_UPI_DOM_RE` matches `dom_text` OR `"upi://"` in `url` OR `"upi"` in any `form_actions` item, else `0.0`. |
| 16 | `qr_upi_amount` | `float` | Parsed finite non-negative `am` parameter from `upi://pay` inside `qr_data` (or fallback `qr_data["am"]`), else `0.0`. |
| 17 | `qr_upi_payee_domain_match` | `float` | `1.0` if UPI payee VPA (`pa`) token or prefix matches page main domain label (length `>= 2`), else `0.0`. |
| 18 | `redirect_count` | `float` | `float(max(0, int(redirect_count)))`. |

> **Validation Rules in `MLInterface.predict_features`:** Input vector must be a `list` or `tuple` of length strictly `18`; `bool` values, strings, `NaN`, and `+/-Inf` are rejected and immediately produce an `"unavailable"` fail-closed response.

### 6.3 Prediction Format, Class Labels & Policy Guard Interaction

1. **Class Mapping (Verified in `train_model.py` & `ml_interface.py`):**
   - **Class `0`:** Benign (`SAFE`)
   - **Class `1`:** Phishing / Quishing (`PHISHING`)
   - `MLInterface` reads `probs = model.predict_proba(x_arr)` and extracts `prob = float(probs[0][1])`.
   - **`risk_probability`** represents **`P(class == 1)` = phishing probability** in `[0.0, 1.0]` (rounded to 6 decimals).
   - **`risk_score_100`** is `round(bounded_prob * 100)` in `[0, 100]`.
   - **`prediction`** is `"PHISHING"` when `bounded_prob >= 0.5` else `"SAFE"` (or `"UNAVAILABLE"` on any error).
2. **Backend Policy Guard Precedence (Mandatory):**
   - `backend/app/config.py` defines **`ML_THRESHOLD = 0.35`** (configurable `[0.0, 1.0]`).
   - Backend Policy Guard evaluates `risk_probability >= settings.ML_THRESHOLD` (plus Threat Intel, Sanitized LLM, QR/UPI rules, and completeness flags) to decide `ALLOW` / `WARN` / `BLOCK`.
   - **Model Display Label Does Not Override Policy:** Even when `MLInterface` emits `prediction: "SAFE"` (because `0.35 <= risk_probability < 0.50`), Policy Guard still triggers Stage 2 / `WARN` / `BLOCK` according to backend policy.
   - **Unavailable Never Means Zero Risk:** If `MLInterface` returns `status: "unavailable"`, `risk_probability` is `null` (`None`) and `risk_score_100` is `null`. The backend **MUST NOT** coerce `null` to `0.0` or `ALLOW`.

### 6.4 Model Metadata, Runtime Mismatch & Required Compatibility Work (`BLOCKED`)

| Attribute | Active ML Artifact (`ml_engine/models/metadata.json`) | FastAPI Backend Runtime (`backend/requirements.txt`, `Dockerfile`) | Compatibility Status |
| :--- | :--- | :--- | :--- |
| Model Version | `v2` (archive `v1` also preserved) | Placeholder (`app/services/ml_inference.py` loads nothing) | `BLOCKED` |
| SHA-256 | `58ce25e576bce45cda75042c02026572ec9a6aca4f9fdbccd6c1e31a6a5122e7` | No artifacts in `backend/models/` (only `.gitkeep`) | `BLOCKED` |
| Python Version | `3.14.7` | `3.11.15` (`python:3.11-slim`, `pyproject.toml`) | **INCOMPATIBLE** |
| `scikit-learn` | `1.9.1` | `1.5.0` | **INCOMPATIBLE** |
| `joblib` | `1.6.0` | `1.4.2` | **INCOMPATIBLE** |
| `feature_extraction.py` / `sanitizer.py` deps | `beautifulsoup4==4.15.0`, `numpy==2.5.5`, `levenshtein==0.27.5`, `python-whois==0.9.6` | Missing `beautifulsoup4`, `numpy`, `levenshtein`; `python-whois==0.8.0` | **GAP** |

**Explicit Compatibility Rules & Remediation Required:**
1. **Do NOT load** the `scikit-learn==1.9.1` / `Python 3.14.7` `model.pkl` inside the `Python 3.11` / `scikit-learn==1.5.0` backend container (`joblib` unpickling across major scikit-learn minor releases is unsafe and unsupported).
2. **Required Remediation (before backend ML plug-in):**
   - Retrain and export `v2` (and `feature_names.json` + `metadata.json` with SHA-256) inside the locked **Python `3.11.15` / `scikit-learn==1.5.0` / `joblib==1.4.2`** environment (using `ml_engine/scripts/dataset_builder.py` & `train_model.py`, which already target `py311`), **OR** formally approve upgrading the backend base image & pinned requirements to match.
   - Add `beautifulsoup4`, `numpy`, and `levenshtein` to `backend/requirements.txt` (or expose ML inference via an isolated `ml_engine` service boundary).
   - Replace `backend/app/services/ml_inference.py` placeholders with an `MLAdapter` wrapping `MLInterface` (never importing `train_model.py` or `dataset_builder.py`), accepting full context (`url`, `dom_text`, `form_actions`, `qr_data`, `redirect_count`, `use_whois`) and preserving fail-closed `status="unavailable"` semantics.

---

## 7. Normalized Response Contract (`PROPOSED_NOT_IMPLEMENTED`)

> **Status:** `PROPOSED_NOT_IMPLEMENTED`. Currently `POST /api/v1/analyze` returns HTTP `501` `PlaceholderServiceResponse`.

All scan channels (`browser_extension`, `email_engine`, `web_portal`, `cli_internal`) receive the same normalized security response schema from `POST /api/v1/analyze` (and `GET /api/v1/scans/{scan_id}`).

### 7.1 Response Field Definitions

| Field | Type | Nullable | Allowed Values / Meaning |
| :--- | :--- | :--- | :--- |
| `api_version` | `string` | No | `"1.0"` |
| `scan_id` | `string` | No (on HTTP `200`/`201`) | Authoritative persisted scan ID (e.g. `"scn-01J..."` or stringified DB ID). **Never fabricated if DB persistence fails.** |
| `request_id` | `string` | No | Echoed `request_id` from caller envelope. |
| `correlation_id` | `string` | No | Echoed (or server-assigned) `correlation_id`. |
| `final_decision` | `string` | No | Authoritative Policy Guard decision: `"ALLOW"` \| `"WARN"` \| `"BLOCK"`. |
| `analysis_status` | `string` | No | `"COMPLETE"` \| `"PARTIAL"` \| `"DEGRADED"` \| `"FAILED"`. |
| `risk_score` | `integer` | Yes | `0..100` integer normalized backend risk score; `null` when scoring could not run. |
| `normalized_target` | `object` | Yes | `{raw_url, canonical_url, hostname, registered_domain, scheme, port, is_ip_literal}` for URL/page/URL-QR scans; `null` for non-URL QR or email summary without single primary URL. |
| `confirmed_threat_hit` | `boolean` | No | `true` if Threat Intelligence confirmed a known threat indicator (never overridden by trusted lists). |
| `incomplete_analysis` | `boolean` | No | `true` if any required analyzer (ML, Threat Intel, conditional LLM, QR parser) timed out, failed, or was unconfigured. |
| `reasons` | `array[object]` | No | List of `{code: string, severity: "critical"\|"warn"\|"info", source: "policy_guard"\|"threat_intel"\|"ml"\|"llm"\|"qr_upi"\|"email_auth", title: string, detail: string}`. |
| `decision_explanation` | `string` | No | Safe human-readable summary of why Policy Guard returned `final_decision`. Zero internal stack traces or secrets. |
| `threat_intel_summary` | `object` | No | `{status: "ok"\|"partial"\|"unavailable"\|"skipped", checked_providers: list[str], hit: bool, matched_indicators: list[str], error: string\|null}`. |
| `ml_summary` | `object` | No | `{status: "ok"\|"unavailable"\|"skipped", model_version: string\|null, risk_probability: float\|null, risk_score_100: int\|null, model_label: "SAFE"\|"PHISHING"\|"UNAVAILABLE", threshold_applied: float, error: string\|null}`. |
| `llm_advisory` | `object` | No | `{status: "ok"\|"unavailable"\|"skipped", risk_level: "LOW"\|"MEDIUM"\|"HIGH"\|"CRITICAL"\|null, red_flags: list[string], summary: string\|null, sanitized_redactions: int, hidden_text_removed: bool, error: string\|null}`. |
| `qr_upi_summary` | `object` | Yes | Present when QR/UPI payload evaluated: `{scheme: string, is_dangerous_scheme: bool, payee_vpa: string\|null, amount: float\|null, currency: string\|null, payee_domain_match: bool\|null}`. |
| `persisted` | `boolean` | No | Always `true` on HTTP `200`/`201`. (If persistence fails, backend returns HTTP `503` error instead of `200`). |
| `created_at` | `string` | No | ISO-8601 UTC timestamp recorded by backend. |

### 7.2 Sample Normalized Success Response (`BLOCK`)

```json
{
  "api_version": "1.0",
  "scan_id": "scn-01JEM9X2K7V4P0Q3R8S6T1WXYZ",
  "request_id": "req-7c9f2e14-6b1a-4d30-9f5c-3e8471a20111",
  "correlation_id": "corr-9b22d8a0-1c4f-4a1e-8e23-1029384756ab",
  "final_decision": "BLOCK",
  "analysis_status": "COMPLETE",
  "risk_score": 99,
  "normalized_target": {
    "raw_url": "https://sbi-kyc-urgent-verify.test/kyc/update",
    "canonical_url": "https://sbi-kyc-urgent-verify.test/kyc/update",
    "hostname": "sbi-kyc-urgent-verify.test",
    "registered_domain": "sbi-kyc-urgent-verify.test",
    "scheme": "https",
    "port": 443,
    "is_ip_literal": false
  },
  "confirmed_threat_hit": false,
  "incomplete_analysis": false,
  "reasons": [
    {
      "code": "ML_HIGH_PHISHING_PROBABILITY",
      "severity": "critical",
      "source": "ml",
      "title": "Stage 1 ML Phishing Detection",
      "detail": "Model v2 phishing probability 0.9925 exceeds policy threshold."
    },
    {
      "code": "CROSS_ORIGIN_CREDENTIAL_FORM",
      "severity": "critical",
      "source": "policy_guard",
      "title": "Cross-Origin Credential Form",
      "detail": "Password form submits to external host cred-drop.test."
    }
  ],
  "decision_explanation": "Blocked by Policy Guard due to high-confidence phishing classification (score 99/100) and cross-origin credential harvesting form.",
  "threat_intel_summary": {
    "status": "ok",
    "checked_providers": ["google_safe_browsing", "urlhaus"],
    "hit": false,
    "matched_indicators": [],
    "error": null
  },
  "ml_summary": {
    "status": "ok",
    "model_version": "v2",
    "risk_probability": 0.9925,
    "risk_score_100": 99,
    "model_label": "PHISHING",
    "threshold_applied": 0.35,
    "error": null
  },
  "llm_advisory": {
    "status": "ok",
    "risk_level": "CRITICAL",
    "red_flags": [
      "Urgency KYC suspension lure",
      "Cross-origin password submission"
    ],
    "summary": "Page impersonates SBI KYC verification while posting credentials externally.",
    "sanitized_redactions": 0,
    "hidden_text_removed": false,
    "error": null
  },
  "qr_upi_summary": null,
  "persisted": true,
  "created_at": "2026-12-09T04:30:01Z"
}
```

### 7.3 Mandatory Scenario Behavior Matrix

| Scenario | HTTP Code | `final_decision` | `analysis_status` | `incomplete_analysis` | Required Behavior |
| :--- | :---: | :--- | :--- | :---: | :--- |
| **ALLOW (Clean & Complete)** | `200` | `"ALLOW"` | `"COMPLETE"` | `false` | All required checks completed (`hit=false`, ML below policy warn cutoff, no blocking deterministic flags). |
| **WARN (Suspicious / Medium Risk)** | `200` | `"WARN"` | `"COMPLETE"` | `false` | Elevated signals without confirmed block threshold; client shows caution without full block. |
| **BLOCK (Confirmed / High Risk)** | `200` | `"BLOCK"` | `"COMPLETE"` | `false` | `confirmed_threat_hit=true`, dangerous non-HTTP QR scheme, or risk score/policy rules exceed block threshold. |
| **Incomplete Analysis (Generic)** | `200` | `"WARN"` (or `"BLOCK"` if other hit) | `"PARTIAL"` or `"DEGRADED"` | `true` | Never return `ALLOW` when critical protection layers failed or skipped unexpectedly! |
| **Partial Threat Intel Failure** | `200` | `"WARN"` (or `"BLOCK"` if remaining intel hit) | `"PARTIAL"` | `true` | `threat_intel_summary.status="partial"`; Policy Guard cannot verify safety cleanly. |
| **ML Unavailable** | `200` | `"WARN"` (or `"BLOCK"` if Threat Intel / rule hit) | `"DEGRADED"` | `true` | `ml_summary.status="unavailable"`, `risk_probability=null`, `risk_score_100=null`; **never zero risk**. |
| **LLM Unavailable (when Stage 2 triggered)** | `200` | `"WARN"` or `"BLOCK"` | `"PARTIAL"` | `true` | `llm_advisory.status="unavailable"`; Policy Guard decides using deterministic rules + ML + Threat Intel. Never downgrade a `BLOCK` to `ALLOW`. |
| **Persistence Failure** | `503` | *(no success response)* | `"FAILED"` (error body) | `true` | **MUST NOT** fabricate a `200` response or fake `scan_id`. Return error envelope `PERSISTENCE_FAILURE`. |
| **Invalid Request / Schema Error** | `400` / `422` | *(no verdict)* | — | — | Reject invalid envelope/payload cleanly with structured `error_code` and `field_errors`; no scan record created. |

---

## 8. Feedback Contract

### 8.1 Current Codebase State vs. Target Contract

Three partial/divergent representations currently exist in the repository:
1. **FastAPI `POST /api/v1/feedback`** ([feedback.py](../app/api/feedback.py)): `IMPLEMENTED_AND_TESTED` as a `501` stub accepting only `FeedbackPlaceholderRequest(user_action: str)`.
2. **Extension + Mock Backend (`POST /api/feedback`)** ([background.js](../../extension/background.js), [backend-server.mjs](../../extension/mocks/backend-server.mjs)): `MOCK_ONLY` sending `event_id`, `timestamp`, `user_action` (`"override"` | `"confirm_scam"` | `"false_alarm"`), `source`, `url`, `domain`, `verdict`, `risk_score`, `flags`, `notes`.
3. **ML Feedback Manager (`feedback_manager.py` / `HANDOFF.md`)**: Expects SQLite `feedback_log(scan_id, user_verdict IN {'FALSE_ALARM','CONFIRMED_SCAM'}, comment)` joined to `scan_log` and reviewed into `feedback_reviews`; requires `"override"` events to be stored separately so they never trigger retraining.

### 8.2 Proposed V1 Feedback Schema (`POST /api/v1/feedback` — `PROPOSED_NOT_IMPLEMENTED`)

| Field | Type | Required | Format & Validation Rules | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `api_version` | `string` | Required | Exact `"1.0"` | Contract version. |
| `scan_id` | `string` | Required | Non-empty ID returned by `POST /api/v1/analyze` | Backend verifies `scan_id` exists (`404` if not) AND belongs to `client_id` (`403` if cross-client!). |
| `client_id` | `string` | Required | `^[a-z0-9][a-z0-9._-]{2,63}$` | Must match authenticated client and original scan's owner (or authorized SOC analyst client). |
| `request_id` | `string` | Required | `^[A-Za-z0-9._:-]{8,128}$` | Per-HTTP-attempt trace ID. |
| `correlation_id` | `string` | Required | `^[A-Za-z0-9._:-]{8,128}$` | Should propagate `correlation_id` from the original scan. |
| `event_id` | `string` | Required | `^[A-Za-z0-9._:-]{8,128}$` (e.g. `"evt-<uuid>"`) | Unique client-side event ID. |
| `idempotency_key` | `string` | Required | `^[A-Za-z0-9._:-]{8,128}$` | Deduplicates retries (same key + same payload returns existing `200` record; mismatched payload returns `409 Conflict`). |
| `user_action` | `string` | Required | Enum: `"confirm_scam"` \| `"false_alarm"` \| `"override"` | Matches extension's `VALID_USER_ACTIONS`. Mapped internally by backend (`confirm_scam` -> `CONFIRMED_SCAM`, `false_alarm` -> `FALSE_ALARM`, `override` -> separate override audit/table). |
| `feedback_category` | `string` | Required | Enum: `"phishing_confirmation"` \| `"false_positive"` \| `"user_risk_override"` \| `"qr_upi_misclassification"` \| `"email_misclassification"` | Structured categorization for human review triage. |
| `notes` | `string \| null` | Optional | Max `500` chars; trimmed; sanitized/PII-scrubbed before persistence | Optional user/analyst context. |
| `timestamp` | `string` | Required | ISO-8601 UTC timestamp | Client event time. |

#### Authoritative Policy Decision vs. User Feedback Rule

- Submitting `"false_alarm"` or `"override"` **MUST NEVER** alter or delete the original `scan_log` `final_decision`, `policy_verdict`, `ml_score`, or `threat_intel_hit` evidence!
- `"override"` records only that a user explicitly bypassed a local browser lock after risk acknowledgment; it **never** enters the ML training corpus.
- `"confirm_scam"` and `"false_alarm"` enter `feedback_log` in `PENDING` state and **only** become training labels (`1` / `0`) after human analyst approval in `feedback_reviews` (`feedback_manager.py`).

#### Sample V1 Feedback Request & Response (`PROPOSED_NOT_IMPLEMENTED`)

```json
{
  "api_version": "1.0",
  "scan_id": "scn-01JEM9X2K7V4P0Q3R8S6T1WXYZ",
  "client_id": "chrome-ext-v1",
  "request_id": "req-55d123ab-98ef-4012-b345-67890abcdef0",
  "correlation_id": "corr-9b22d8a0-1c4f-4a1e-8e23-1029384756ab",
  "event_id": "evt-90817263-54ab-4cde-8f01-23456789abcd",
  "idempotency_key": "idem-fb-evt-90817263",
  "user_action": "confirm_scam",
  "feedback_category": "phishing_confirmation",
  "notes": "Confirmed fraudulent KYC SMS lure.",
  "timestamp": "2026-12-09T04:32:00Z"
}
```

Response (`201 Created`):

```json
{
  "api_version": "1.0",
  "ok": true,
  "feedback_id": "fb-01JEMA2B4C6D8E0F1G2H3J4K5L",
  "scan_id": "scn-01JEM9X2K7V4P0Q3R8S6T1WXYZ",
  "request_id": "req-55d123ab-98ef-4012-b345-67890abcdef0",
  "correlation_id": "corr-9b22d8a0-1c4f-4a1e-8e23-1029384756ab",
  "recorded_action": "confirm_scam",
  "review_status": "PENDING_HUMAN_REVIEW",
  "original_final_decision": "BLOCK",
  "recorded_at": "2026-12-09T04:32:01Z"
}
```

---

## 9. Authentication & Security Requirements

### 9.1 Verified Current Status: **`NOT_SUPPORTED` (Security Blocker)**

Inspection of [backend/app/main.py](../app/main.py) and [backend/app/config.py](../app/config.py) confirms:
- **Zero client authentication** exists on any endpoint (`/health`, `/ready`, `/api/v1/*`, `/dashboard`).
- `CORS_ORIGINS` defaults to `("http://127.0.0.1:8000", "http://localhost:8000")` with `allow_credentials=False` and `allow_headers=["Content-Type", "Accept"]` — **Chrome extension origins (`chrome-extension://<ID>`) and auth headers (`Authorization`, `X-Client-ID`, `X-API-Key`, `X-Request-ID`, `X-Correlation-ID`) are not yet configured**.
- **Integration Blocker:** No non-local deployment or multi-client integration (`email_engine` + `extension`) may go live until client authentication, `client_id` binding, and payload size/validation limits are implemented.

### 9.2 Channel-Specific Authentication Design (`PROPOSED_NOT_IMPLEMENTED`)

| Channel | Current Status | Target V1 Auth Mechanism | Secret Storage Rule |
| :--- | :--- | :--- | :--- |
| **Browser Extension <-> Backend** | `NOT_SUPPORTED` | **Local MV3 Origin + Scoped Install Token:** Restrict `CORS_ORIGINS` to explicit `chrome-extension://<PUBLISHED_OR_DEV_EXTENSION_ID>` (never wildcard `*` in prod). Pair `X-Client-ID` with an install-scoped short-lived Bearer token obtained via local registration / user setup (or loopback-only binding for local dev). | **NEVER** bundle static API keys, master secrets, or HMAC signing keys inside `extension/` JS files (extension bundles are readable by any local user). |
| **Email Engine <-> Backend** | `NOT_SUPPORTED` | **Server-to-Server Credential:** Mutual TLS (mTLS) **or** `Authorization: Bearer <service-token>` + `X-Client-ID` bound server-side to an allowlisted service principal (optional HMAC-SHA256 body signature `X-Signature-256` with timestamp replay window). | Stored strictly in server environment / secret manager (`SecretStr`); never committed to Git or logged. |
| **ML Engine <-> Backend** | `BLOCKED` (placeholder) | **Preferred:** In-process Python `MLAdapter` wrapping `MLInterface` inside the FastAPI process (zero network hop). **If external microservice:** Private loopback/VPC + mTLS or internal service Bearer token. | Never expose unauthenticated ML inference port (`8001`) externally in production. |

### 9.3 Mandatory Security Controls Checklist

1. **CORS Is Not Authentication:** CORS only governs browser cross-origin reads; server-side scripts/attackers can spoof `Origin` headers. All `/api/v1/*` endpoints (except `/health` liveness) must validate cryptographic/token credentials once auth is enabled.
2. **Client Identity Binding:** Server derives the authenticated `principal_client_id` from the credential and rejects requests (`403 Forbidden`) if envelope `client_id` mismatches the authenticated identity.
3. **Scan Retrieval Access Control:** `GET /api/v1/scans/{scan_id}` must enforce `scan.client_id == authenticated_client_id` (unless explicit SOC/admin scope). Return `403` or `404` without leaking cross-tenant URLs.
4. **Feedback Ownership Verification:** `POST /api/v1/feedback` must verify `scan_id` exists and belongs to the submitting `client_id` (or authorized analyst client), preventing cross-client feedback poisoning.
5. **Payload Size & Schema Enforcement:** Enforce strict Pydantic validation (`extra="forbid"` on strict V1 models) and body size caps (`256 KiB` browser, `512 KiB` email) returning HTTP `413` before full JSON parsing when exceeded.
6. **Zero Secret / PII Leakage:**
   - Never hardcode keys in source code or tests.
   - Never print `.env` values or include them in docs, logs, or responses (configured via `SecretStr` in [config.py](../app/config.py); variable names documented in [backend/.env.example](../.env.example): `NVIDIA_NIM_API_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`, `URLHAUS_API_KEY`).
   - Mask `Authorization`, `X-API-Key`, OTPs, passwords, PAN, card numbers, and query tokens in logs and before external LLM calls.

---

## 10. Timeouts, Retries & Error Handling

### 10.1 Verified Timeout Values vs. Proposed Backend Timeouts

| Component | Verified Value in Source | Source Reference | Status |
| :--- | :--- | :--- | :--- |
| Extension HTTP POST (`REQUEST_TIMEOUT_MS`) | `4500 ms` (4.5 s AbortController) | [config.js](../../extension/config.js) | `IMPLEMENTED_AND_TESTED` (extension) |
| Extension Assessment Cache (`CACHE_TTL_MS`) | `15000 ms` (15 s) | [config.js](../../extension/config.js) | `IMPLEMENTED_AND_TESTED` (extension) |
| Extension Offscreen QR Image Load (`IMAGE_LOAD_TIMEOUT_MS`) | `10000 ms` (10 s) | [offscreen.js](../../extension/offscreen.js) | `IMPLEMENTED_AND_TESTED` (extension) |
| ML WHOIS Lookup (`timeout_sec`, `_WHOIS_TTL_SECONDS`) | `3.0 s` timeout, `3600.0 s` TTL cache | [feature_extraction.py](../../ml_engine/scripts/feature_extraction.py) | `IMPLEMENTED_AND_TESTED` (ml_engine) |
| FastAPI Backend Downstream & Request Timeouts | **None configured yet** (`httpx==0.27.0` in `requirements.txt`, no timeout fields in `config.py`) | [config.py](../app/config.py) | `PROPOSED_NOT_IMPLEMENTED` |

**Proposed Backend Timeout Budgets (`PROPOSED_NOT_IMPLEMENTED`):**
- Stage 1 ML inference: `<= 50 ms` (hard timeout `250 ms` if out-of-process)
- Threat Intel provider call: `1500 ms` per provider (parallelized, hard budget `2000 ms`)
- Stage 2 LLM call (NVIDIA NIM): `2500 ms` (browser channel) / `6000 ms` (email channel)
- Total Backend Handler SLA: `<= 3800 ms` for `browser_extension` (leaving margin inside extension's `4500 ms` abort timer); `<= 12000 ms` for `email_engine`.

### 10.2 Standardized Error Response Envelope (`PROPOSED_NOT_IMPLEMENTED`)

```json
{
  "api_version": "1.0",
  "ok": false,
  "status": "error",
  "error_code": "VALIDATION_ERROR",
  "message": "Request validation failed for payload.target_url.",
  "retryable": false,
  "request_id": "req-7c9f2e14-6b1a-4d30-9f5c-3e8471a20111",
  "correlation_id": "corr-9b22d8a0-1c4f-4a1e-8e23-1029384756ab",
  "details": [
    {
      "field": "payload.target_url",
      "reason": "URL exceeds 2048 character limit"
    }
  ]
}
```

*(Note: Currently, Prompt 1 `501` stubs return `{"ok": false, "status": "not_implemented", "detail": "..."}` via `PlaceholderServiceResponse`, and FastAPI default `422` returns `{"detail": [...]}`.)*

### 10.3 Exhaustive Error, Retry & Fail-Closed Handling Matrix

| Condition / HTTP Status | Retryable? | Retry Policy (Bounded) | Required Client Fail-Closed Behavior |
| :--- | :--- | :--- | :--- |
| **Connection Refused / Network Drop** | Yes | Browser: max `1` fast retry (`300 ms` jitter) only for idempotent/keyed calls; Email: max `3` exponential backoff (`1s, 3s, 9s`). Reuse `idempotency_key` & `correlation_id`; new `request_id`. | Browser: show **Unverified / Warning** state (never `ALLOW`/`SAFE`). Email: **Quarantine / Temp-defer** (never deliver clean). |
| **Request Timeout (Client Abort / `504`)** | Yes (bounded) | Same bounded retry with **identical `idempotency_key`** so duplicate scans are never persisted. | Treat as **Unverified / Warning** (browser) or **Hold / Quarantine** (email). |
| **`400 Bad Request`** (malformed JSON, unknown `api_version`) | **No** | Do not retry; log error locally and fix client payload/version. | Fail closed: do not mark target safe. |
| **`401 Unauthorized`** | **No** (unless 1 token refresh) | Refresh short-lived token at most once if supported; never loop infinitely. | Fail closed; surface auth error telemetry. |
| **`403 Forbidden`** (invalid client/scope/scan ownership) | **No** | Do not retry. | Fail closed; block action / reject cross-client access. |
| **`404 Not Found`** (unknown `scan_id` or route) | **No** | Do not retry. | Fail closed; do not synthesize result. |
| **`409 Conflict`** (`idempotency_key` reused with different body) | **No** | Do not retry with same key; investigate client bug or generate new operation. | Fail closed; discard conflicting mutation. |
| **`413 Content Too Large`** | **No** | Truncate/drop excess DOM excerpt per contract rules only if deterministic, else abort without retry. | Fail closed: mark unverified/warning if truncated scan cannot execute. |
| **`422 Unprocessable Entity`** (Pydantic schema violation) | **No** | Do not retry until payload conforms to V1 schema. | Fail closed: warn / quarantine. |
| **`429 Too Many Requests`** | Yes (bounded) | Honor `Retry-After` header (cap wait); max `2` retries with same `idempotency_key`. | Keep target unverified / held until resolved or fallback warns. |
| **`500 Internal Server Error`** | Limited (`1` retry max) | At most `1` retry with same `idempotency_key` for transient error; then abort. | Fail closed: Unverified / Warning (browser) or Quarantine (email). |
| **`501 Not Implemented`** *(Active on `/api/v1/*` today!)* | **No** | Do not retry; endpoint is intentionally an unimplemented scaffold stub. | Fail closed: show Unverified / Warning state; never treat `501` as `SAFE`. |
| **`503 Service Unavailable`** (DB persistence failure / critical outage) | Yes (bounded) | Max `2` retries (`1s, 3s`) reusing `idempotency_key`; stop on persistence failure. | Fail closed: Unverified / Warning (browser) or Hold / Quarantine (email). |
| **Malformed JSON Response** | **No** | Do not retry blindly; treat response as untrusted. | Fail closed: Unverified / Warning; never default to `ALLOW`. |
| **Unknown `api_version`** | **No** | Client must downgrade/align to `"1.0"`. | Fail closed. |
| **Duplicate `idempotency_key` (identical payload)** | N/A | Server returns original stored response (`200`/`201`) with `idempotent_replay: true` (no duplicate DB row). | Client processes returned authoritative decision normally. |
| **ML / LLM / Threat-Intel Engine Unavailable** | Handled server-side | Backend returns HTTP `200` with `incomplete_analysis: true` (never `ALLOW` if required checks missed) OR `503` if critical failure. | Client enforces returned `final_decision` (`WARN`/`BLOCK`) and displays incomplete-analysis indicator. |

---

## 11. Independent Development & Mock Servers

### 11.1 Local FastAPI Backend Startup (Verified)

From `backend/` inside a **Python 3.11** environment with [requirements.txt](../requirements.txt) installed (see [BACKEND_SETUP.md](BACKEND_SETUP.md)):

1. Copy environment template without secrets committed:
   - Template file: [backend/.env.example](../.env.example) (defines variable names `NVIDIA_NIM_API_KEY`, `NVIDIA_NIM_BASE_URL`, `NVIDIA_NIM_MODEL`, `GOOGLE_SAFE_BROWSING_API_KEY`, `URLHAUS_API_KEY`, `ML_THRESHOLD`, `DATABASE_URL`, `MODEL_PATH`, `LOG_LEVEL`).
   - Do **not** commit `backend/.env` or print live secret values.
2. Start server:
   - `uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload`
   - Base URL: `http://127.0.0.1:8000` (Port `8000`)
   - Swagger UI: `http://127.0.0.1:8000/docs`
   - Health / Readiness: `http://127.0.0.1:8000/health`, `http://127.0.0.1:8000/ready`

### 11.2 Existing Mock Servers & Fixtures (`MOCK_ONLY`)

- **Extension Mock Pair:** Run `node extension/mocks/start-mocks.mjs`:
  - Mock ML Server: `http://127.0.0.1:8001/predict` ([ml-server.mjs](../../extension/mocks/ml-server.mjs))
  - Mock Backend Feedback & Test-Page Server: `http://127.0.0.1:8000/api/feedback` ([backend-server.mjs](../../extension/mocks/backend-server.mjs))
  - *Note:* Both bind to ports `8000`/`8001`; port `8000` conflicts with running FastAPI simultaneously unless FastAPI or mock port is overridden.
- **ML SQLite Mock Database Seeder:** `python -m scripts.seed_mock_feedback_db` inside `ml_engine/` creates `ml_engine/data/phishlens_mock.db` with 16 scans & 12 feedback records.
- **ML Contract Fixtures:** [ml_engine/contracts/sample_io.json](../../ml_engine/contracts/sample_io.json) provides deterministic inputs/outputs for `benign_portal`, `standard_phishing`, `upi_quishing`, `sanitizer_prompt_injection_and_pii`, and `unavailable_error`.

### 11.3 Missing Mock Infrastructure (Separate Future Task — `PROPOSED_NOT_IMPLEMENTED`)

**Important:** No FastAPI V1 contract mock server (`POST /api/v1/analyze` returning `ALLOW`/`WARN`/`BLOCK` envelopes, `GET /api/v1/scans/{scan_id}`, `POST /api/v1/feedback` with `idempotency_key`, or `POST /api/v1/analyze` for `scan_type="email"`) exists today. Creating a **V1 Contract Mock Server & Email Test Fixture Suite** must be tracked as a **separate implementation task** after this contract is ratified.

### 11.4 Example cURL Requests & Expected Responses

#### A. Existing Implemented FastAPI Endpoints (`IMPLEMENTED_AND_TESTED`)

```bash
# 1. Liveness probe (200 OK)
curl -s http://127.0.0.1:8000/health

# 2. Readiness probe (200 OK — shows honest scaffold placeholder states)
curl -s http://127.0.0.1:8000/ready

# 3. Current /api/v1/analyze stub (returns 501 Not Implemented fail-closed)
curl -i -X POST http://127.0.0.1:8000/api/v1/analyze \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.test/login"}'
```

Actual `501` response from current `backend/app/api/analyze.py`:

```json
{
  "ok": false,
  "status": "not_implemented",
  "detail": "Analysis pipeline is a Prompt 1 placeholder and not yet implemented."
}
```

#### B. Existing Extension Mock Endpoints (`MOCK_ONLY` — when running `node extension/mocks/start-mocks.mjs`)

```bash
# 1. Extension Mock ML server (200 OK)
curl -s -X POST http://127.0.0.1:8001/predict \
  -H "Content-Type: application/json" \
  -d '{"request_id":"req-demo-1","scan_type":"page","url":"http://127.0.0.1:8000/test-scam.html","title":"URGENT Bank PIN","features":{"has_password_input":true,"has_pin_input":true}}'

# 2. Extension Mock Backend feedback server (201 Created)
curl -s -X POST http://127.0.0.1:8000/api/feedback \
  -H "Content-Type: application/json" \
  -d '{"event_id":"evt-demo-1","user_action":"confirm_scam","url":"http://127.0.0.1:8000/test-scam.html"}'
```

#### C. Proposed V1 Email & Error Payloads (`PROPOSED_NOT_IMPLEMENTED` — for Contract Mock & Test Design)

- **Proposed Email Scan cURL (`POST /api/v1/analyze`):** Uses JSON from **Section 3.2 Example C**.
- **Mock ML Healthy Output Example (Verified from `ml_engine/contracts/sample_io.json` `upi_quishing`):**

```json
{
  "status": "ok",
  "risk_probability": 0.895598,
  "risk_score_100": 90,
  "prediction": "PHISHING",
  "model_version": "v2",
  "feature_vector": [35.0, 22.0, 0.0, 1.0, 2.0, 0.0, 0.0, 6.0, 4.171860873964197, 13.0, 2.0, 1.0, 1.0, 1.0, 0.0, 4999.0, 0.0, 2.0],
  "features_dict": {
    "url_length": 35.0,
    "domain_length": 22.0,
    "subdomain_count": 0.0,
    "dot_count": 1.0,
    "hyphen_count": 2.0,
    "at_symbol_count": 0.0,
    "ip_literal": 0.0,
    "suspicious_keywords_count": 6.0,
    "shannon_entropy": 4.171860873964197,
    "levenshtein_min_distance": 13.0,
    "whois_age_days": 2.0,
    "form_count": 1.0,
    "cross_origin_form_count": 1.0,
    "has_password_field": 1.0,
    "has_upi_form": 0.0,
    "qr_upi_amount": 4999.0,
    "qr_upi_payee_domain_match": 0.0,
    "redirect_count": 2.0
  },
  "error": null
}
```

- **Mock ML Unavailable Output Example (Verified from `ml_engine/contracts/sample_io.json` `unavailable_error`):**

```json
{
  "status": "unavailable",
  "risk_probability": null,
  "risk_score_100": null,
  "prediction": "UNAVAILABLE",
  "model_version": null,
  "feature_vector": [],
  "features_dict": {},
  "error": "Missing required ML artifact: metadata.json."
}
```

- **Proposed V1 `409 Conflict` Idempotency Mismatch Example (`PROPOSED_NOT_IMPLEMENTED`):**

```json
{
  "api_version": "1.0",
  "ok": false,
  "status": "error",
  "error_code": "IDEMPOTENCY_KEY_CONFLICT",
  "message": "idempotency_key 'idem-fb-evt-90817263' was already used with a different request payload.",
  "retryable": false,
  "request_id": "req-99999999-aaaa-4bbb-8ccc-111122223333",
  "correlation_id": "corr-9b22d8a0-1c4f-4a1e-8e23-1029384756ab",
  "details": []
}
```

### 11.5 Recommended Contract Tests per Module

- **Backend:** Schema validation tests (`422` on malformed envelopes, `409` on idempotency conflict, `403` on cross-client `scan_id` lookup/feedback, `503` fail-closed on DB failure, `WARN`/`BLOCK` when ML/LLM/Intel unavailable).
- **Extension:** Contract adapter tests verifying `ALLOW`->safe, `WARN`->banner, `BLOCK`->shield+lock, `501`/`503`/timeout/malformed JSON -> unverified warning (never `ALLOW`), and verifying local allowlists/thresholds cannot override `WARN`/`BLOCK`.
- **Email Engine:** Fixture tests verifying attachment metadata-only serialization (zero binary bytes), zero raw token leakage, PII/subject sanitization expectations, fail-closed quarantine on `503`/timeout, and `email_engine_signals` treated only as evidence.
- **ML Engine:** Existing `test_ml_interface.py` + `sample_io.json` reproduction tests, plus Python `3.11` / `scikit-learn==1.5.0` artifact cross-load test once rebuilt.

---

## 12. Versioning & Change Control

1. **Dual-Layer Versioning:**
   - **URI Major Version:** `/api/v1/...` locks breaking resource and security-semantics contracts.
   - **Envelope Version (`api_version`):** `"1.0"` tracks additive minor revisions (`"1.1"`, etc.) within `/api/v1`. Unknown major or unrecognized `api_version` fails closed (`400`/`422` `UNSUPPORTED_API_VERSION`).
2. **Backward Compatibility Rules (Non-Breaking Changes in `1.x`):**
   - **Allowed:** Adding new optional request fields with safe defaults; adding new optional response fields; adding new `reasons[].code` values.
   - **Forbidden in `v1`:** Renaming/removing fields, changing field types or nullability, altering meaning of `ALLOW`/`WARN`/`BLOCK`, changing the 18 ML feature order (`feature_names.json`), or changing `user_action` enum values.
3. **Deprecation & Breaking Change Policy:**
   - Breaking changes require a new major path `/api/v2/...` and major `api_version` (`"2.0"`).
   - Deprecated `v1` endpoints must emit `Deprecation: true` and `Sunset` headers during an agreed migration window before removal.
4. **Contract-Change Approval Process (`.agents/skills/phishlens-plug-and-play/SKILL.md` §6):**
   - Identify all affected consumers (`extension`, `email_engine`, `ml_engine`, `backend`).
   - Document rationale, schema diff, and updated JSON examples in `backend/docs/`.
   - Obtain sign-off from Backend Lead + affected module owners.
   - Update contract test fixtures (`sample_io.json`, backend/extension/email contract tests) **before** merging code changes.
5. **Client Compatibility Expectations:** Clients must ignore unknown additive JSON keys in `1.x` responses (while still failing closed if required fields like `final_decision` are missing or unrecognized!).

---

## 13. Independent Team Handoff Checklists

### A. Browser Extension Developer Checklist (`extension/`)

- [ ] **Endpoint Migration:** Update [config.js](../../extension/config.js) (only URL file) when backend V1 is ready: point scan endpoint to `POST /api/v1/analyze` and feedback endpoint to `POST /api/v1/feedback` on the FastAPI backend.
- [ ] **Common Envelope:** Include `api_version: "1.0"`, `client_id`, `request_id`, `correlation_id`, `idempotency_key`, `source_channel: "browser_extension"`, `scan_type` (`"url"|"page"|"qr_code"`), and `timestamp`.
- [ ] **DOM & Form Alignment:** Send bounded `dom_html_excerpt` (`<= 64 KiB`) and **all** `form_actions` (not only external ones) plus `dom_signals`, `source_page_url` (mandatory for QR scans), decoded `qr_payload`, and `redirect_count`. Never read or transmit input field values.
- [ ] **Authoritative Decision Mapping:** Treat `final_decision` as authoritative (`ALLOW`->safe, `WARN`->caution banner, `BLOCK`->red shield + PIN/password/submit lock).
- [ ] **Remove Local Override Authority:** Disable/remove local allowlist bypass (`TRUSTED_ALLOWLIST_SUFFIXES`) and local score thresholds (`40`/`75`) whenever backend responds; local heuristics must never override a backend `WARN` or `BLOCK`.
- [ ] **Fail-Closed Error & Timeout Handling:** Keep `REQUEST_TIMEOUT_MS = 4500`; on connection error, timeout, HTTP `4xx/5xx/501`, or malformed JSON, show an explicit **Unverified / Warning** state — **never** `SAFE`/`ALLOW`.
- [ ] **Stale Navigation Guard:** Verify `response.request_id` and `tab.url === target_url` before mutating DOM or badge state.
- [ ] **Feedback Integration:** Send `scan_id`, `client_id`, `request_id`, `correlation_id`, `event_id`, `idempotency_key`, `user_action` (`"confirm_scam"|"false_alarm"|"override"`), `feedback_category`, bounded `notes`, and `timestamp` to `POST /api/v1/feedback`. Keep `"override"` UI unlock state local without treating it as backend safe verdict.
- [ ] **Tests Required:** Update/add `node:test` contract tests for V1 envelope serialization, `ALLOW`/`WARN`/`BLOCK` mapping, fail-closed `501`/`503`/timeout -> unverified warning, stale-response rejection, and Chromium MV3 E2E tests.

### B. Email Engine Developer Checklist (`email_engine/` — New Module)

- [ ] **Dedicated Email Payload:** Construct `POST /api/v1/analyze` requests with `source_channel: "email_engine"`, `scan_type: "email"`, and the dedicated email `payload` schema (Section 5.2) — never a URL-only schema.
- [ ] **Identifiers & Idempotency:** Generate deterministic `idempotency_key`, `correlation_id`, per-attempt `request_id`, and opaque/hashed `message_ref`.
- [ ] **Sanitization & Privacy Compliance:** Strip invisible Unicode/CSS-hidden HTML, redact passwords/OTPs/tokens/cards/PAN/GovIDs, enforce size limits (`64 KiB` content cap), send **metadata-only** attachments (`sha256`, MIME, decoded QR payloads — zero raw binary bytes), and include zero mailbox OAuth/IMAP/SMTP tokens.
- [ ] **URL & QR Extraction:** Extract up to `50` URLs from text/HTML/attachments with `source_location` and `anchor_text`, plus decoded QR payloads from image/PDF attachments.
- [ ] **Evidence-Only Upstream Signals:** Pass spam/auth signals (`spf`/`dkim`/`dmarc`/`arc`, `email_engine_signals`) strictly as evidence; honor backend `final_decision` (`ALLOW`->deliver, `WARN`/`incomplete_analysis`->tag/hold, `BLOCK`->quarantine).
- [ ] **Authentication:** Configure server-to-server credential (mTLS or scoped Bearer token + `X-Client-ID`) from environment/secret manager; never hardcode secrets.
- [ ] **Fail-Closed Retries:** Bound retries (max `3` with backoff) reusing `idempotency_key`; on persistent timeout/`5xx`/`501`/`4xx` or malformed response, **quarantine or temp-defer** — never auto-deliver `ALLOW`.
- [ ] **Tests Required:** Unit tests for sanitizer/PII redaction, attachment metadata-only guard, URL/QR extraction, auth header injection, bounded idempotent retry, fail-closed quarantine on backend outage, and V1 mock-server contract tests.

### C. ML Engineer Checklist (`ml_engine/`)

- [ ] **Preserve Exact 18-Feature Order:** Keep `FEATURE_NAMES` locked in `models/feature_names.json` (`1: url_length` ... `18: redirect_count`); treat any reorder or feature change as a breaking contract change.
- [ ] **Resolve Runtime Compatibility Blocker:** Rebuild and export `model.pkl`, `feature_names.json`, and `metadata.json` (with fresh SHA-256) in the locked backend runtime (**Python `3.11.15`**, **`scikit-learn==1.5.0`**, **`joblib==1.4.2`**) or coordinate an explicit dependency upgrade RFC with Backend Lead.
- [ ] **Inference I/O & Threshold Semantics:** Keep `MLInterface.predict(...)` and `MLInterface.predict_features(...)` validating 18 finite non-bool floats, returning `risk_probability = P(class == 1)` (phishing), `risk_score_100`, `prediction` (`"SAFE"|"PHISHING"|"UNAVAILABLE"`), and `model_version`. Document that backend Policy Guard applies `ML_THRESHOLD` (default `0.35`) and overrides `MLInterface` display label.
- [ ] **Sanitizer Alignment:** Keep `sanitize_for_llm()` Python 3.11+ compatible and verify compatibility with email sanitized excerpts (`sanitized_content`) as well as browser `dom_html_excerpt`.
- [ ] **Backend Adapter Expectations:** Coordinate with Backend Lead so `backend/app/services/ml_inference.py` wraps `MLInterface` directly (never `train_model.py`/`dataset_builder.py`), verifies SHA-256 at startup, and surfaces `status: "unavailable"` (`risk_probability: null`) without ever returning `0.0` or `SAFE`.
- [ ] **Feedback Retraining Alignment:** Confirm backend stores `"confirm_scam"` -> `CONFIRMED_SCAM` and `"false_alarm"` -> `FALSE_ALARM` in `feedback_log` while keeping `"override"` separate, preserving `feedback_manager.py` human-review gating and rollback support.
- [ ] **Tests Required:** Verify `pytest tests/test_ml_interface.py`, `ruff check`, `mypy`, and `contracts/sample_io.json` inside the Python `3.11` / `scikit-learn==1.5.0` target environment once rebuilt, plus end-to-end `MLAdapter` plug-in tests with Backend Lead.

---

## 14. Immediate Integration Blockers Summary

1. **Backend Core Endpoints Are `501` Placeholders:** `/api/v1/analyze`, `/api/v1/feedback`, and `/api/v1/stats` return `501 Not Implemented`; `ScanPipelineService`, Policy Guard, DB persistence, Sanitizer service, Threat Intel, LLM, and QR parser are unimplemented stubs.
2. **ML Artifact / Runtime Version Mismatch (`BLOCKED`):** `ml_engine/models/model.pkl` (`Python 3.14.7`, `scikit-learn 1.9.1`, `joblib 1.6.0`) cannot be loaded safely in the backend baseline (`Python 3.11.15`, `scikit-learn 1.5.0`, `joblib 1.4.2`); `backend/models/` is empty and `backend/requirements.txt` lacks `beautifulsoup4`, `numpy`, and `levenshtein`.
3. **Missing Client Authentication (`NOT_SUPPORTED`):** Backend has no auth verification, `client_id` validation, or `chrome-extension://` CORS configuration.
4. **Extension-to-Backend Schema & URL Divergences:** `extension/config.js` points to `:8001/predict` and `:8000/api/feedback` (mocks), omits HTML `dom_html_excerpt`, `form_actions` (all forms), `qr_payload`, `redirect_count`, `correlation_id`, `idempotency_key`, and relies on local allowlist/score thresholds (`40`/`75`).
5. **Email Engine Missing:** No email connector, backend email endpoint/schema, or email mock fixtures exist yet.
6. **Backend Test Environment Missing Locally:** No Python `3.11` backend venv with `fastapi` installed exists in the workspace root (`backend/` pytest could not collect due to missing `fastapi` in root `.venv`).
