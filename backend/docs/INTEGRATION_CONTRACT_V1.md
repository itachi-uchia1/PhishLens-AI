# PhishLens AI — Central Integration Contract v1.0

**Version:** `1.0`  
**Owner:** Backend Lead  
**Status:** Active Gateway Contract (REST-First)  
**Authoritative Source:** `backend/app/api/integrations.py` & `backend/app/schemas/integrations.py`

---

## 1. Architecture Diagram

```mermaid
flowchart LR
    EXT["Chrome MV3 Extension\n(browser_extension)"] -->|HTTPS / Loopback + Token| GW["FastAPI Integration Gateway\n/api/v1/integrations/*"]
    EMAIL["Email Phishing Engine\n(email_engine)"] -->|Bearer Token + Envelope| GW
    FUTURE["Future Clients\n(future_client)"] -->|Bearer Token + Envelope| GW

    GW --> AUTH["IntegrationAuthenticator\n(Client Isolation + Fail-Closed)"]
    AUTH --> VAL["IntegrationRequestValidator\n(Version + Schema + Idempotency)"]
    VAL --> ADP["Channel Adapters\nBrowser / Email Scaffold / Future"]
    ADP --> PIPE["ScanPipelineService"]

    PIPE --> SAN["InputSanitizationService\n(HMAC Provenance Seal)"]
    PIPE --> TI["ThreatIntelService\n(URLhaus + GSB v5)"]
    PIPE --> ML["MLInferenceAdapter\n(Injected / MLInterface)"]
    SAN & TI & ML --> LLM["LLMAnalyzerService\n(Advisory-Only)"]
    SAN & TI & ML & LLM --> PG["Deterministic Policy Guard\n(ALLOW / WARN / BLOCK)"]
    PG --> DB["Async SQLite\n(Scan, ScanDetail, Feedback, AuditLog)"]
```

---

## 2. Base URL and Endpoint List

- **Local Development Base URL:** `http://127.0.0.1:8000` (loopback only by default)
- **Gateway Prefix:** `/api/v1/integrations`

| Method | Path | Purpose | Auth Required |
|---|---|---|---|
| `POST` | `/api/v1/integrations/scans` | Submit versioned scan request | Yes |
| `GET` | `/api/v1/integrations/scans/{scan_id}` | Retrieve persisted scan verdict (owner-only) | Yes |
| `POST` | `/api/v1/integrations/feedback` | Persist historical client feedback | Yes |
| `GET` | `/api/v1/integrations/health` | Gateway & subsystem health telemetry | No |
| `GET` | `/api/v1/integrations/capabilities` | Machine-readable contract & engine states | No |

### Backward-Compatible Core Endpoints Preserved
- `POST /api/v1/analyze` — Direct internal/core scan endpoint (unchanged).
- `POST /api/v1/feedback` — Legacy Prompt 1 `501` placeholder (kept for test compatibility).
- `GET /api/v1/stats` — Legacy Prompt 1 `501` placeholder.
- `GET /health`, `GET /ready` — Core liveness & fail-closed database readiness probes.

---

## 3. Authentication Procedure for Each Client Type

**CORS is NOT authentication.** All authenticated endpoints validate headers via `IntegrationAuthenticator` using constant-time `hmac.compare_digest` checks before payload processing:

- Required headers on every `/scans` and `/feedback` request:
  - `X-PhishLens-Client-Id: <configured-client-id>`
  - `Authorization: Bearer <client-token>` *(or `X-PhishLens-Integration-Key: <client-token>`)*

### A. Browser Extension (`source_channel = "browser_extension"`)
- Configured backend env vars: `INTEGRATION_BROWSER_EXTENSION_CLIENT_ID` (default `phishlens-chrome-extension`), `INTEGRATION_BROWSER_EXTENSION_TOKEN`, `INTEGRATION_ALLOWED_EXTENSION_IDS`, `INTEGRATION_REQUIRE_EXTENSION_ORIGIN=true`, `INTEGRATION_STRICT_EXTENSION_ALLOWLIST=true`, and `INTEGRATION_REQUIRE_LOOPBACK_FOR_EXTENSION=true`.
- **Stage A — Controlled Localhost Team Testing Requirements:**
  - Bind Uvicorn directly to `127.0.0.1:8000` with no internet-facing reverse proxy (a reverse proxy terminating traffic on localhost masks external client IPs as `127.0.0.1`, defeating loopback checks).
  - Configure an explicit 32-character Chrome extension ID (`[a-p]{32}`) in `INTEGRATION_ALLOWED_EXTENSION_IDS` and enforce strict `Origin: chrome-extension://<32-char-id>` (`INTEGRATION_REQUIRE_EXTENSION_ORIGIN=true`). Missing, blank, or malformed `Origin` headers (paths, queries, fragments, ports, userinfo, invalid characters) fail closed (`403`).
  - Keep a dedicated, revocable development credential for the browser extension separate from `email_engine` credentials, and rotate/revoke it after testing.
  - **NEVER hardcode or bundle any token inside extension source (`config.js`), `manifest.json`, build files, or release `.zip` archives.**
  - **NEVER use `chrome.storage.local` for persistent long-lived integration secrets** (it is readable by `<all_urls>` content scripts and stored unencrypted in Chrome's local profile database). Extension gateway integration must keep credentials out of content-script and page contexts — e.g., holding ephemeral test tokens in trusted service-worker memory or `chrome.storage.session` restricted to `TRUSTED_CONTEXTS` after verifying access behavior in Chrome. Note that session storage still cannot protect against a compromised local OS or fully compromised extension context.
- **Stage B — Production Security Architecture (Not Ready for Production Today):**
  - Static extension tokens shipped to client machines are **not confidential**, and Chrome `Origin` validation is **not authentication by itself**.
  - Production deployment requires HTTPS, an explicit server-side enrollment flow with short-lived revocable/rotatable credentials (or a future Native Messaging Host option, not needed for Stage A), and independent `email_engine` server-to-server credentials.
  - `ENVIRONMENT="production"` fails closed at settings validation if `INTEGRATION_REQUIRE_EXTENSION_ORIGIN=false`, `INTEGRATION_STRICT_EXTENSION_ALLOWLIST=false`, or `INTEGRATION_ALLOWED_EXTENSION_IDS` is empty when browser-extension authentication is enabled.

### B. Email Phishing Engine (`source_channel = "email_engine"`)
- Server-to-server client credentials: `INTEGRATION_EMAIL_ENGINE_CLIENT_ID` + `INTEGRATION_EMAIL_ENGINE_TOKEN`.
- Rotate per environment via secret manager or `backend/.env`.

### C. ML Inference Engine (`source_channel = "ml_engine"`)
- `ml_engine` operates primarily as a backend-invoked inference adapter (`MLInferenceAdapter`), with reserved token settings `INTEGRATION_ML_ENGINE_CLIENT_ID` / `INTEGRATION_ML_ENGINE_TOKEN` for authenticated health/telemetry integration checks. It cannot submit scans as a client channel (`422`).

### D. Future Clients (`source_channel = "future_client"`)
- Credentials via `INTEGRATION_FUTURE_CLIENT_ID` + `INTEGRATION_FUTURE_CLIENT_TOKEN`.

---

## 4. Canonical Request and Response JSON Examples

### Scan Submission Request (`POST /api/v1/integrations/scans`)
```json
{
  "api_version": "1.0",
  "client_id": "phishlens-chrome-extension",
  "request_id": "req-ext-001",
  "event_id": "evt-ext-001",
  "idempotency_key": "idem-ext-001",
  "correlation_id": "corr-tab-42",
  "source_channel": "browser_extension",
  "scan_type": "page",
  "timestamp": "2026-12-09T10:00:00Z",
  "require_llm": false,
  "browser_payload": {
    "url": "https://portal-example.test/signin",
    "input_type": "url",
    "page_title": "Account Portal",
    "redirect_count": 0,
    "forms": [
      {
        "action_domain": "portal-example.test",
        "method": "POST",
        "cross_origin": false,
        "has_password": true,
        "has_pin": false,
        "has_upi": false
      }
    ],
    "qr_payloads": [],
    "client_advisory_verdict": "suspicious",
    "client_advisory_score": 45.0
  }
}
```

### Canonical Scan Response (`200 OK`)
```json
{
  "api_version": "1.0",
  "scan_id": 1,
  "client_id": "phishlens-chrome-extension",
  "request_id": "req-ext-001",
  "event_id": "evt-ext-001",
  "idempotency_key": "idem-ext-001",
  "idempotent_replay": false,
  "correlation_id": "corr-tab-42",
  "source_channel": "browser_extension",
  "scan_type": "page",
  "final_decision": "WARN",
  "analysis_status": "incomplete",
  "risk_score": 55.0,
  "normalized_target": "https://portal-example.test/signin",
  "trusted_domain_matched": false,
  "confirmed_threat_hit": false,
  "incomplete_analysis": true,
  "reasons": [
    {
      "code": "safe_browsing_disabled",
      "source": "threat_intel",
      "severity": "medium",
      "summary": "Google Safe Browsing is disabled in backend configuration."
    }
  ],
  "decision_explanation": "Analysis is incomplete; treat target cautiously until verification completes.",
  "threat_intel_summary": {
    "confirmed_sources": [],
    "non_enforcing_sources": [],
    "clean_sources": ["urlhaus"],
    "unavailable_or_disabled_sources": ["google_safe_browsing"],
    "contradictory_sources": [],
    "provider_statuses": {
      "urlhaus": "no_threat",
      "google_safe_browsing": "provider_disabled"
    },
    "cache_hits": {
      "urlhaus": false,
      "google_safe_browsing": false
    }
  },
  "ml_summary": {
    "status": "unavailable",
    "risk_probability": null,
    "risk_score_100": null,
    "threshold": 0.35,
    "model_version": null,
    "error_detail": "Stage 1 ML model loading is deferred due to artifact compatibility; no predictor is active."
  },
  "llm_advisory": {
    "provider": "nvidia_nim",
    "status": "provider_disabled",
    "advisory_only": true,
    "can_authorize_safe": false
  },
  "adapter_status": "active",
  "warnings": [],
  "client_observation_ignored_for_authority": true,
  "created_at": "2026-12-09T10:00:00.123456Z"
}
```

---

## 5. Browser Extension Scan Contract
- `source_channel`: `"browser_extension"`
- `scan_type`: `"url" | "page" | "html" | "text" | "qr_code"`
- Required payload block: `browser_payload` (must NOT include `email_payload` or `future_payload`).
- `client_advisory_verdict` and `client_advisory_score` are informational audit metadata only; **Policy Guard ignores client verdicts when deciding `ALLOW`/`WARN`/`BLOCK`**.
- Extension failure rule: any non-200 HTTP response, network timeout, or malformed JSON must NEVER fall back to `"safe"`. Render `WARN`/degraded posture (`"Backend verification unavailable"`).

---

## 6. Email Engine Scan Contract (Proposed — Awaiting Confirmation)
> **Operational Note:** No email-engine codebase exists in the repository today. `GET /api/v1/integrations/capabilities` accurately reports `email_analysis.available = false` and `email_engine.adapter_operational = false`. Valid email requests currently fail closed (`WARN`, `incomplete_analysis=true`) via text sanitization + Policy Guard until confirmed and implemented.

- `source_channel`: `"email_engine"`, `scan_type`: `"email"`, required payload block: `email_payload`.
- **Fields Email Engine Developer MUST confirm:**
  1. `sender_address_or_domain`: sanitized sender identity string (no auth secrets).
  2. `recipient_domain`: organizational domain only (omit raw personal PII where possible).
  3. `subject`: bounded string (`1..512` chars).
  4. `text_body` (`1..100000` chars) & optional `html_body` (`<= 262144` chars).
  5. `extracted_urls`: up to 32 extracted URL strings.
  6. `auth_summary`: `{ spf, dkim, dmarc, reply_to_mismatch, display_name_spoof_suspected }`.
  7. `attachments`: SHA-256 + MIME + size + redacted filename only (**binary payloads forbidden**).
  8. `email_engine_verdict` / `email_engine_score` / `email_engine_confidence` (advisory only).

---

## 7. ML Adapter Contract
- Internal backend boundary: `MLInferenceAdapter.predict(normalized_url, sanitized, target_type) -> MLPredictionResult`.
- Upstream `ml_engine/scripts/ml_interface.py` contract expects **18 features** (`ml_engine/models/feature_names.json`) and returns `{"status": "ok"|"unavailable", "risk_probability": float[0,1], "risk_score_100": int[0,100], "model_version": str, ...}`.
- Runtime blocker for real inference: `ml_engine/models/model.pkl` was trained on **Python 3.14.7 / scikit-learn 1.9.1 / joblib 1.6.0**, whereas backend runs **Python 3.11.15 / scikit-learn 1.5.0 / joblib 1.4.2**. Until re-exported under backend versions and wired through feature extraction, `ml_summary.status` remains `"unavailable"` and `ml_inference` capability remains `"placeholder"`.

---

## 8. Feedback Contract (`POST /api/v1/integrations/feedback`)
- Accepts `IntegrationFeedbackRequest`: `api_version`, `client_id`, `request_id`, `event_id`, `idempotency_key`, `correlation_id`, `source_channel`, optional `scan_id`, `user_action` (`override`, `confirm_scam`, `false_alarm`, `email_phish`, `email_benign`, `analyst_note`), `feedback_category`, optional `notes` (`<= 500`), `target_url`, optional historical `client_reported_verdict` / `client_reported_score`, `timestamp`.
- Returns `201 Created` (`IntegrationFeedbackResponse` including `feedback_id`, `scan_id`, `total_entries`, `idempotent_replay`, `advisory_note`).
- Unknown `scan_id` -> `404`. Cross-client `scan_id` -> `403`. Never mutates original `Scan.final_decision`.

---

## 9. Error Codes and Retry Behavior

| HTTP | `error_code` | Retry? | Meaning |
|---|---|---|---|
| `400` | `unsupported_api_version` | No | Client requested unsupported `api_version` (`Supported: ["1.0"]`) |
| `401` | `missing_*` / `invalid_credentials` | No | Missing, unprovisioned, or invalid auth headers |
| `403` | `client_identity_mismatch` / `cross_client_*` / `extension_*` | No | Spoofed client_id/channel, cross-client resource read, non-loopback extension |
| `404` | `scan_not_found` | No | Referenced `scan_id` does not exist |
| `409` | `idempotency_conflict` | No | Same `idempotency_key` reused with different payload |
| `413` | `payload_too_large` | No | Raw body exceeds `INTEGRATION_MAX_REQUEST_BYTES` |
| `422` | `malformed_json` / `validation_error` | No | Invalid JSON or strict Pydantic field validation failure |
| `500` | `scan_orchestration_failed` | Optional (with same `idempotency_key`) | Unexpected internal error (fails closed) |
| `503` | `persistence_unavailable` / `integration_gateway_disabled` | Yes (bounded backoff + `idempotency_key`) | DB write/health failure or gateway disabled |

---

## 10. Timeout Expectations
- Extension `REQUEST_TIMEOUT_MS` must be increased from `4500ms` to at least **`15000ms`** when calling `/api/v1/integrations/scans` (backend orchestration budgets: TI up to `11.5s`, ML up to `5.0s`, optional LLM up to `9.5s`).
- Clients should send `idempotency_key` on every scan/feedback request before retrying after transient `503`/timeout.

---

## 11. Idempotency Rules
- Effective key = `idempotency_key` (if provided) else `event_id`.
- Scoped strictly per `(client_id, effective_key)` using canonical SHA-256 of normalized request semantics.
- Same key + identical payload -> replays persisted verdict/feedback (`idempotent_replay: true`) without duplicate DB writes or external provider calls.
- Same key + modified payload -> rejected with `409 Conflict`.

---

## 12. Correlation ID Rules
- Every client request must supply a unique `request_id` and is encouraged to supply `correlation_id` (e.g., tab scan session or email pipeline trace ID).
- Both IDs are echoed in responses and persisted in sanitized `AuditLog` / `ScanDetail` metadata (`no raw content or credentials`).

---

## 13. Client Isolation Requirements
- Scans submitted via `/api/v1/integrations/scans` bind `client_id` into `ScanDetail(analysis_category="integration_envelope")`.
- `GET /api/v1/integrations/scans/{scan_id}` and scan-linked `POST /api/v1/integrations/feedback` enforce `owner_client_id == authenticated_client.client_id`.
- Calls targeting another client's scan or non-integration `/api/v1/analyze` scans fail closed with `403`.

---

## 14. Capability Discovery (`GET /api/v1/integrations/capabilities`)
- Derived directly from runtime `Settings`, `MLInferenceAdapter`, `ThreatIntelService`, `LLMAnalyzerService`, and `EmailEngineAdapter`.
- Clients should inspect `capabilities` at startup to check `engines[].available` and `channels[].adapter_operational` instead of assuming features are enabled.

---

## 15. Local Startup Instructions
1. Ensure dependencies are installed in `.venv` (`backend/requirements.txt`).
2. Configure `backend/.env` with provisioned client tokens (e.g., `INTEGRATION_BROWSER_EXTENSION_TOKEN`). Never commit secrets.
3. Start FastAPI on loopback port `8000` (avoid running extension mock servers on `:8000`):
   ```bash
   cd backend && ../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```
4. Verify `GET http://127.0.0.1:8000/api/v1/integrations/health` and `/capabilities`.

---

## 16. Connector Implementation Guidance & Real-Time Events (Deferred)
- Keep connectors HTTP/JSON-only using `fetch`/`httpx` against `/api/v1/integrations/*`.
- **WebSockets Decision:** Optional WebSocket `/api/v1/integrations/events` is **not active in v1**. Chrome MV3 service workers suspend when idle (~30s), making persistent sockets fragile for initial plug-and-play integration, while REST satisfies request/response scan latency cleanly. Event schemas (`scan.accepted`, `scan.completed`, `scan.failed`, `feedback.recorded`) are already structured internally in `IntegrationEventPublisher` if future streaming is approved.

---

## 17. Versioning and Compatibility Rules
- Envelope carries explicit `api_version` (currently `"1.0"`). Unknown major/minor versions fail fast with `400 unsupported_api_version`.
- Additive optional response fields maintain `1.0` compatibility; breaking changes require a `/api/v2/integrations` prefix or bumped `api_version`.

---

## 18. Independent Mock-Server Development
- Extension mock servers remain in `extension/mocks/` on `:8000`/`:8001` for standalone offline UI iteration when FastAPI is stopped.
- When testing against FastAPI on `:8000`, move static fixture serving (`extension/test-pages/`) to a non-conflicting local port (e.g., `:8080`).
