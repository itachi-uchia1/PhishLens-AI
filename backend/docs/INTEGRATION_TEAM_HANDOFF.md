# PhishLens AI — Integration Team Handoff & Connector Playbook

This playbook defines independent, self-contained tasks for each teammate so connectors can be implemented and validated against the Central Integration Gateway (`http://127.0.0.1:8000/api/v1/integrations/*`) **without editing internal backend source files**.

See [INTEGRATION_CONTRACT_V1.md](INTEGRATION_CONTRACT_V1.md) for canonical JSON payloads, headers, and error semantics.

---

## 1. Browser Extension Developer (Member 3)

### Scope & Target Files
Work inside `extension/` only (`config.js`, `background.js`, `lib/analyzer.js`, `lib/heuristics.js`, `popup.js`, `warning.js`, `mocks/`).

### Concrete Connector Tasks
1. **Endpoint Migration:**
   - Replace `CONFIG.ML_API_URL` (`127.0.0.1:8001/predict`) and `CONFIG.BACKEND_API_URL` (`127.0.0.1:8000/api/feedback`) with gateway endpoints:
     - `SCAN_API_URL`: `http://127.0.0.1:8000/api/v1/integrations/scans`
     - `FEEDBACK_API_URL`: `http://127.0.0.1:8000/api/v1/integrations/feedback`
     - `HEALTH_API_URL`: `http://127.0.0.1:8000/api/v1/integrations/health`
   - Increase `REQUEST_TIMEOUT_MS` from `4500` to at least `15000`.
2. **Envelope Construction (`background.js`):**
   - Build an `IntegrationScanRequest` (`api_version: "1.0"`, `client_id: "phishlens-chrome-extension"`, `source_channel: "browser_extension"`, `scan_type: "page" | "url" | "qr_code"`, `request_id`, `idempotency_key`, `correlation_id`, `timestamp`) containing `browser_payload`.
   - Keep `client_advisory_verdict` / `client_advisory_score` informational only.
3. **Provisioning Token Safely (Stage A Rules — Critical):**
   - **Do NOT hardcode any token in `config.js`, `manifest.json`, build scripts, or packaged `.zip` archives.**
   - **Do NOT store persistent long-lived secrets in `chrome.storage.local`** (accessible to `<all_urls>` content scripts and stored unencrypted on disk). Keep credentials strictly isolated from content scripts and web page contexts (e.g., trusted service-worker memory or `chrome.storage.session` restricted to `TRUSTED_CONTEXTS` once runtime behavior is verified). Note: session storage does not protect against a compromised local OS or fully compromised extension.
   - For Stage A localhost team testing: run Uvicorn directly on `127.0.0.1:8000` (no reverse proxy), configure your explicit 32-char `[a-p]` extension ID in `INTEGRATION_ALLOWED_EXTENSION_IDS`, enforce `INTEGRATION_REQUIRE_EXTENSION_ORIGIN=true`, and use a revocable/rotatable development token separate from `email_engine` credentials.
   - Stage B production will replace static dev tokens with HTTPS + short-lived enrollment/rotatable credentials (or optional future Native Messaging Host); Origin validation alone is not authentication.
4. **Fail-Closed Decision Mapping (`lib/analyzer.js`, `content.js`, `popup.js`):**
   - Map `response.final_decision` directly:
     - `BLOCK` → `verdict: "critical"` / `risk_level: "HIGH"` (fullscreen Shadow DOM shield + control lock).
     - `WARN` → `verdict: "suspicious"` / `risk_level: "MEDIUM"` (banner + display `reasons` and `incomplete_analysis` status).
     - `ALLOW` → `verdict: "safe"` / `risk_level: "LOW"`.
   - **Fix Fail-Open Fallback:** Remove any fallback path where unreachable backend, timeout, HTTP 401/503, missing score, or `TRUSTED_ALLOWLIST_SUFFIXES` produces `verdict: "safe"`. Render an explicit unverified warning state (`WARN` / degraded UI badge).
5. **Persist `scan_id` for Feedback:**
   - Save `response.scan_id` in per-tab assessment state and attach it to `POST /api/v1/integrations/feedback` (`user_action`, `feedback_category`, `scan_id`, `idempotency_key`).
6. **Avoid Port `:8000` Collision:**
   - Serve `extension/test-pages/` on a separate local port (e.g., `8080`) when FastAPI runs on `8000`.

---

## 2. Email Engine Developer

### Current Gateway Status
No email engine source exists in the repository. `GET /api/v1/integrations/capabilities` accurately reports `email_analysis.available = false` (`status = "unavailable"`). Valid schema submissions currently fail closed (`final_decision = "WARN"`, `adapter_status = "email_adapter_scaffold_only"`) until the dedicated adapter is completed.

### Concrete Connector & Confirmation Tasks
1. **Confirm Proposed `EmailScanPayload` Schema (`backend/app/schemas/integrations.py`):**
   Verify or request revisions to these proposed fields before gateway live connection:
   - `sender_address_or_domain` (`str`, max 320)
   - `recipient_domain` (`str | None`, max 255)
   - `subject` (`str`, max 512)
   - `text_body` (`str`, max 100,000) & optional `html_body` (`str | None`, max 262,144)
   - `extracted_urls` (tuple of up to 32 normalized/raw URL strings)
   - `auth_summary`: `{ spf, dkim, dmarc, reply_to_mismatch, display_name_spoof_suspected }`
   - `attachments`: metadata only (`filename_redacted`, `mime_type`, `size_bytes`, `sha256`) — **binary bytes and raw mailbox tokens must never be sent**
   - `email_engine_verdict`, `email_engine_score`, `email_engine_confidence` (advisory evidence only)
2. **Implement Authenticated HTTP Client in Your Service:**
   - Provision `INTEGRATION_EMAIL_ENGINE_CLIENT_ID` and `INTEGRATION_EMAIL_ENGINE_TOKEN` in deployment secrets.
   - Send `POST /api/v1/integrations/scans` with `source_channel: "email_engine"`, `scan_type: "email"`, `idempotency_key`, and `correlation_id`.
   - Use `GET /api/v1/integrations/capabilities` to check `engines.email_analysis.available` before treating email scores as active.
3. **Honor Policy Guard Authority:**
   - Never override backend `BLOCK`/`WARN` verdicts using local allowlists or high benign confidence scores.
   - Submit analyst triage results (`email_phish` / `email_benign`) to `POST /api/v1/integrations/feedback` linked via `scan_id`.

---

## 3. ML Engineer (Member 2)

### Scope & Runtime Compatibility Tasks
Work inside `ml_engine/` to restore runtime compatibility with the backend without changing security policy thresholds (`ML_THRESHOLD = 0.35` stays server-side).

### Concrete Tasks
1. **Resolve Artifact Version Mismatch (BLOCKER for Live ML):**
   - Backend runs **Python `3.11.15`**, **`scikit-learn==1.5.0`**, **`joblib==1.4.2`**.
   - Current `ml_engine/models/model.pkl` (`v2`) was serialized under **Python `3.14.7`**, **`scikit-learn==1.9.1`**, **`joblib==1.6.0`**.
   - Re-train or re-export the Random Forest artifact inside an environment matching `scikit-learn==1.5.0` and `joblib==1.4.2`, keeping exact 18-feature order (`ml_engine/models/feature_names.json`), and regenerate `ml_engine/models/metadata.json` (`sha256`, `sklearn_version`, `joblib_version`, evaluation metrics).
2. **Keep Output Contract Exact (`ml_interface.py`):**
   - Preserve keys: `status` (`"ok"` | `"unavailable"`), `risk_probability` (finite float `[0.0, 1.0]` = `P(phishing)`), `risk_score_100` (`int [0, 100]`), `model_version`, `feature_vector`, `error`.
   - On any missing feature, checksum mismatch, or inference error, always return `status="unavailable"` with `risk_probability=None` (never `0.0` or `"SAFE"`).
3. **Coordinate Feature Extraction Bridge:**
   - Confirm exact mapping from backend sanitized URL / browser form/DOM/QR signals (`BrowserExtensionScanPayload`) into the 18 ordered floats expected by `extract_features()` / `predict_features()`.
4. **Update `ml_engine/HANDOFF.md`:**
   - Document the updated `model.pkl` SHA-256, `sklearn==1.5.0` validation metrics, and reproducible sample vectors (`ml_engine/contracts/sample_io.json`) so Backend Lead can wire `MLInferenceAdapter` safely and flip `ml_inference` capability to `"ready"`.
