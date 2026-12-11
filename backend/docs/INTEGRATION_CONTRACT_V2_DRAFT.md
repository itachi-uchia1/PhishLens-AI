# PhishLens AI — Central Integration Contract v2.0 (DRAFT — REV 2)

**Version:** `2.0-draft-rev2`  
**Owner:** Member 1 — Backend Lead (`macOS`)  
**Status:** `DRAFT FOR SECOND PEER REVIEW (PHASE A.3)` — Do not implement Phase B code until Member 2 and Member 3 approve this exact SHA-256 and Member 1 publishes `backend/docs/INTEGRATION_CONTRACT_V2.md`.  
**Main Baseline:** `4774fc490c89f211d5b5aab259d56e370501ea61` | **ML v3 Commit:** `fe8aac1e1583f0f83e3841f9c21b9de28204d8df`  
**V1 Compatibility:** Existing `api_version="1.0"` routes remain supported for backward compatibility during migration; all repaired cross-component evidence flows target `api_version="2.0"`.

---

## 1. Purpose & Architecture Invariant

V2 repairs the evidence loss between the Chrome MV3 extension, FastAPI Integration Gateway, and ML v3 inference engine while preserving:
`Observe → Sanitize → Detect → Analyze → Decide → Authorize → Defend → Verify → Learn`.

**Authority Separation:**
- **Policy Guard** (`backend/app/services/policy_guard.py`) is the sole authoritative final decision layer (`ALLOW` / `WARN` / `BLOCK`).
- **ML v3** (`MLInterface`) is Stage 1 statistical evidence (`class 0 = benign`, `class 1 = phishing`, `risk_probability = P(class == 1)`, `use_whois=False`).
- **LLM** (`LLMAnalyzerService`) is strictly advisory-only (`advisory_only=True`, `can_authorize_safe=False`).

---

## 2. Versioned Request Schema (`api_version = "2.0"`)

All V2 Pydantic DTOs MUST enforce `ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)`.

### 2.1 Envelope (`IntegrationScanRequest` v2)

| Field | Type | Constraints / Values | Notes |
|---|---|---|---|
| `api_version` | `str` | `"2.0"` | Supported versions: `{"1.0", "2.0"}` during migration |
| `client_id` | `str` | `1..64` chars (`phishlens-chrome-extension`) | Must match `X-PhishLens-Client-Id` & bearer token |
| `request_id` | `str` | `1..128` chars | Unique per request |
| `event_id` | `str \| None` | `<= 128` chars | Optional event trace identifier |
| `idempotency_key` | `str \| None` | `<= 128` chars | Lease-fenced idempotency key |
| `correlation_id` | `str \| None` | `<= 128` chars | Optional tab/workflow correlation ID |
| `source_channel` | `IntegrationSourceChannel` | `"browser_extension"` | Must match authenticated channel |
| `scan_type` | `IntegrationScanType` | `"url" \| "page" \| "html" \| "text" \| "qr_code"` | `"email"` rejected (`422`) |
| `timestamp` | `datetime` | ISO-8601 UTC | Client emission timestamp |
| `require_llm` | `bool` | Default `False` | Policy completeness flag |
| `browser_payload` | `BrowserExtensionScanPayloadV2` | Required for `api_version="2.0"` + `browser_extension` | Rejects `email_payload` / `future_payload` |

**HTTP Request Limits & Headers:**
- Max request body size: `INTEGRATION_MAX_REQUEST_BYTES = 600_000` bytes (`600 KB`, enforced before JSON parsing; extension enforces `550_000` bytes client-side cap).
- Required headers: `X-PhishLens-Client-Id`, `Authorization: Bearer <session_token>`, `Origin: chrome-extension://<32-char-id>` (when strict origin check is enabled).

---

### 2.2 Four-Layer Evidence & Authorization Boundary

V2 enforces a strict separation across four layers so unavailable or imputed data can never masquerade as observed clean evidence:

#### Layer 1 — Browser Evidence State (`EvidenceState`)
`EvidenceState = "observed" | "reconstructed" | "truncated" | "unavailable"`

- `observed`: Directly measured by browser DOM/QR/navigation instrumentation without clipping. `0` / `[]` / `false` means genuinely absent in observed DOM.
- `reconstructed`: Derived or normalized from structured browser summaries rather than raw source HTML.
- `truncated`: Observed count exceeded collection cap; clipped deterministically with original count preserved when known.
- `unavailable`: Instrumentation not available, failed, pending, or unsupported. Value MUST be `null` (never `0` or `false`).

#### Layer 2 — Model Input Availability
Every feature `0..17` in Section 4 defines its exact source, transformation, whether it is directly observed or reconstructed, whether model input can be produced, and whether bounded Stage 1 imputation is permitted. **Imputed values are never labeled `observed` and are recorded in `imputed_features` telemetry.**

#### Layer 3 — ML Inference Status (`MLPredictionStatus`)
`MLPredictionStatus = "available" | "unavailable" | "invalid"`
- `MLInferenceAdapter` fails closed (`UNAVAILABLE` / `INVALID`, `risk_probability=None`) on incompatible runtime, invalid/tampered artifacts, feature-order mismatch, wrong vector length, `NaN`/`Inf`, boolean coercion, or invalid input types.

#### Layer 4 — Policy Guard Authorization (`ALLOW` / `WARN` / `BLOCK`)
Deterministic Policy Guard evaluates Layer 1 completeness, Layer 3 ML status, Threat Intelligence, Sanitizer provenance/findings, and QR/UPI evidence.

**Conditions That Prevent `ALLOW` (Fail-Closed to `WARN` or `BLOCK`):**
1. Sanitizer rejection, invalid provenance seal, or target mismatch (`BLOCK`).
2. `MLPredictionStatus.UNAVAILABLE` or `MLPredictionStatus.INVALID` (never coerced to zero risk).
3. Missing, disabled, or `unavailable` required threat-intelligence provider (`URLhaus` or `Google Safe Browsing`).
4. `forms_state == "unavailable"` or `forms_state == "truncated"`.
5. `standalone_inputs.state == "unavailable"`.
6. `text_state == "unavailable"`.
7. `qr_observations.qr_state == "pending"` or `qr_observations.qr_state == "unavailable"` (including QR detector errors where `candidate_count == 0` — an unavailable detector is **never** treated as `not_found`).
8. `qr_observations.candidate_count > len(qr_observations.payloads)` (QR truncation).
9. `redirect_state == "unavailable"` (`redirect_count is None`): Policy Guard MUST NOT authorize `ALLOW` on unverified redirect evidence (resolves fail-closed as incomplete evidence unless a verified redirect observer is enabled).
10. Any contradictory or malformed evidence (`BLOCK`).

---

### 2.3 `BrowserExtensionScanPayloadV2` Field Contract

| Field | Type | Bounds | State / Rules |
|---|---|---|---|
| `url` | `str` | `1..2048` chars | Original browser URL with secret query/fragment values scrubbed (userinfo preserved for `@` detection) |
| `source_url` | `str \| None` | `<= 2048` chars | Optional parent page URL (used for QR scans) |
| `input_type` | `"url" \| "html" \| "text"` | Default `"url"` | Browser scans keep `"url"` so TI + ML both run; V2 text/HTML/UPI/QR still pass through `InputSanitizationService` |
| `page_title` | `str \| None` | `<= 512` chars | Trimmed `document.title` |
| `text_excerpt` | `str \| None` | `<= 16_000` chars | Extracted `document.body.innerText` (`null` if `text_state="unavailable"`) |
| `text_state` | `EvidenceState` | `"observed" \| "truncated" \| "unavailable"` | `"truncated"` if `innerText` exceeded cap; `"unavailable"` iff `text_excerpt is None` |
| `structural_html_excerpt` | `str \| None` | `<= 32_768` chars | Optional sanitized structural `<form>`/`<input>` skeleton only; **NO** values, scripts, styles, cookies, arbitrary `<a>` links, or full-page HTML |
| `structural_html_state` | `EvidenceState` | `"observed" \| "reconstructed" \| "truncated" \| "unavailable"` | `"unavailable"` if omitted |
| `observed_total_form_count` | `int \| None` | `0..10_000` | Actual `document.querySelectorAll("form").length` (`null` iff `forms_state="unavailable"`) |
| `forms_state` | `EvidenceState` | `"observed" \| "truncated" \| "unavailable"` | `"truncated"` when `observed_total_form_count > len(forms)` |
| `forms` | `tuple[BrowserExtensionFormSignalV2, ...]` | `<= 32` items | **One entry per observed `<form>`**; duplicate action URLs on distinct forms MUST be preserved |
| `external_form_actions` | `tuple[str, ...]` | `<= 32` items, each `<= 2048` chars | Distinct sanitized external `button[formaction]` and `input[formaction]` targets (plus external `<form action>` targets) |
| `standalone_inputs` | `StandaloneSensitiveInputsV2` | Required object | Captures inputs outside `<form>` elements |
| `upi_links` | `tuple[str, ...]` | `<= 16` items, each `<= 2048` chars | Distinct `upi://` `<a>` / `<form action>` URIs (kept strictly separate from `form_actions` unless `<form action^="upi://">`) |
| `qr_observations` | `QRScanEvidenceV2` | Required object | Explicit lifecycle & bounded payloads (never base64 image data) |
| `redirect_count` | `int \| None` | `0..50` or `null` | **Bidirectional invariant:** `redirect_count is None` **iff** `redirect_state == "unavailable"`; `redirect_state == "observed"` **iff** `redirect_count` is a non-negative `int` |
| `redirect_state` | `EvidenceState` | `"observed" \| "unavailable"` | Default `"unavailable"` in Stage 1 |
| `client_advisory_verdict` | `str \| None` | `<= 32` chars | Informational only; ignored for Policy Guard authority |
| `client_advisory_score` | `float \| None` | `0.0..100.0`, finite | Informational only; ignored for Policy Guard authority |

#### Form Item (`BrowserExtensionFormSignalV2`, `extra="forbid"`)
- `sanitized_action_url: str | None` (`<= 2048` chars; `null` when `<form>` has no `action` attribute or empty/`#`; secret query/fragment values stripped)
- `normalized_action_hostname: str | None` (`<= 255` chars; advisory only — backend recomputes cross-origin)
- `method: Literal["GET", "POST", "UNKNOWN"]`
- `input_count: int` (`0..500`)
- `has_password: bool`
- `has_pin_otp: bool` (mapped from `"pin-otp"`, `"pin"`, `"otp"`)
- `has_credit_card: bool` (mapped from `"credit-card"`)
- `has_upi: bool`
- `sensitive_field_kinds: tuple[str, ...]` (`<= 16` items, each `<= 32` chars)

#### Standalone Inputs (`StandaloneSensitiveInputsV2`, `extra="forbid"`)
- `state: Literal["observed", "unavailable"]`
- `has_password_input: bool | None`
- `has_pin_otp_input: bool | None`
- `has_credit_card_input: bool | None`
- `has_upi_input: bool | None`
- `password_count: int | None` (`0..200`)
- `pin_otp_count: int | None` (`0..200`)
- `credit_card_count: int | None` (`0..200`)
- `upi_input_count: int | None` (`0..200`)
- **Validator Invariant:** `state == "unavailable"` **iff** all 8 count/boolean fields are `None`. `state == "observed"` **iff** all 8 fields are non-`None`.

#### QR / UPI Evidence (`QRScanEvidenceV2` & `BrowserExtensionQrSignalV2`, `extra="forbid"`)
- `QRScanEvidenceV2`:
  - `qr_state: Literal["not_found", "pending", "decoded", "unavailable"]`
  - `candidate_count: int` (`0..50`)
  - `payloads: tuple[BrowserExtensionQrSignalV2, ...]` (`<= 8` items)
- `BrowserExtensionQrSignalV2`:
  - `raw_payload: str` (`1..2048` chars; raw decoded QR string — never base64 image data)
  - `is_url: bool` *(advisory only; backend parses `raw_payload` authoritatively)*
  - `scheme: str` (`<= 32` chars)
  - `decoded_url: str | None` (`<= 2048` chars; secret query/fragment params redacted for `http`/`https`)
  - `is_upi: bool` *(advisory only; backend detects `upi://` from `raw_payload`)*
  - **No `payee_domain_match`:** Client MUST NOT supply `payee_domain_match` as authoritative; backend parses `upi://pay?...` `pa` & `am` and computes `payee_domain_match` server-side.
- **Multi-QR & Truncation Rules:**
  - Backend evaluates **every** payload in `payloads` (up to `8`), never only `payloads[0]`. A benign `payloads[0]` MUST NOT hide a malicious/UPI `payloads[1]`.
  - If `candidate_count > len(payloads)`, QR evidence is truncated and prevents `ALLOW`.
  - If `qr_state in {"pending", "unavailable"}`, `qr_data=None` is passed to ML (never fabricated) and Policy Guard prevents `ALLOW`.
  - Non-UPI HTTP(S) QR destinations undergo secret-query/fragment redaction and Threat Intel / Policy Guard evaluation.

---

## 3. Privacy & Sanitization Rules

1. **Extension pre-transmission scrubbing:**
   - NEVER transmit `<input>` `.value` contents, passwords, PINs, OTPs, CVVs, card numbers, cookies, `Authorization` headers, or `chrome.storage.session` bearer tokens.
   - Redact secret query parameters (`token`, `auth`, `key`, `api_key`, `apikey`, `secret`, `password`, `otp`, `pin`, `session`) and secret fragments from `url`, `source_url`, `sanitized_action_url`, `external_form_actions`, and `decoded_url` (preserving UPI `pa`, `pn`, `am`, `cu` in `upi://pay` URIs).
   - NEVER transmit raw base64 QR image blobs (`data:image/...`), full-page HTML, or inline `<script>` contents.
2. **Backend sanitization:**
   - Even when `input_type="url"`, V2 `text_excerpt`, `structural_html_excerpt`, `upi_links`, and `qr_observations` MUST pass through `InputSanitizationService` before ML/LLM/Policy Guard.

---

## 4. Exact 18-Feature ML v3 Mapping & Adapter Contract

**Strict Runtime & Integrity (`ml_engine/requirements-py311.txt`):**
- Runtime: Python `3.11.15`, `scikit-learn==1.5.0`, `joblib==1.4.2`, `numpy>=1.26.4,<2.5`, `levenshtein==0.25.1`, `python-whois==0.8.0` (`beautifulsoup4==4.12.3` only if backend imports `ml_engine/scripts/sanitizer.py`; no `pandas`/`matplotlib`/`seaborn`).
- Startup flags: `verify_sha256=True`, `strict_version_check=True`, `use_whois=False`.
- Artifact hashes: `model.pkl` = `5b2e26b01abd1da93372845bfdf42978bc526756ce4e3e48b1b27135383f1484`; canonical LF `feature_names.json` = `4b77765e3348b2fef47aac816a1fd567605fc1a34bf42480e132ddc1587e7ff7`; `classes_ == [0, 1]`, `n_features_in_ == 18`.
- **Threshold Precedence:** `Settings.ML_THRESHOLD` (`0.35`) is authoritative for Policy Guard; `MLInterface`'s standalone `0.5` display label (`"SAFE"`/`"PHISHING"`) is ignored.
- **Hostname Note:** `ml_engine` `extract_domain()` strips leading `www.` while backend `normalize_hostname()` preserves it unless allowlist-normalized; both are kept distinct.

| Idx | Feature Name | V2 Source | Layer 1 / 2 Rule & Transformation | Reconstruction / Imputation |
|---:|---|---|---|---|
| `0` | `url_length` | `url` | Original browser `url` (userinfo preserved, secret query/fragments scrubbed) -> `extract_features(url=...)` | Observed (`422` if missing) |
| `1` | `domain_length` | `url` | `extract_features(url=...)` | Observed |
| `2` | `subdomain_count` | `url` | `extract_features(url=...)` | Observed |
| `3` | `dot_count` | `url` | `extract_features(url=...)` | Observed |
| `4` | `hyphen_count` | `url` | `extract_features(url=...)` | Observed |
| `5` | `at_symbol_count` | `url` | `extract_features(url=...)` (userinfo preserved) | Observed |
| `6` | `ip_literal` | `url` | `extract_features(url=...)` | Observed |
| `7` | `suspicious_keywords_count` | `url`, `page_title`, `text_excerpt` | Combine sanitized `page_title` + `text_excerpt` into `dom_text` | Partial if `truncated`; URL-only if `unavailable` (blocks `ALLOW`) |
| `8` | `shannon_entropy` | `url` | `extract_features(url=...)` | Observed |
| `9` | `levenshtein_min_distance` | `url` | `extract_features(url=...)` | Observed |
| `10` | `whois_age_days` | Backend policy | `use_whois=False` -> deterministic `0.0` | Intentionally disabled (`0.0` model input, not observed WHOIS) |
| `11` | `form_count` | `forms` (up to `32`) | **One `form_actions` entry per `<form>`** (duplicates preserved; `null` action -> `""`). Do **not** add `<a>` `upi_links` here | Observed up to `32`; `truncated`/`unavailable` blocks `ALLOW` |
| `12` | `cross_origin_form_count` | `forms[].sanitized_action_url` + `external_form_actions` vs `url` | Backend builds `form_actions` from `forms` + distinct `external_form_actions` (`button/input[formaction]`); `extract_features` counts cross-origin vs `url` | Observed for captured actions; `truncated`/`unavailable` blocks `ALLOW` |
| `13` | `has_password_field` | `structural_html_excerpt` or `forms[].has_password` / `standalone_inputs.has_password_input` | If `structural_html_excerpt` lacks `<input type="password">` and boolean is `True`, append `<input type="password" name="password">` to `dom_text` | `reconstructed` marker; `unavailable` blocks `ALLOW` |
| `14` | `has_upi_form` | `forms[].has_upi`, `standalone_inputs.has_upi_input`, `upi_links` | If `has_upi` or `has_upi_input` or `upi_links` non-empty, append verified marker `<input type="text" name="vpa">` to `dom_text` (keep `<a>` `upi_links` out of `form_actions`) | `reconstructed` marker (`<input type="text" name="vpa">`) |
| `15` | `qr_upi_amount` | `qr_observations.payloads` | Backend parses all `payloads` server-side for `upi://`; passes worst-case UPI `raw_payload` as `qr_data={"type":"upi","payload":...}` | Observed (`server-parsed`); `pending`/`unavailable`/`truncated` blocks `ALLOW` |
| `16` | `qr_upi_payee_domain_match` | `qr_observations.payloads` + `url` | Computed server-side by `feature_extraction.py` from actual VPA `pa` vs `url` | Observed (`server-parsed`); never trusts client boolean |
| `17` | `redirect_count` | `redirect_count`, `redirect_state` | `observed` -> pass `int`; `unavailable` (`null`) -> Stage 1 adapter imputes `0` (`imputed_features=["redirect_count"]`), Policy Guard blocks `ALLOW` | Imputed `0` only when `unavailable` (logged in telemetry, never `ALLOW`) |

---

## 5. Phase A.3 Second Peer-Review Gate

Before Member 1 publishes `backend/docs/INTEGRATION_CONTRACT_V2.md` and authorizes Phase B:
1. **Member 2** must review this exact SHA-256 for Chrome MV3 DOM/QR feasibility, privacy scrubbing, and gateway compatibility.
2. **Member 3** must review this exact SHA-256 to confirm B1–B5 and NB1–NB6 are resolved.
