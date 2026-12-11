# PhishLens AI — Central Integration Contract v2.0 (DRAFT)

**Version:** `2.0-draft`  
**Owner:** Member 1 — Backend Lead (`macOS`)  
**Status:** `DRAFT FOR PHASE A REVIEW` (Do not implement V2 code changes until Member 2 and Member 3 complete read-only reviews and `INTEGRATION_CONTRACT_V2.md` is approved.)  
**Baseline:** `main` @ `4774fc490c89f211d5b5aab259d56e370501ea61` | ML v3 @ `fe8aac1e1583f0f83e3841f9c21b9de28204d8df`  
**V1 Compatibility:** Existing `api_version="1.0"` routes remain temporarily supported for backward compatibility; all new cross-component evidence flows target `api_version="2.0"`.

---

## 1. Purpose & Repaired Integration Gaps

V1 (`BrowserExtensionScanPayload`) dropped security-critical browser observations before they reached `ScanPipelineService` and `MLInterface`:
1. `dom_signals.text_sample` and top-level `text_excerpt` were dropped or ignored when `input_type="url"`.
2. Form action URLs and `button[formaction]` / `input[formaction]` targets were lost.
3. Standalone sensitive `<input>` fields outside `<form>` elements were not represented.
4. `"pin-otp"` field classification did not map reliably to PIN/OTP flags.
5. Form truncation (`.slice(...)` at collection caps) was hidden instead of signaled.
6. Raw decoded UPI QR payloads were omitted, while untrusted client `payee_domain_match` booleans were forwarded.
7. Missing `redirect_count` was silently fabricated as `0`.

V2 preserves the existing pipeline invariant:
`Observe → Sanitize → Detect → Analyze → Decide → Authorize → Defend → Verify → Learn`,
with **Policy Guard** remaining sole final decision authority (`ALLOW` / `WARN` / `BLOCK`) and **ML v3** remaining Stage 1 statistical evidence (`class 0 = benign`, `class 1 = phishing`, `risk_probability = P(class == 1)`, `use_whois=False`).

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

**HTTP Request Limits:**
- Max request body size: `INTEGRATION_MAX_REQUEST_BYTES = 600_000` bytes (`600 KB`, enforced before JSON parsing; extension enforces `550_000` bytes client-side cap).
- Required headers: `X-PhishLens-Client-Id`, `Authorization: Bearer <session_token>`, `Origin: chrome-extension://<32-char-id>` (when strict origin check enabled).

---

### 2.2 Evidence-State Model (`EvidenceState`)

Every evidence group MUST carry an explicit state from:

```text
EvidenceState = "observed" | "reconstructed" | "truncated" | "unavailable"
```

| State | Meaning | Zero / False Rule |
|---|---|---|
| `observed` | Directly measured by browser DOM/QR/navigation instrumentation without clipping. | `0` / `[]` / `false` means genuinely absent in observed DOM. |
| `reconstructed` | Derived or normalized server-side (or from structured summaries) rather than raw source HTML. | Must not claim raw DOM fidelity where exact strings are absent. |
| `truncated` | Observed count exceeded collection cap; clipped deterministically with original count preserved when known. | Must record `observed_total_*` when available; never pretend full coverage. |
| `unavailable` | Instrumentation not available, failed, pending, or unsupported in current context. | Value MUST be `null` (or explicit `unavailable` status) — **NEVER** `0` or `false`. |

**Policy Guard Missing-Evidence Rules:**
- **Prevents `ALLOW` (resolves fail-closed to `WARN` or `BLOCK`):**
  - Sanitizer rejection / provenance failure (`BLOCK`).
  - Missing or `unavailable` ML result (`MLPredictionStatus.UNAVAILABLE` / `INVALID`).
  - Missing, disabled, or `unavailable` required threat-intelligence provider (`URLhaus` or `Google Safe Browsing`).
  - Pending or `unavailable` QR evidence (`qr_state in {"pending", "unavailable"}`) when QR candidates exist on the page or scan type is `qr_code`.
  - Contradictory or malformed evidence (`BLOCK`).
- **Does NOT independently block `ALLOW` (when explicitly documented & bounded):**
  - `redirect_state == "unavailable"` with `redirect_count = null` in V2 Stage 1 (because Chrome MV3 `content.js` does not yet track server-side HTTP redirect hops without adding `webRequest` permissions). Backend maps unavailable `redirect_count` to documented default `0.0` *only* for the ML vector while recording `redirect_state="unavailable"` in audit metadata.
  - `structural_html_state == "unavailable"` when `forms_state` and `standalone_inputs` are `"observed"` and `text_state` is `"observed"` or `"truncated"`.

---

### 2.3 `BrowserExtensionScanPayloadV2` Field Contract

| Field | Type | Bounds | State / Rules |
|---|---|---|---|
| `url` | `str` | `1..2048` chars | Query/fragment secrets scrubbed before send |
| `source_url` | `str \| None` | `<= 2048` chars | Optional parent page URL (used for QR scans) |
| `input_type` | `"url" \| "html" \| "text"` | Default `"url"` | Browser scans keep `"url"` so TI + ML both run |
| `page_title` | `str \| None` | `<= 512` chars | Trimmed `document.title` |
| `text_excerpt` | `str \| None` | `<= 16_000` chars | Extracted `document.body.innerText` (extension caps at `3000..4000` chars) |
| `text_state` | `EvidenceState` | `"observed" \| "truncated" \| "unavailable"` | `"truncated"` if `innerText` length exceeded extension slice limit |
| `structural_html_excerpt` | `str \| None` | `<= 32_768` chars | Optional sanitized structural tags only (`<form>`, `<input>`, `<a>` metadata); **NO** values, scripts, styles, cookies, or full-page HTML |
| `structural_html_state` | `EvidenceState` | `"observed" \| "reconstructed" \| "truncated" \| "unavailable"` | `"unavailable"` if omitted |
| `observed_total_form_count` | `int \| None` | `0..10_000` | Actual `document.querySelectorAll("form").length` (or `null` if unavailable) |
| `forms_state` | `EvidenceState` | `"observed" \| "truncated" \| "unavailable"` | `"truncated"` when `observed_total_form_count > len(forms)` |
| `forms` | `tuple[BrowserExtensionFormSignalV2, ...]` | `<= 32` items | Clipped deterministically |
| `external_form_actions` | `tuple[str, ...]` | `<= 32` items, each `<= 2048` chars | Distinct sanitized external `<form action>` and `<button/input formaction>` URLs |
| `standalone_inputs` | `StandaloneSensitiveInputsV2` | Required object | Captures inputs outside `<form>` elements |
| `upi_links` | `tuple[str, ...]` | `<= 16` items, each `<= 2048` chars | Distinct `upi://` `<a>` / `<form action>` URIs (query secrets redacted where non-UPI) |
| `qr_observations` | `QRScanEvidenceV2` | Required object | Explicit lifecycle & bounded payloads (never base64 image data) |
| `redirect_count` | `int \| None` | `0..50` or `null` | **Default `null`** unless genuinely measured |
| `redirect_state` | `EvidenceState` | Default `"unavailable"` | Must be `"unavailable"` whenever `redirect_count` is `null` |
| `client_advisory_verdict` | `str \| None` | `<= 32` chars | Informational only; ignored for Policy Guard authority |
| `client_advisory_score` | `float \| None` | `0.0..100.0`, finite | Informational only; ignored for Policy Guard authority |

#### Form Item (`BrowserExtensionFormSignalV2`, `extra="forbid"`)
- `sanitized_action_url: str | None` (`<= 2048` chars; query secret values stripped)
- `normalized_action_hostname: str | None` (`<= 255` chars; informational, backend recomputes cross-origin)
- `method: Literal["GET", "POST", "UNKNOWN"]`
- `input_count: int` (`0..500`)
- `has_password: bool`
- `has_pin_otp: bool` (mapped from `"pin-otp"`, `"pin"`, `"otp"`)
- `has_credit_card: bool` (mapped from `"credit-card"`)
- `has_upi: bool`
- `sensitive_field_kinds: tuple[str, ...]` (`<= 16` items, each `<= 32` chars)

**Server-Side Authority Rule:** Backend calculates `cross_origin` itself from `url` vs `sanitized_action_url` (or `external_form_actions`) using `normalize_hostname()`. Client-supplied cross-origin indicators are advisory only.

#### Standalone Inputs (`StandaloneSensitiveInputsV2`, `extra="forbid"`)
- `state: EvidenceState` (`"observed" | "unavailable"`)
- `has_password_input: bool`
- `has_pin_otp_input: bool`
- `has_credit_card_input: bool`
- `has_upi_input: bool`
- `password_count: int` (`0..200`)
- `pin_otp_count: int` (`0..200`)
- `credit_card_count: int` (`0..200`)
- `upi_input_count: int` (`0..200`)

#### QR / UPI Evidence (`QRScanEvidenceV2` & `BrowserExtensionQrSignalV2`, `extra="forbid"`)
- `QRScanEvidenceV2`:
  - `qr_state: Literal["not_found", "pending", "decoded", "unavailable"]`
  - `candidate_count: int` (`0..50`)
  - `payloads: tuple[BrowserExtensionQrSignalV2, ...]` (`<= 8` items)
- `BrowserExtensionQrSignalV2`:
  - `raw_payload: str` (`1..2048` chars; raw decoded QR string — never base64 image data)
  - `is_url: bool`
  - `scheme: str` (`<= 32` chars)
  - `decoded_url: str | None` (`<= 2048` chars; secret query params redacted for `http`/`https`)
  - `is_upi: bool`
  - *(Removed from authoritative contract: client `payee_domain_match` MUST NOT be sent as authoritative; backend parses `upi://pay?...` `pa` & `am` and computes `payee_domain_match` server-side.)*

---

## 3. Privacy & Sanitization Rules (Mandatory)

1. **Extension pre-transmission scrubbing:**
   - NEVER transmit `<input>` `.value` contents, passwords, PINs, OTPs, CVVs, card numbers, cookies, `Authorization` headers, or `chrome.storage.session` bearer tokens.
   - Redact secret query parameters (`token`, `auth`, `key`, `api_key`, `apikey`, `secret`, `password`, `otp`, `pin`, `session`) and fragments from `url`, `source_url`, `sanitized_action_url`, `external_form_actions`, and `decoded_url` (preserving UPI `pa`, `pn`, `am`, `cu` in `upi://pay` URIs for backend fraud scoring while omitting unnecessary PII notes).
   - NEVER transmit raw base64 QR image blobs (`data:image/...`).
   - NEVER transmit full-page HTML or inline `<script>` contents.
2. **Backend sanitization & persistence:**
   - `InputSanitizationService` runs fail-closed before ML/LLM/Policy Guard.
   - Text/structural HTML passed to ML or LLM is bounded and scrubbed of hidden CSS/Unicode prompt-injection vectors and PII; raw prompts, secrets, and sanitizer HMAC seals are never logged or persisted in API responses or `AuditLog`.

---

## 4. Exact 18-Feature ML v3 Mapping (`FEATURE_CONTRACT.md` Order `0..17`)

Model requires `18` finite `float64` features in exact `ml_engine/models/feature_names.json` order, invoked with `use_whois=False`.

| Idx | Feature Name | V2 Evidence Source | Evidence State | Transformation / Backend Adapter Rule | Reconstruction Status | Behavior When Unavailable / Truncated |
|---:|---|---|---|---|---|---|
| `0` | `url_length` | `browser_payload.url` | `observed` | Normalized/trimmed `url` -> `extract_features(url=...)` | Faithful (`observed`) | Rejects request if `url` missing (`422`) |
| `1` | `domain_length` | `browser_payload.url` | `observed` | `extract_features(url=...)` (IDNA/strip `www.`) | Faithful (`observed`) | `0.0` for non-host schemes |
| `2` | `subdomain_count` | `browser_payload.url` | `observed` | `extract_features(url=...)` | Faithful (`observed`) | `0.0` for IP literals |
| `3` | `dot_count` | `browser_payload.url` | `observed` | `extract_features(url=...)` | Faithful (`observed`) | Computed deterministically from `url` |
| `4` | `hyphen_count` | `browser_payload.url` | `observed` | `extract_features(url=...)` | Faithful (`observed`) | Computed deterministically from `url` |
| `5` | `at_symbol_count` | `browser_payload.url` | `observed` | `extract_features(url=...)` | Faithful (`observed`) | Computed deterministically from `url` |
| `6` | `ip_literal` | `browser_payload.url` | `observed` | `extract_features(url=...)` | Faithful (`observed`) | `0.0` unless valid IPv4/IPv6 host |
| `7` | `suspicious_keywords_count` | `url` + `page_title` + `text_excerpt` | `observed` / `truncated` / `unavailable` | Combine normalized `page_title` + `text_excerpt` (+ sanitized structural HTML if present) into `dom_text` | Partial if `text_state="truncated"`; URL-only if `"unavailable"` | Never fabricates keywords; `text_state="unavailable"` logged in `PolicyReason` |
| `8` | `shannon_entropy` | `browser_payload.url` | `observed` | `extract_features(url=...)` | Faithful (`observed`) | `0.0` if empty |
| `9` | `levenshtein_min_distance` | `browser_payload.url` | `observed` | `extract_features(url=...)` (NFKC + homoglyph skeleton) | Faithful (`observed`) | Computed from normalized `url` |
| `10` | `whois_age_days` | Backend policy (`use_whois=False`) | `unavailable` (disabled by policy) | Always `use_whois=False` -> `0.0` in Stage 1 (`<5 ms` deterministic) | Intentionally disabled (`0.0`) | No live WHOIS network call |
| `11` | `form_count` | `observed_total_form_count`, `forms` | `observed` / `truncated` | Pass all `sanitized_action_url` entries (+ placeholders only up to `min(observed_total_form_count, 32)`? **No**: pass actual `form_actions` list without fabricating fake URLs; record truncation in policy metadata) | Faithful up to `32` forms | If `forms_state="unavailable"`, ML adapter treats form count as `0` in vector and Policy Guard blocks `ALLOW` |
| `12` | `cross_origin_form_count` | `forms[].sanitized_action_url` + `external_form_actions` vs `url` | `observed` / `truncated` | Backend builds `form_actions` from `forms[].sanitized_action_url` union `external_form_actions`; `extract_features` counts cross-origin vs `url` host | Faithful for observed actions (covers `button/input[formaction]`) | If truncated/unavailable, Policy Guard prevents `ALLOW` |
| `13` | `has_password_field` | `structural_html_excerpt` or `forms[].has_password` / `standalone_inputs.has_password_input` | `observed` / `reconstructed` | If `structural_html_excerpt` contains `<input type="password">`, extractor detects directly; else if `has_password` or `standalone_inputs.has_password_input` is `True`, backend adapter includes a canonical non-value `<input type="password" name="password">` marker in `dom_text` (`reconstructed`) | Faithful via `reconstructed` boolean -> `<input type="password">` | Never sets `True` unless observed in HTML or `has_password` flag |
| `14` | `has_upi_form` | `upi_links`, `forms[].has_upi`, `standalone_inputs.has_upi_input`, `text_excerpt` | `observed` / `reconstructed` | Backend includes `upi_links` in `form_actions` / `dom_text` + UPI marker if `has_upi`/`has_upi_input` is `True` | Faithful | `0.0` if genuinely absent |
| `15` | `qr_upi_amount` | `qr_observations.payloads[0].raw_payload` (first `is_upi=True`) | `observed` / `unavailable` | Pass `{"type": "upi", "payload": raw_payload}` to `MLInterface.predict(qr_data=...)`; backend parses `am` | Faithful (`server-parsed`) | `0.0` if `qr_state="not_found"`; `pending`/`unavailable` blocks `ALLOW` |
| `16` | `qr_upi_payee_domain_match` | `qr_observations.payloads` (`is_upi=True`) + `url` | `observed` / `unavailable` | Computed **server-side** by `feature_extraction.py` from `pa` VPA vs `url` host | Faithful (`server-parsed`) | Never uses client boolean |
| `17` | `redirect_count` | `browser_payload.redirect_count` + `redirect_state` | `unavailable` (Stage 1) / `observed` | When `redirect_count is None` (`redirect_state="unavailable"`), pass `0` to `MLInterface.predict` and record `redirect_state="unavailable"` in telemetry | `unavailable` in Stage 1 | Never fabricated client-side as observed `0` |

---

## 5. Phase A Review & Approval Gate

Before publishing `backend/docs/INTEGRATION_CONTRACT_V2.md` and authorizing Phase B:
1. **Member 2 (Extension Developer)** must return a read-only review verifying every field against Chrome MV3 DOM/QR capabilities, size limits, async QR lifecycle, and privacy invariants.
2. **Member 3 (ML Engineer)** must return a read-only review verifying exact 18-feature mapping, `reconstructed` password/UPI markers, server-side UPI parsing, `use_whois=False`, and fail-closed ML posture.
3. **Member 1 (Backend Lead)** will resolve any feedback, publish `backend/docs/INTEGRATION_CONTRACT_V2.md`, record its commit hash & SHA-256, and explicitly authorize Phase B.
