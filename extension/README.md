# PhishLens AI — Browser Extension (Manifest V3)

Security-focused Chrome Manifest V3 browser extension integrated directly with the FastAPI **PhishLens AI Central Integration Gateway** (`/api/v1/integrations/*`), featuring URL/DOM/form extraction, a 4-tab obsidian Cyber-HUD (`Live Shield`, `Scan QR`, `Defense`, `Gateway`), offline bundled QR decoding, an isolated Shadow DOM Warning & Defense Interface (`warning.js`), and strict **fail-closed** Policy Guard verdict enforcement.

## Architecture & Directory Map

```text
extension/
├── manifest.json            # Manifest V3 (activeTab, scripting, storage, tabs, contextMenus, offscreen; strict CSP)
├── config.js                # Single source of truth for Central Gateway base URL, v1 endpoints, client ID, bounds (no secrets)
├── background.js            # MV3 ES-module service worker: session token storage (TRUSTED_CONTEXTS), analyzeThreat, feedback
├── warning.js               # Shadow DOM Warning & Defense Interface (BLOCK shield, WARN/UNVERIFIED banner, Re-Lock)
├── content.js               # URL/query/DOM/form extraction, fail-closed unverified handling, active form/clipboard locks
├── offscreen.html / .js     # Multi-pass offline QR canvas decoder (bundled jsQR + BarcodeDetector fallback)
├── popup.html / .css / .js  # 4-tab Cyber-HUD: Live Shield, Scan QR, Defense, Gateway Session Auth
├── lib/
│   ├── gateway.js           # Versioned Central Gateway v1 client, strict response validator, fail-closed mapper, redactor
│   ├── analyzer.js          # URL lexical features, UPI QR parser, BACKEND_STATES/VERDICT_LEVELS, fail-closed normalizers
│   └── heuristics.js        # Local client advisory feature helper (informational only; never overrides Policy Guard)
├── utils/
│   └── qr-scanner.js        # QR payload alert formatting & pre-navigation URL inspection helpers
├── vendor/                  # Bundled Apache-2.0 jsQR v1.4.0 (zero CDN / remote script calls)
├── assets/icons/            # 16, 32, 48, 128 PNG extension icons
├── scripts/
│   └── package_extension.py # Builds clean MV3 runtime release ZIP + .sha256 inside dist/ (never contains tokens)
├── mocks/                   # Standalone legacy local fixture servers (ports 8001/8080; not called by runtime extension)
├── test-pages/              # Local HTML test fixtures
└── tests/                   # Built-in node:test unit and gateway integration suite
```

## Central Gateway Contract & Fail-Closed Design

The extension delegates final security authority exclusively to the FastAPI backend's Policy Guard (`ALLOW`, `WARN`, `BLOCK`):

- **`POST /api/v1/integrations/scans`**: Sends versioned `IntegrationScanRequest` (`api_version: "1.0"`, `client_id`, `request_id`, `idempotency_key`, `source_channel: "browser_extension"`, `browser_payload`) with headers `X-PhishLens-Client-Id` and `Authorization: Bearer <session_token>`.
- **`GET /api/v1/integrations/scans/{scan_id}`**: Queries persisted verdict by `scan_id` with strict client ownership isolation.
- **`POST /api/v1/integrations/feedback`**: Records `override`, `confirm_scam`, or `false_alarm` feedback linked to `scan_id`.
- **`GET /api/v1/integrations/health` & `/capabilities`**: Used by the popup **Test Health** button without exposing tokens.

### Backend Verdict Mapping & Fail-Closed States

| Backend / Error Condition | `backend_state` | UI / Badge Verdict | Extension Behavior |
|---|---|---|---|
| Policy Guard `ALLOW` | `SAFE` | `safe` (`SAFE · LOW`) | Clears warning banners; badge empty (`""` or `"QR"`) |
| Policy Guard `WARN` | `WARN` | `suspicious` (`SUSPICIOUS · MEDIUM`) | Amber `?` badge + top-right Shadow DOM caution banner (locks in Strict mode) |
| Policy Guard `BLOCK` | `BLOCK` | `critical` (`DANGEROUS · HIGH`) | Red `!` badge + full-screen Shadow DOM shield + locked sensitive inputs |
| HTTP `401` / `403` / Missing Token | `AUTHENTICATION_REQUIRED` | `unverified` (`AUTH REQUIRED`) | Orange `AUTH` badge + unverified banner + popup **Setup Auth** alert (never `SAFE`) |
| Network error / Timeout / `409` / `413` / `422` / `429` / `5xx` | `UNAVAILABLE` | `unverified` (`UNAVAILABLE`) | Orange `ERR` badge + unverified warning banner; zero automatic retries (never `SAFE`) |
| Non-JSON or malformed `IntegrationScanResponse` | `INVALID_RESPONSE` | `unverified` (`INVALID RESPONSE`) | Orange `ERR` badge + unverified warning banner; rejects fabricated scores (never `SAFE`) |

## Secure Local Session Authentication (Stage A Team Integration)

No secret bearer token is ever hardcoded in source code, `manifest.json`, `config.js`, build archives, `chrome.storage.local`, URLs, logs, or UI readbacks:

1. Start the FastAPI backend on `http://127.0.0.1:8000` (see `backend/.env.example`) with integration gateway enabled:
   - `INTEGRATION_GATEWAY_ENABLED=True`
   - `INTEGRATION_REQUIRE_EXTENSION_ORIGIN=True`
   - `INTEGRATION_ALLOWED_EXTENSION_IDS=<32-char Chrome Extension ID>`
   - `INTEGRATION_BROWSER_EXTENSION_CLIENT_ID=phishlens-chrome-extension`
   - `INTEGRATION_BROWSER_EXTENSION_TOKEN=<your-ephemeral-dev-token>`
2. Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select `PhishLens-AI/extension`.
3. Open the PhishLens popup → **Gateway** tab:
   - Click **Copy ID** next to **EXTENSION ID** and add that exact 32-character `[a-p]` ID to backend `INTEGRATION_ALLOWED_EXTENSION_IDS`.
   - Confirm **GATEWAY BASE URL** (`http://127.0.0.1:8000` by default from `config.js` or `https://...` in staging/prod) and **CLIENT IDENTIFIER** (`phishlens-chrome-extension`).
   - Paste your dev token into **SESSION BEARER TOKEN (WRITE-ONLY)** and click **Save & Rescan**.
4. Token storage guarantees:
   - Stored exclusively in `chrome.storage.session` with `setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" })` plus Service Worker memory only.
   - Immediately wiped from the popup password `<input>` upon submission and never returned to popup scripts or content scripts.
   - Revoked automatically when the browser session closes or when you click **Clear Token** in the **Gateway** tab. To rotate tokens, issue a new backend token, click **Clear Token**, paste the replacement token, and click **Save & Rescan**.

## Manual Chrome Origin & Fail-Closed Verification Checklist

Automated Node and pytest suites verify schemas, fail-closed mappers, and mock transports without launching a live Chromium binary. Execute these manual checks in Google Chrome after loading unpacked:

1. **Load Unpacked Extension**: Open `chrome://extensions`, enable **Developer mode**, load `PhishLens-AI/extension`, and confirm **0 Errors**.
2. **Obtain Real Extension ID**: Open the popup **Gateway** tab (or copy the 32-character ID on `chrome://extensions`) and click **Copy ID**.
3. **Provision Local Backend Allowlist & Token**: Set `INTEGRATION_ALLOWED_EXTENSION_IDS=<copied-id>`, `INTEGRATION_BROWSER_EXTENSION_CLIENT_ID=phishlens-chrome-extension`, and `INTEGRATION_BROWSER_EXTENSION_TOKEN=<ephemeral-dev-token>` in the local backend runtime environment (never committed) and start Uvicorn on `127.0.0.1:8000`.
4. **Enter Token via Trusted Extension UI**: Click **Test Health** (verifies 4.5s health probe shows `HEALTH: OK`), paste the token into **SESSION BEARER TOKEN**, click **Save & Rescan**, and confirm the password input clears immediately and **SESSION ACTIVE** appears.
5. **Confirm Service Worker `Origin` Header**: Open `chrome://extensions` → **Inspect service worker** → **Network** tab, navigate to a normal `https://` tab, and verify `POST /api/v1/integrations/scans` includes `Origin: chrome-extension://<copied-id>`, `X-PhishLens-Client-Id: phishlens-chrome-extension`, and `Authorization: Bearer ...` (without logging tokens to Console).
6. **Perform Real Local Backend Scan**: Confirm **Live Shield** displays `SCAN #<id>` in the **Gateway** tab and updates the gauge/verdict strictly from the Policy Guard decision (`ALLOW` / `WARN` / `BLOCK`) with up to 25s scan request allowance.
7. **Submit Feedback**: Click **Confirm Scam** or **False Alarm** on the popup and verify `POST /api/v1/integrations/feedback` returns HTTP `201` with `scan_id` linked.
8. **Test Missing / Invalid Credentials**:
   - Click **Clear Token** → verify active tab shows `AUTH REQUIRED` / `AUTH` badge (`unverified`, score `--`, never `SAFE` or `0`).
   - Enter an invalid token → verify HTTP `401` fails closed to `AUTHENTICATION_REQUIRED` / `AUTH` badge.
   - Remove the Extension ID from backend `INTEGRATION_ALLOWED_EXTENSION_IDS` → verify HTTP `403` fails closed to `AUTH` / `AUTHENTICATION_REQUIRED`.
9. **Stop Backend & Verify `UNAVAILABLE`**: Stop the FastAPI server and click **Rescan** → verify the popup shows `UNAVAILABLE` / `--` and the page banner shows `PHISHLENS UNVERIFIED · BACKEND UNAVAILABLE` (never falling back to `SAFE` or `0/100`).

## Prerequisites & Automated Verification

- **Node.js** `v20+` (zero external `npm install` needed inside `extension/`)
- **Google Chrome** or **Microsoft Edge** (Chromium `116+`)

```bash
# Run extension unit & gateway integration tests
node --test extension/tests/config-and-manifest.test.mjs extension/tests/heuristics-and-analyzer.test.mjs extension/tests/qr-and-dom.test.mjs extension/tests/gateway-integration.test.mjs

# Build clean MV3 release package (contains zero tokens)
python3 extension/scripts/package_extension.py
```

<!-- What we have coded so far: Updated extension README.md with Central Gateway architecture, fail-closed states, Stage A write-only session authentication, token rotation/revocation, and manual Chrome Origin verification steps. -->
