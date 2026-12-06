# PhishLens AI — Browser Extension (Manifest V3)

Preproduction security-focused Chrome Manifest V3 browser extension featuring URL/DOM/form extraction, an obsidian Cyber-HUD popup with active protection toggle, offline bundled QR scanner (`captureVisibleTab` screen scan, upload/paste, page sweep, and right-click alert), and an isolated Shadow DOM Warning & Defense Interface (`warning.js`).

## Architecture & Directory Map

```text
extension/
├── manifest.json            # Manifest V3 (activeTab, scripting, storage, tabs, contextMenus, offscreen; strict CSP)
├── config.js                # ONLY extension file requiring URL edits for production
├── background.js            # MV3 ES-module service worker: message broker, analyzeThreat(payload), captureVisibleTab, session state
├── warning.js               # Dedicated Shadow DOM Warning & Defense Interface (HIGH interstitial, MEDIUM banner, Re-Lock)
├── content.js               # URL/query/DOM/form extraction, hidden iframe/obfuscated script/mismatched link inspection, debounced MutationObserver
├── offscreen.html / .js     # Multi-pass offline QR canvas decoder (bundled jsQR + BarcodeDetector fallback)
├── popup.html / .css / .js  # Dark Cyber-HUD: protection toggle, LOW/MEDIUM/HIGH gauge, collapsible DOM flags & forms, Scan QR tab
├── lib/
│   ├── analyzer.js          # URL lexical features, UPI QR parser, dangerous URI classifier, LOW/MEDIUM/HIGH normalizers
│   └── heuristics.js        # Deterministic phishing signal scoring engine & offline fail-safe fallback
├── utils/
│   └── qr-scanner.js        # QR payload alert formatting & pre-navigation URL inspection helpers
├── vendor/                  # Bundled Apache-2.0 jsQR v1.4.0 (zero CDN / remote script calls)
├── assets/icons/            # 16, 32, 48, 128 PNG extension icons
├── scripts/
│   └── package_extension.py # Builds clean MV3 runtime release ZIP + .sha256 inside dist/
├── mocks/
│   ├── start-mocks.mjs      # Launches local Mock ML & Mock Backend servers
│   ├── ml-server.mjs        # Mock ML server (logs POST payloads, returns risk verdicts)
│   ├── backend-server.mjs   # Mock Backend (appends feedback-log.json + serves test-pages)
│   └── feedback-log.json    # Persistent JSON array of override / confirm_scam / false_alarm clicks
├── test-pages/              # Local test fixtures (test-phishing.html, test-scam.html, test-qr.html, test-safe.html, test-suspicious.html)
├── tests/                   # Built-in node:test unit and integration suite
└── docs/STEP_LOG.md         # Chronological engineering step log
```

## Message-Passing Architecture

- **`content.js` → `background.js` (`PHISHLENS_ANALYZE_PAGE`)**: Sends extracted URL, `query_params`, `forms_extracted` (`action`, `method`, sensitive fields), `dom_signals` (`hidden_iframes`, `obfuscated_script_count`, `mismatched_links`), and QR candidates on page load and on debounced dynamic DOM additions.
- **`background.js` → `content.js` (`PHISHLENS_APPLY_ASSESSMENT`)**: Runs `analyzeThreat(payload)` (via `CONFIG.ML_API_URL` with local heuristic fallback) and pushes the normalized `LOW` / `MEDIUM` / `HIGH` verdict to `warning.js` / `content.js`.
- **`warning.js` → `background.js`**: `"Go Back to Safety"` navigates back or triggers `PHISHLENS_CLOSE_UNSAFE_TAB`; checkbox-gated `"Proceed Anyway (Unsafe)"` logs the tab bypass in `chrome.storage.session` and sends `user_action: "override"` to `CONFIG.BACKEND_API_URL`.
- **`popup.js` ↔ `background.js`**: Queries `PHISHLENS_GET_POPUP_STATE`, toggles protection via `PHISHLENS_SET_PROTECTION`, captures visible tab screenshots via `PHISHLENS_CAPTURE_VISIBLE_TAB_QR`, decodes uploaded/pasted QRs via `PHISHLENS_SCAN_QR_DATA_URL`, sweeps page images via `PHISHLENS_SCAN_PAGE_QRS`, and records analyst feedback (`confirm_scam` / `false_alarm`).

## Prerequisites

- **Node.js** `v20+` (verified on `v26.12.1`; zero `npm install` needed inside `extension/`)
- **Google Chrome** or **Microsoft Edge** (Chromium `116+`)

## Quick Start & Testing

### 1. Start Local Mock Servers

From the repository root (`PhishLens-AI`) in PowerShell:

```powershell
node extension/mocks/start-mocks.mjs
```

This starts:
- **Mock ML Server**: `http://127.0.0.1:8001/predict` (prints incoming `POST` payloads)
- **Mock Backend & Test Fixture Server**: `http://127.0.0.1:8000/api/feedback` (records feedback to [feedback-log.json](mocks/feedback-log.json) and serves all local test pages at `http://127.0.0.1:8000/`)

### 2. Load Unpacked in Chrome

1. Open `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select `PhishLens-AI/extension`.
3. Confirm **0 Errors** appear on the PhishLens AI card.

### 3. Verify Every Feature

1. **Full Extraction & Warning Interstitial (`test-phishing.html`)**:
   - Visit `http://127.0.0.1:8000/test-phishing.html`.
   - Observe the full-screen Shadow DOM **Warning & Defense Interface** (`HIGH` risk), disabled password/credit-card/submit controls, and **Go Back to Safety** vs. checkbox-gated **Proceed Anyway (Unsafe)** (`chrome.storage.session` bypass + `user_action: "override"`).
   - Open the popup to expand **DOM & URL Signal Flags** (hidden iframe, obfuscated script, mismatched link) and **Extracted Forms** (`POST`, cross-origin action, `email`, `password`, `credit-card`, `tel`).
2. **Legacy Scam Fixture (`test-scam.html`) & Caution Banner (`test-suspicious.html`)**:
   - Visit `http://127.0.0.1:8000/test-scam.html` (`HIGH` shield) and `http://127.0.0.1:8000/test-suspicious.html` (non-blocking top-right `MEDIUM` Shadow DOM caution banner).
3. **Protection Toggle & Feedback Buttons**:
   - Flip the header **ON/OFF** switch in the popup to pause/resume active protection on the current tab.
   - Click **Confirm Scam** (`confirm_scam`) or **False Alarm** (`false_alarm`) and verify [feedback-log.json](mocks/feedback-log.json) appends each entry.
4. **QR Code Scanner (`Scan QR` Tab + Right-Click + Screen Capture)**:
   - Visit `http://127.0.0.1:8000/test-qr.html` or `http://127.0.0.1:8000/test-phishing.html`.
   - Open the popup **Scan QR** tab and click **Capture Visible Tab QR** (`chrome.tabs.captureVisibleTab`), **Scan Page Images**, or drag/drop/paste any QR image (`jsQR` offline decode + `analyzeThreat` check).
   - Or right-click any QR image → **Scan QR with PhishLens** → view instant alert with decoded payload and threat verdict.
5. **Clean Sites (`google.com`, `github.com`)**:
   - Zero extension DOM mutations and zero CSP/Trusted-Types console errors appear.

## Switching to Production URLs

Only [config.js](config.js) requires URL changes for production deployment:

```js
ML_API_URL: "https://your-ml-domain.example/predict",
BACKEND_API_URL: "https://your-backend-domain.example/api/feedback",
```

## Automated Tests & Release Packaging

```powershell
node --test extension/tests/*.test.mjs
python extension/scripts/package_extension.py
```
