# PhishLens AI — Browser Extension (Manifest V3)

Real-time phishing defense extension featuring an obsidian Cyber-HUD popup with animated risk gauge, offline-capable QR payload scanning, critical credential-form locking with a red threat shield, and backend analyst feedback logging.

## Architecture & File Map

```text
extension/
├── manifest.json            # Chrome Manifest V3 configuration
├── config.js                # ONLY file requiring URL edits for production
├── background.js            # MV3 ES-module service worker (ML/Backend calls, QR menu, badges)
├── content.js               # Trusted-Types-safe DOM extractor, red overlay & PIN/submit locker
├── offscreen.html / .js     # Canvas rasterizer + jsQR/BarcodeDetector offline QR decoder
├── popup.html / .css / .js  # Cyber-HUD popup (risk gauge, flags, Confirm Scam / False Alarm)
├── lib/
│   ├── analyzer.js          # URL, score, verdict, flag & action contract normalizers
│   └── heuristics.js        # Deterministic local fallback scorer when ML endpoint is offline
├── vendor/                  # Vendored Apache-2.0 jsQR v1.4.0 (zero external runtime requests)
├── assets/icons/            # 16, 32, 48, 128 PNG extension icons
├── scripts/
│   └── package_extension.py # Packages clean MV3 runtime bundle into dist/
├── mocks/
│   ├── start-mocks.mjs      # Launches both local mock ML & Backend servers
│   ├── ml-server.mjs        # Mock ML server (logs POST payloads, returns risk verdicts)
│   ├── backend-server.mjs   # Mock Backend (appends feedback-log.json + serves test-pages)
│   └── feedback-log.json    # Persistent JSON array of override/confirm_scam/false_alarm clicks
├── test-pages/              # Local test fixtures (test-scam.html, test-qr.html, test-safe.html, test-suspicious.html)
├── tests/                   # Built-in node:test unit and integration suite
└── docs/STEP_LOG.md         # Engineering step log
```

## Prerequisites

- **Node.js** `v20+` (verified on `v26.12.1`; zero `npm install` needed inside `extension/`)
- **Google Chrome** or **Microsoft Edge** (Chromium Manifest V3)

## Quick Start (Local Development & Verification)

### 1. Start the Local Mock Servers

From the repository root (`PhishLens-AI`) in PowerShell:

```powershell
node extension/mocks/start-mocks.mjs
```

This starts:
- **Mock ML Inference Server**: `http://127.0.0.1:8001/predict` (logs every incoming `POST` payload to console)
- **Mock Backend & Test Fixture Server**: `http://127.0.0.1:8000/api/feedback` (appends every feedback click to [feedback-log.json](mocks/feedback-log.json) and serves the test suite at `http://127.0.0.1:8000/`)

### 2. Load the Extension in Chrome (Manifest V3)

1. Open `chrome://extensions` in Chrome.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the `PhishLens-AI/extension` directory.
4. Verify **0 Errors** appear on the PhishLens AI card.
   *(Optional: open extension Details and enable **Allow access to file URLs** only if opening `test-scam.html` via `file:///` instead of `http://127.0.0.1:8000/test-scam.html`.)*

### 3. Verify All Scenarios

1. **Critical Scam & Form Lock (`test-scam.html`)**:
   - Navigate to `http://127.0.0.1:8000/test-scam.html`.
   - Observe the full-screen red PhishLens shield overlay and disabled password/PIN/submit controls.
   - Confirm the **"Override & Unlock"** button stays disabled until the acknowledgment checkbox is checked.
   - Check the box and click **"Override & Unlock"** → form controls re-enable, `user_action: "override"` is appended to [feedback-log.json](mocks/feedback-log.json), and a floating **Re-Lock** pill lets you re-arm the shield anytime.
2. **Suspicious Non-Blocking Caution (`test-suspicious.html`)**:
   - Navigate to `http://127.0.0.1:8000/test-suspicious.html` (scores `40–74`).
   - Observe the compact, dismissible top-right amber caution banner without locking form inputs.
3. **Popup Gauge, Telemetry & Feedback Buttons**:
   - Click the PhishLens AI toolbar icon on `test-scam.html`, `test-suspicious.html`, `test-safe.html`, `https://www.google.com`, and `https://github.com`.
   - Inspect the live 220° segmented SVG risk gauge, 3-cell telemetry strip (`ORIGIN` / `FORMS` / `PAGE QRS`), and signal flags.
   - Click **"Confirm Scam"** (`user_action: "confirm_scam"`) or **"False Alarm"** (`user_action: "false_alarm"`) and watch [feedback-log.json](mocks/feedback-log.json) grow with each click.
4. **QR Code Scanner (Right-Click + Popup QR Lens Tab + Auto Page Sweep)**:
   - Navigate to `http://127.0.0.1:8000/test-qr.html` (includes phishing URL, safe URL, plain-text, and `upi://pay` lure QR codes).
   - **Right-click** any QR image → choose **Scan QR with PhishLens** → an alert displays the decoded payload (plus ML threat verdict for URLs, UPI payee/amount summaries for `upi://pay`, and danger warnings for `javascript:` / `data:text/html` / USSD `tel:` schemes).
   - Or open the popup and switch to the **QR Scanner** tab to **drop, browse, or paste (`Ctrl+V`)** any QR image, or automatically sweep all embedded QR images/canvases on the active page.
5. **Clean Sites & Console Hygiene**:
   - Open DevTools Console on `https://www.google.com` and `https://github.com`: zero extension DOM mutations and zero CSP/Trusted-Types console errors appear.

## Switching to Production URLs

Only [config.js](config.js) needs URL changes for production deployment:

```js
ML_API_URL: "https://your-ml-domain.example/predict",
BACKEND_API_URL: "https://your-backend-domain.example/api/feedback",
```

No other extension source files contain hardcoded API URLs.

## Running Automated Tests

```powershell
node --test extension/tests/*.test.mjs
```

## Building & Validating a Release Bundle

Package only the MV3 runtime files (excluding `.checkpoints/`, `mocks/`, `tests/`, `test-pages/`, and `docs/`) into `extension/dist/phishlens-ai-extension-v1.0.0.zip`:

```powershell
python extension/scripts/package_extension.py
```
