# Engineering Step Log — PhishLens-AI Extension

## Step 01 — Baseline Recon, Snapshot Checkpoint, QR Vendor & Icons
- **Status**: `done`
- **Timestamp (UTC)**: `2026-12-05T14:23:30Z`
- **Checkpoint ID**: `ckpt-001` (pre-edit baseline)
- **Goal**: Establish repo ground truth, verify runtimes, set up snapshot-mode checkpointing scoped strictly inside `extension/`, vendor Apache-2.0 `jsQR` v1.4.0 for offline QR decoding, and generate crisp MV3 icon PNGs.
- **Files Read / Modified**:
  - Read: `README.md`, `extension/README.md`, `backend/greetings.txt`
  - Created: `extension/vendor/jsQR.js`, `extension/vendor/jsQR-LICENSE.txt`, `extension/assets/icons/icon16.png`, `extension/assets/icons/icon32.png`, `extension/assets/icons/icon48.png`, `extension/assets/icons/icon128.png`, `extension/docs/STEP_LOG.md`
- **Decisions & Trade-offs**:
  - Chose `checkpoint.py --root extension --mode snapshot` so no nested `.git/` repo or root `.checkpoints/` touches parent folders.
  - Chose vendored single-file `jsQR` v1.4.0 (`Apache-2.0`) paired with native `BarcodeDetector` fallback over relying solely on `BarcodeDetector`.
- **Verification**:
  - Command: `repo_recon.py --root . --json`, `test_discover.py --root . --json`, `gen_icons.py`
  - Result: Node `v26.12.1`, npm `11.20.0`, Python `3.15.2` verified; 4 PNG icons generated; `ckpt-001` recorded in `extension/.checkpoints/`.

## Step 02 — Manifest V3, Single-Source `config.js` & Shared Analyzers
- **Status**: `done`
- **Timestamp (UTC)**: `2026-12-05T14:25:00Z`
- **Checkpoint ID**: pending final phase checkpoint (`ckpt-002`)
- **Goal**: Author strict Manifest V3 configuration, single-source `config.js`, and deterministic URL/score/flag/heuristic modules.
- **Files Read / Modified**:
  - Created: `extension/manifest.json`, `extension/config.js`, `extension/lib/analyzer.js`, `extension/lib/heuristics.js`
- **Decisions & Trade-offs**:
  - Isolated all API URLs exclusively inside `config.js` (`ML_API_URL`, `BACKEND_API_URL`) with `<all_urls>` host permissions in `manifest.json` so only `config.js` requires edits for production.
  - Added allowlist safety for clean sites (`google.com`, `github.com`, etc.) and deterministic offline fallback scoring in `lib/heuristics.js`.
- **Verification**:
  - Covered by `extension/tests/config-and-manifest.test.mjs` and `extension/tests/heuristics-and-analyzer.test.mjs`.

## Step 03 — Service Worker, Offscreen QR Scanner & Content Shield
- **Status**: `done`
- **Timestamp (UTC)**: `2026-12-05T14:32:00Z`
- **Checkpoint ID**: pending final phase checkpoint (`ckpt-002`)
- **Goal**: Implement MV3 service worker, right-click QR scanning via `offscreen.html`, and Trusted-Types-safe critical red overlay with submit/PIN locking and checkbox-gated Override & Unlock.
- **Files Read / Modified**:
  - Created: `extension/background.js`, `extension/offscreen.html`, `extension/offscreen.js`, `extension/content.js`
- **Decisions & Trade-offs**:
  - Routed all HTTP calls through `background.js` so `content.js` never triggers page CSP errors on `github.com` or `google.com`.
  - Built all Shadow DOM elements with `document.createElement` + `textContent` (zero `innerHTML`) for Trusted Types compliance on `google.com`, and guarded `MutationObserver` + duplicate `mountCriticalOverlay` against re-entrancy or resetting checkbox state.
- **Verification**:
  - Verified live in headless Chromium (`msedge.exe --headless=new --load-extension=extension`) via CDP: `test-scam.html` locked `bank-pin`, `account-password`, and `submit-btn`, required checkbox for Override & Unlock, unlocked cleanly, recorded `override` in feedback log, produced 0 console errors on `google.com` and `github.com`, and decoded `qr-phish.png` in offscreen document.

## Step 04 — Cyber-HUD Popup, Mock Servers & Test Fixtures
- **Status**: `done`
- **Timestamp (UTC)**: `2026-12-05T14:33:00Z`
- **Checkpoint ID**: pending final phase checkpoint (`ckpt-002`)
- **Goal**: Build animated Cyber-HUD popup (`safe`/`suspicious`/`critical` gauge, flags, Confirm Scam & False Alarm buttons), Mock ML Server, Mock Backend Server (`feedback-log.json`), and test pages (`test-scam.html`, `test-qr.html`, `test-suspicious.html`, `test-safe.html`).
- **Files Read / Modified**:
  - Created: `extension/popup.html`, `extension/popup.css`, `extension/popup.js`, `extension/mocks/ml-server.mjs`, `extension/mocks/backend-server.mjs`, `extension/mocks/start-mocks.mjs`, `extension/mocks/feedback-log.json`, `extension/test-pages/index.html`, `extension/test-pages/test-scam.html`, `extension/test-pages/test-suspicious.html`, `extension/test-pages/test-safe.html`, `extension/test-pages/test-qr.html`, `extension/test-pages/qr-phish.png`, `extension/test-pages/qr-safe.png`, `extension/test-pages/qr-text.png`
- **Decisions & Trade-offs**:
  - Serialized feedback writes in `backend-server.mjs` with temp-file + atomic rename so concurrent clicks never drop or corrupt `feedback-log.json`.
  - Generated real scannable PNG QR codes into `test-pages/` and supported optional `?tabId=` in `popup.js` for deterministic headless E2E inspection without altering normal toolbar popup behavior.
- **Verification**:
  - Live Chromium E2E confirmed popup `CRITICAL (100)` telemetry, 4 flags, `"ML ONLINE"`, `"Confirm Scam"` (`confirm_scam`), and `"False Alarm"` (`false_alarm`) end-to-end.

## Step 05 — Automated Tests, Documentation & Verified Final Checkpoint
- **Status**: `done`
- **Timestamp (UTC)**: `2026-12-05T14:33:30Z`
- **Checkpoint ID**: `ckpt-002`
- **Goal**: Run full syntax checks, automated `node:test` unit/integration suite, boundary check, documentation update, and save post-verification snapshot checkpoint.
- **Files Read / Modified**:
  - Created: `extension/tests/config-and-manifest.test.mjs`, `extension/tests/heuristics-and-analyzer.test.mjs`, `extension/tests/mock-servers.test.mjs`, `extension/tests/qr-and-dom.test.mjs`
  - Modified: `extension/README.md`, `extension/docs/STEP_LOG.md`
- **Verification**:
  - Command: `node --check` across all `.js`/`.mjs` files, `node --test extension/tests/*.test.mjs`, and Chromium CDP E2E run.
  - Result: 14/14 Node tests passed; 0 Service Worker or clean-site console errors observed; verified snapshot `ckpt-002` saved inside `extension/.checkpoints/`.
- **Next Step / Open Risks**:
  - Next: When `backend/` and `ml_engine/` production services deploy, update `ML_API_URL` and `BACKEND_API_URL` inside `extension/config.js`.

## Step 06 — Upgraded Cyber-HUD, Interactive QR Lens Scanner & Re-Lock Shield
- **Status**: `done`
- **Timestamp (UTC)**: `2026-12-05T15:03:30Z`
- **Checkpoint ID**: `ckpt-003`
- **Goal**: Upgrade visual polish across Popup and red overlay, add built-in QR Scanner tab (drag-and-drop, file picker, `Ctrl+V` paste, automatic embedded page QR detection/sweep), and guard against small-viewport overlay clipping or concurrent canvas races.
- **Files Read / Modified**:
  - Modified: `extension/lib/analyzer.js`, `extension/lib/heuristics.js`, `extension/offscreen.js`, `extension/background.js`, `extension/content.js`, `extension/popup.html`, `extension/popup.css`, `extension/popup.js`, `extension/tests/heuristics-and-analyzer.test.mjs`, `extension/tests/qr-and-dom.test.mjs`, `extension/README.md`, `extension/docs/STEP_LOG.md`
- **Decisions & Trade-offs**:
  - Serialized offscreen QR decode calls in `background.js` and created per-decode canvases in `offscreen.js` to eliminate concurrent pixel-overwrite races during multi-QR page sweeps.
  - Raised `critical_phish_signature` score weight to `78` so URL-only QR scans pointing to critical phishing URLs score `critical` immediately, while capping embedded-QR auto-elevation on gallery pages at `suspicious` (`68`) so right-clicking QR images remains unobstructed.
  - Added `max-height: calc(100vh - 32px); overflow-y: auto` on the red overlay card plus a **Re-Lock** button on the post-override pill.
- **Verification**:
  - Command: `node --test extension/tests/*.test.mjs` and live Chromium MV3 CDP E2E run
  - Result: 15/15 Node tests passed; live Chromium MV3 verified `test-safe.html`, `test-scam.html` (lock, checkbox gate, Override & Unlock + Re-Lock pill), `0` console errors on `google.com` and `github.com`, popup `CRITICAL (100)` + `Confirm Scam` / `False Alarm`, `test-qr.html` 3-QR sweep, and offscreen QR decode (`0` Service Worker exceptions).
- **Next Step / Open Risks**:
  - Next: Restart any previously running `node extension/mocks/start-mocks.mjs` session and reload unpacked `extension/` in `chrome://extensions` to load the upgraded bundle.

## Step 07 — Full 6-Pillar Audit, ML/UPI Alignment, Release Packaging & Final Verification
- **Status**: `done`
- **Timestamp (UTC)**: `2026-12-06T12:06:00Z`
- **Checkpoint ID**: `ckpt-005`
- **Goal**: Audit and complete all 6 extension pillars (`Manifest V3`, `Background/content scripts`, `Popup UI`, `URL/DOM/form extraction`, `QR scanner`, `Warning and defence interface`), align URL/DOM/UPI extraction with `ml_engine/` contracts, package & validate `dist/` release artifact, and verify end-to-end.
- **Files Read / Modified**:
  - Read: `ml_engine/AGENTS.md`, `ml_engine/scripts/feature_extraction.py`, `ml_engine/models/feature_names.json`, `extension/scripts/package_extension.py`
  - Modified: `extension/lib/analyzer.js`, `extension/lib/heuristics.js`, `extension/background.js`, `extension/content.js`, `extension/popup.js`, `extension/test-pages/test-qr.html`, `extension/scripts/package_extension.py`, `extension/tests/config-and-manifest.test.mjs`, `extension/tests/heuristics-and-analyzer.test.mjs`, `extension/tests/qr-and-dom.test.mjs`, `extension/README.md`, `extension/docs/STEP_LOG.md`
  - Created: `extension/test-pages/qr-upi.png`, refreshed `extension/dist/phishlens-ai-extension-v1.0.0.zip` + `.sha256`
- **Decisions & Trade-offs**:
  - Aligned `extractUrlFeatures`, `parseUpiPayload`, `has_upi_form`, `cross_origin_form_count`, `has_password_field`, and `SUSPICIOUS_KEYWORDS` with `ml_engine/scripts/feature_extraction.py`.
  - Fixed substring matching in `UPI_LURE_RE` (avoiding `\b` misses on concatenated scam handles like `kycrefund@fakebank`) and ensured `removeOverridePill()` clears stale SPA override pills on route changes.
  - Updated `package_extension.py` to emit atomic `.sha256` sidecars alongside the 17-file MV3 runtime ZIP.
- **Verification**:
  - Command: `py_audit.py extension/scripts --fail-on high`, `node --check`, `node --test extension/tests/*.test.mjs`, `package_extension.py`, `validate_artifact.py --source-root extension --fail-on-stale --json`, and live headless Chromium CDP E2E.
  - Result: `0` Python audit findings; `20/20` Node tests passed; release ZIP validated (`120243` bytes, stale=`false`, `0` errors); Chromium MV3 verified `test-safe.html`, `test-suspicious.html` (amber banner), `test-scam.html` (red overlay + PIN/pwd/submit lock + checkbox Override + Re-Lock), `0` console errors on `google.com`/`github.com`, Popup `CRITICAL (100)` + `Confirm Scam`/`False Alarm`, and `test-qr.html` 4-QR sweep (`test-scam.html` critical, `github.com` safe, text, and `upi://pay` lure critical).
- **Next Step / Open Risks**:
  - Next: When `backend/` production API is deployed, update only `ML_API_URL` and `BACKEND_API_URL` in `extension/config.js`.

## Step 08 — Full Preproduction Architecture Upgrade (6 Pillars, `warning.js`, `Scan QR`, `test-phishing.html`)
- **Status**: `done`
- **Timestamp (UTC)**: `2026-12-06T12:47:00Z`
- **Checkpoint ID**: `ckpt-007` (pre-edit baseline) -> final verified snapshot after packaging
- **Goal**: Deliver the full upgraded 6-module Manifest V3 preproduction prototype: `manifest.json` (`tabs` + strict CSP), `background.js` (`analyzeThreat`, `chrome.tabs.captureVisibleTab`, `chrome.storage.session` risk/bypass state, active protection toggle), `content.js` (URL/query params, hidden iframes, obfuscated scripts, mismatched links, `<form>` extraction, debounced `MutationObserver`), `utils/qr-scanner.js` + `offscreen.js` (tiled quadrant QR decoding for visible-tab screen captures), `popup.*` (`Safe · LOW` / `Suspicious · MEDIUM` / `Dangerous · HIGH` gauge, protection toggle, collapsible Flags & Extracted Forms accordions, `Scan QR` tab), dedicated `warning.js` Shadow DOM Warning & Defense Interface (`Go Back to Safety` & `Proceed Anyway (Unsafe)`), `test-phishing.html`, and `README.md`.
- **Files Read / Modified**:
  - Created: `extension/warning.js`, `extension/utils/qr-scanner.js`, `extension/test-pages/test-phishing.html`
  - Modified: `extension/manifest.json`, `extension/background.js`, `extension/content.js`, `extension/offscreen.js`, `extension/lib/analyzer.js`, `extension/lib/heuristics.js`, `extension/popup.html`, `extension/popup.css`, `extension/popup.js`, `extension/scripts/package_extension.py`, `extension/test-pages/index.html`, `extension/tests/config-and-manifest.test.mjs`, `extension/tests/heuristics-and-analyzer.test.mjs`, `extension/tests/qr-and-dom.test.mjs`, `extension/README.md`, `extension/docs/STEP_LOG.md`
- **Decisions & Trade-offs**:
  - Extracted the Shadow DOM defense interface into dedicated [warning.js](file:///c:/Users/User/PycharmProjects/PhishLens-AI/extension/warning.js) loaded ahead of `content.js` via MV3 `content_scripts`, keeping DOM injection and defense UI cleanly separated while avoiding `innerHTML` for Trusted Types compatibility.
  - Added Pass 4 tiled quadrant + center cropping (`decodeQrTiles`) and `MAX_CANVAS_EDGE = 2400` in [offscreen.js](file:///c:/Users/User/PycharmProjects/PhishLens-AI/extension/offscreen.js) so full-viewport dark-mode screenshots from `chrome.tabs.captureVisibleTab` reliably decode embedded small QR codes locally via `vendor/jsQR.js`.
  - Kept [config.js](file:///c:/Users/User/PycharmProjects/PhishLens-AI/extension/config.js) as the single source of API URL configuration (`ML_API_URL`, `BACKEND_API_URL`) and added `PHISHLENS_SET_PROTECTION` in `chrome.storage.local`.
- **Verification**:
  - Live headless Chromium MV3 E2E (`e2e_chrome_verify.mjs`): exited `0` — verified `test-safe.html` (no shield), `test-suspicious.html` (amber banner), `test-phishing.html` (red Shield overlay + password/card/submit lock, Popup `DANGEROUS · HIGH`, `ML ONLINE`, `1 FORM`, Destination Mismatch + Hidden Iframe reasons, Protection Toggle OFF/ON), `test-scam.html` (`CRITICAL` lock, checkbox Override -> `Re-Lock` pill, Popup `Confirm Scam` & `False Alarm`), `google.com` & `github.com` (`0` console errors), `test-qr.html` (`4` swept QRs + `Capture Visible Tab QR` decoded `http://127.0.0.1:8000/test-scam.html`), `0` SW exceptions, and `[ 'override', 'confirm_scam', 'false_alarm' ]` recorded in mock feedback log.
  - Followed by static audit (`py_audit.py`), `node --check`, `node --test`, `package_extension.py`, and `validate_artifact.py` after final doc edits.
- **Next Step / Open Risks**:
  - None open inside `extension/`. Production rollout requires updating only `ML_API_URL` and `BACKEND_API_URL` in `extension/config.js`.

## Step 07 — Full 6-Pillar Audit, Security Hardening, Packaging & Live E2E Verification
- **Status**: `done`
- **Timestamp (UTC)**: `2026-12-06T12:04:00Z`
- **Checkpoint ID**: `ckpt-004` (pre-edit baseline) → `ckpt-005` (post-verification)
- **Goal**: Apply full engineering skills (`repository-recon`, `sprint-controller`, `thorough-file-debugging`, `root-cause-debugger`, `security-audit`, `regression-testing`, `proper-documentation`, `release-validator`, `checkpoint-system`, `checkpoint-manager`) across all 6 extension pillars: Manifest V3, Background/Content scripts, Popup UI, URL/DOM/Form extraction, QR scanner, and Warning & Defense interface.
- **Files Read / Modified**:
  - Read: `extension/manifest.json`, `extension/config.js`, `extension/background.js`, `extension/content.js`, `extension/offscreen.html`, `extension/offscreen.js`, `extension/popup.html`, `extension/popup.css`, `extension/popup.js`, `extension/lib/analyzer.js`, `extension/lib/heuristics.js`, `extension/mocks/*.mjs`, `extension/tests/*.test.mjs`, `extension/test-pages/test-qr.html`
  - Modified: `extension/manifest.json`, `extension/lib/analyzer.js`, `extension/lib/heuristics.js`, `extension/background.js`, `extension/offscreen.js`, `extension/content.js`, `extension/popup.js`, `extension/popup.css`, `extension/README.md`, `extension/tests/config-and-manifest.test.mjs`, `extension/tests/heuristics-and-analyzer.test.mjs`, `extension/tests/qr-and-dom.test.mjs`, `extension/docs/STEP_LOG.md`
  - Created: `extension/scripts/package_extension.py`, `extension/dist/phishlens-ai-extension-v1.0.0.zip`, `extension/dist/phishlens-ai-extension-v1.0.0.zip.sha256`
- **Decisions & Trade-offs**:
  - Fixed `content.js` `.card` CSS (`overflow: hidden` was overriding `overflow-y: auto`), normalized camelCase/snake_case field names (`bank_pin`, `userPin`, `one-time-code`), extracted `formaction` and cross-origin `iframe` signals, added non-blocking Trusted-Types-safe amber warning banner on `suspicious` pages, and kept `safe` pages at zero DOM footprint.
  - Enforced `sender.id === chrome.runtime.id` and extension-origin trust checks (`sender.origin === extensionOrigin`) in `background.js`, bound tab-sent scan/override URLs to `sender.tab.url`, restricted QR uploads/fetches to `image/*` MIME types, added a 10s timeout + contrast pass in `offscreen.js`, and fell back to cached `assessment.url` when `chrome.tabs.get(tabId)` omits `.url` without `tabs` permission.
  - Classified dangerous non-HTTP QR URI schemes (`javascript:`, `vbscript:`, `data:text/html`, `intent:`, `file:`, USSD `tel:`, `upi://`) in `lib/analyzer.js` and `popup.js`.
  - Built clean MV3 `.zip` packager (`scripts/package_extension.py`) excluding dev-only folders (`.checkpoints/`, `mocks/`, `tests/`, `test-pages/`, `docs/`, `scripts/`).
- **Verification**:
  - `node --check` on all `.js`/`.mjs` files (excluding `vendor/`): all syntax OK.
  - `py_audit.py extension/scripts --fail-on low`: `0 HIGH, 0 MEDIUM, 0 LOW`.
  - `node --test tests/*.test.mjs`: `20/20` passing, `0` failing.
  - Live `msedge.exe --headless=new` MV3 CDP E2E run: `0` exceptions; verified `test-safe.html`, `test-suspicious.html` (amber banner, 0 locks), `test-scam.html` (`overflowY: auto`, PIN/password/submit locks, checkbox-gated unlock), and `test-qr.html` (4/4 QRs including `upi://pay`, popup `SUSPICIOUS` + 4 QR cards).
  - `package_extension.py` + `validate_artifact.py --fail-on-stale --write-sha256`: clean 17-entry MV3 `.zip` with zero warnings/errors.
