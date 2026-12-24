# PHL_ML_BACKEND_INTEGRATION_HANDOFF.md
## PhishLens AI — Phase B: Backend–ML Integration Readiness Handoff (READ-ONLY Audit)

**Author:** Member 3 (ML Lead)  
**Date:** 2026-12-22  
**Canonical Workspace Inspected:** `C:\Users\User\PycharmProjects\PhishLens-AI` (`ml-v3-runtime-compatible`, HEAD `97f1c1fec121006a5930d663f012ec7e6ca924f3`)  
**Backend Integration Baseline Inspected:** `C:\Users\User\PycharmProjects\PhishLens-AI-main` (`origin/main` detached, HEAD `03e5597142cabb7e4195cf29bde94b8d0f97732b`)  
**Verified ML Runtime:** `C:\Users\User\venvs\phishlens-ml-py311\Scripts\python.exe` (`Python 3.11.15`, `scikit-learn==1.5.0`, `joblib==1.4.2`, `numpy==2.4.6`)  

> **Scope Note:** This is a strictly read-only technical handoff. Zero files in `ml_engine/`, `backend/`, or `extension/` were modified during this audit. All statements below distinguish **verified facts** (observed in source code, SHA-256 checks, and Python `3.11.15` runtime outputs) from **recommendations**.

---

## 1. Executive Summary

- **ML v3 Readiness (`ml_engine/` on `ml-v3-runtime-compatible`):** **PASS**. `MLInterface` loads `model.pkl` (`v3`) with `strict_version_check=True` and `verify_sha256=True` under `Python 3.11.15` / `scikit-learn==1.5.0` / `joblib==1.4.2`, producing `0` warnings, `40/40` passing `pytest` tests, `5/5` passing `scripts.verify_my_part` checks, and `6/6` fail-closed edge-case responses.
- **Backend Readiness (`origin/main` `03e5597`):** The backend already has a typed, fail-closed `MLInferenceAdapter` (`backend/app/services/ml_inference.py`) and `MLPredictionResult.from_ml_interface(...)` (`backend/app/schemas/policy.py`), and `PolicyGuard` (`backend/app/services/policy_guard.py`) already consumes `MLPredictionResult` against `Settings.ML_THRESHOLD` (`0.35`) without allowing ML to authorize `SAFE` on errors.
- **Current Integration Gap:**
  1. `ml_engine/` v3 (`97f1c1f`) is not yet merged onto `main` (`03e5597` still has `model_v2.pkl`).
  2. `backend/app/main.py` still calls `load_model_placeholder` / `unload_model_placeholder` and never populates `app.state.ml_adapter`.
  3. `ScanPipelineService` instantiates `MLInferenceAdapter(self._settings)` with `predictor=None`, so every scan currently records `MLPredictionStatus.UNAVAILABLE`.
  4. `BrowserExtensionAdapter.to_scan_request()` drops `forms`, `qr_payloads`, and `redirect_count` when converting `IntegrationScanRequest` to `ScanAnalyzeRequest`, so those Stage 1 features would default to `0`/`None` unless forwarded in an internal context.

---

## 2. `MLInterface` Public API Contract

**Source File:** `ml_engine/scripts/ml_interface.py`  
**Class:** `MLInterface` (lines 80–380)

### 2.1 Constructor & Factory Method
- **`__init__`** (`ml_engine/scripts/ml_interface.py:83–103`):
  ```python
  def __init__(
      self,
      models_dir: Path | str = _DEFAULT_MODELS_DIR,
      verify_sha256: bool = True,
      strict_version_check: bool = False,
  ) -> None:
  ```
  If `models_dir` ends with `.pkl`, `self.models_dir` resolves to `raw_path.parent` (line 90). Calls `self._load_and_validate()` immediately (line 103).
- **`from_model_path`** (`ml_engine/scripts/ml_interface.py:105–117`):
  ```python
  @classmethod
  def from_model_path(
      cls,
      model_path: Path | str,
      verify_sha256: bool = True,
      strict_version_check: bool = False,
  ) -> MLInterface:
  ```

### 2.2 Model Loading, SHA-256 & Strict Version-Check Behavior (`_load_and_validate`, lines 119–265)
- **Never raises on missing/corrupt/mismatched artifacts:** sets `self.is_ready = False` and `self.load_error = "<sanitized reason>"` and returns cleanly.
- **Required files** (lines 121–132): `metadata.json`, `feature_names.json`, `model.pkl` inside `self.models_dir`.
- **SHA-256 verification** (`verify_sha256=True`, lines 146–156 & 186–194):
  - Verifies raw bytes SHA-256 of `model.pkl` against `metadata.json["sha256"]`.
  - Verifies LF-normalized UTF-8 SHA-256 (`canonicalize_feature_names_bytes`, lines 28–33) of `feature_names.json` against `metadata.json["feature_names_sha256"]`.
- **Strict version check** (`strict_version_check=True`, lines 202–240):
  - Compares `python_version` (`major.minor`), `sklearn_version`, and `joblib_version` against `metadata.json`, and captures any `warnings.catch_warnings(record=True)` emitted during `joblib.load(model_path)`.
  - If `strict_version_check=True` and `self.version_warnings` is non-empty, fails closed (`self.is_ready = False`, `self.load_error = "; ".join(self.version_warnings)`).
- **Model introspection** (lines 241–261):
  - Verifies `hasattr(model, "predict_proba")`, `n_features_in_ == 18`, and `set(classes_) == {0, 1}` (recording `self._phishing_class_index = classes_list.index(1)`).

### 2.3 Health Check Method (`health`, lines 280–304)
```python
def health(self) -> dict[str, Any]:
```
Returns:
`status` (`"ok"` | `"unavailable"`), `model_version`, `sha256`, `feature_names_sha256`, `serialization_format`, `python_version`, `sklearn_version`, `joblib_version`, `trained_python_version`, `trained_sklearn_version`, `trained_joblib_version`, `runtime_compatible` (`bool(self.is_ready and not self.version_warnings)`), `supports_predict_proba`, `classes`, `class_mapping` (`{"0": "benign", "1": "phishing"}`), `feature_count` (`18` if ready else `0`), `version_warnings`, `error`.

### 2.4 Prediction Methods & Schemas
- **`predict`** (`ml_engine/scripts/ml_interface.py:351–379`):
  ```python
  def predict(
      self,
      url: str,
      dom_text: str = "",
      form_actions: list[str] | None = None,
      qr_data: dict[str, Any] | None = None,
      redirect_count: int = 0,
      use_whois: bool = False,
      whois_age_override: int | None = None,
  ) -> dict[str, Any]:
  ```
- **`predict_features`** (`ml_engine/scripts/ml_interface.py:306–349`):
  ```python
  def predict_features(self, features: list[float]) -> dict[str, Any]:
  ```
  Rejects non-list/tuple, length `!= 18`, `bool` values, non-numeric values, and non-finite (`NaN`/`Inf`) values.
- **Healthy Output (`status == "ok"`):**
  `{"status": "ok", "risk_probability": float, "risk_score_100": int, "prediction": "SAFE" | "PHISHING", "model_version": str, "feature_vector": list[float], "features_dict": dict[str, float], "error": None}`
- **Unavailable / Exception Output (`_unavailable_response`, lines 267–278):**
  `{"status": "unavailable", "risk_probability": None, "risk_score_100": None, "prediction": "UNAVAILABLE", "model_version": str | None, "feature_vector": [], "features_dict": {}, "error": error_msg}`
  *(All feature-extraction and `predict_proba` exceptions are caught at lines 330 & 376 and converted to `_unavailable_response` — never `SAFE`.)*

---

## 3. Exact 18-Feature Mapping & Backend Comparison

**Authoritative Feature Source:** `ml_engine/scripts/feature_extraction.py` (`FEATURE_NAMES`, lines 25–44; `extract_features`, lines 519–582) and `ml_engine/models/feature_names.json`.

| Index | Feature Name | Type | Default / Missing Behavior | Extraction Rule |
|---:|---|---|---|---|
| 0 | `url_length` | `float` | `0.0` if non-str/empty | `float(len(safe_url))` |
| 1 | `domain_length` | `float` | `0.0` if invalid/non-host scheme | `float(len(domain))` (lowercase, IDN Punycode, strip `www.`) |
| 2 | `subdomain_count` | `float` | `0.0` | Labels above registered domain (18 multi-part TLDs) |
| 3 | `dot_count` | `float` | `0.0` | `float(safe_url.count("."))` |
| 4 | `hyphen_count` | `float` | `0.0` | `float(safe_url.count("-"))` |
| 5 | `at_symbol_count` | `float` | `0.0` | `float(safe_url.count("@"))` |
| 6 | `ip_literal` | `float` | `0.0` | `1.0` if IPv4/IPv6 literal else `0.0` |
| 7 | `suspicious_keywords_count` | `float` | `0.0` | Distinct matches from 27 `SUSPICIOUS_KEYWORDS` in ZWC-stripped `url + " " + dom_text` |
| 8 | `shannon_entropy` | `float` | `0.0` | Character Shannon entropy of `safe_url` |
| 9 | `levenshtein_min_distance` | `float` | `3.0` on empty `""` | Min Levenshtein distance vs. 20 `TOP_BRANDS` (with homoglyph skeleton folding) |
| 10 | `whois_age_days` | `float` | `0.0` when `use_whois=False` | `whois_age_override` if set, else `0.0` when `use_whois=False` |
| 11 | `form_count` | `float` | `0.0` | `float(len(safe_forms))` |
| 12 | `cross_origin_form_count` | `float` | `0.0` | Count of full-URL `form_actions` whose domain != `domain` |
| 13 | `has_password_field` | `float` | `0.0` | `1.0` if `_PASSWORD_INPUT_RE` matches `dom_text` |
| 14 | `has_upi_form` | `float` | `0.0` | `1.0` if `_UPI_DOM_RE` matches `dom_text` or `"upi://"` in URL or `"upi"` in `form_actions` |
| 15 | `qr_upi_amount` | `float` | `0.0` | Non-negative finite float from `upi://pay` `am` param or `qr_data["am"]` |
| 16 | `qr_upi_payee_domain_match` | `float` | `0.0` | `1.0` if UPI `pa` handle/prefix matches `domain` main label (`len >= 2`) |
| 17 | `redirect_count` | `float` | `0.0` | `float(max(0, int(redirect_count)))` |

### Backend Feature Parity Finding
- **Verified Fact:** The backend (`backend/` on both `ml-v3-runtime-compatible` and `origin/main`) does **not** implement its own 18-feature extractor. It relies on `MLInterface.predict(...)` (via `MLInferenceAdapter`) to extract all 18 features.
- **Semantic / Telemetry Gap Found:** In `origin/main`, `BrowserExtensionAdapter.to_scan_request()` (`backend/app/services/integrations/adapters.py:29–61`) converts `IntegrationScanRequest` into `ScanAnalyzeRequest(input_type, content, source_url, scan_type, require_llm)` — dropping `browser_payload.forms`, `browser_payload.qr_payloads`, and `browser_payload.redirect_count`. Additionally, `SanitizationResult.sanitized_html` strips dangerous HTML/hidden inputs. Unless those structural signals are forwarded to `MLInferenceAdapter`, features `11–17` will default to `0.0` on backend-driven scans.

---

## 4. Model Artifact Evidence

Authoritative bundle directory: `ml_engine/models/` (on `ml-v3-runtime-compatible`, `97f1c1f`):

| Property | Verified Value |
|---|---|
| `model.pkl` Path | `ml_engine/models/model.pkl` (identical to `ml_engine/models/archive/model_v3.pkl`) |
| `model.pkl` SHA-256 | `5b2e26b01abd1da93372845bfdf42978bc526756ce4e3e48b1b27135383f1484` |
| `feature_names.json` Canonical LF SHA-256 | `4b77765e3348b2fef47aac816a1fd567605fc1a34bf42480e132ddc1587e7ff7` |
| `metadata.json` SHA-256 | `3073d87e7dc2f052fe2500ffdc78bcd656a852d9c49f8e5d02ffb3881518151b` |
| `version` | `"v3"` |
| `serialization_format` | `"joblib"` |
| `python_version` | `"3.11.15"` |
| `sklearn_version` | `"1.5.0"` |
| `joblib_version` | `"1.4.2"` |
| `classes` / `class_mapping` | `[0, 1]` (`"0": "benign"`, `"1": "phishing"`), `supports_predict_proba: true` |
| `feature_count` / input shape | `18` (`(1, 18)` `np.float64`) |

---

## 5. Backend Integration Map & 6. Existing Placeholder Analysis

| Component | `ml-v3-runtime-compatible` (`97f1c1f`) | `origin/main` (`03e5597`) | Status |
|---|---|---|---|
| **ML Inference Service** (`backend/app/services/ml_inference.py`) | Prompt 1 placeholder (`load_model_placeholder`, `predict_phishing_placeholder` -> `NotImplementedError`) | `MLInferenceAdapter` (`lines 27–109`) + legacy placeholders (`lines 112–128`) | Adapter boundary exists on `origin/main`, but `predictor=None` unless injected |
| **ML DTO Bridge** (`backend/app/schemas/policy.py`) | Not present | `MLPredictionResult.from_ml_interface(raw_output)` (`lines 136–207`) | **Already implemented**; ignores `prediction` string, validates `risk_probability` in `[0.0, 1.0]` |
| **Pipeline Caller** (`backend/app/services/scan_pipeline.py`) | Not present | `ScanPipelineService._run_ml_safe` (`lines 176–189`), called concurrently with Threat Intel via `asyncio.gather` (`lines 275–282`) | **Already wired** to `self._ml_adapter.predict(...)` |
| **App Startup** (`backend/app/main.py`) | Calls `load_model_placeholder` | Calls `load_model_placeholder(settings.MODEL_PATH)` (`line 43`) & `unload_model_placeholder` (`line 61`) | **Placeholder**: `app.state.ml_adapter` is never initialized |
| **API Dependency Injection** (`backend/app/api/analyze.py`, `integrations.py`) | Not wired | `get_scan_pipeline_service` reads `request.app.state.ml_adapter` (`analyze.py:35`); `_get_ml_adapter` reads `request.app.state.ml_adapter` (`integrations.py:77`) | Ready once `app.state.ml_adapter` is set in `lifespan` |
| **Policy Guard** (`backend/app/services/policy_guard.py`) | Older version | Consumes `policy_input.ml_result` (`lines 752–811`) against `cfg.ML_THRESHOLD` (`0.35`) | **Fail-closed**: `ml is None` or `status != AVAILABLE` sets `incomplete_analysis = True` (never `SAFE`) |

### Can ML Errors Accidentally Produce `SAFE`?
- **Verified Fact (`origin/main`):** **No.** `MLInferenceAdapter.predict()` catches timeouts and exceptions and returns `MLPredictionStatus.UNAVAILABLE`. `MLPredictionResult.from_ml_interface()` rejects non-`"ok"` status, `bool`, `NaN`/`Inf`, and out-of-range probabilities, and ignores `raw_output["prediction"]` (so `"SAFE"` at `0.35 <= p < 0.50` cannot bypass `ML_THRESHOLD = 0.35`). `PolicyGuard` marks `incomplete_analysis = True` whenever `ml` is missing, unavailable, or invalid.

---

## 7. Recommended Integration Architecture (Smallest Safe Design)

1. **Startup Initialization (Singleton in `lifespan`):**
   - In `backend/app/main.py` (`lifespan`), instantiate `MLInterface.from_model_path(model_path, verify_sha256=True, strict_version_check=True)` **once** at startup (never per-request).
   - Wrap it in `MLInferenceAdapter(settings, predictor=..., load_error=ml.load_error if not ml.is_ready else None)` and assign `app.state.ml_adapter` and `app.state.ml_model_loaded = adapter.is_ready`.
   - On shutdown, clear `app.state.ml_adapter = None` and `app.state.ml_model_loaded = False`.
2. **Non-Blocking Inference Execution:**
   - Because `MLInterface.predict(...)` is synchronous (`joblib` / `scikit-learn` CPU work), wrap the call inside `await asyncio.to_thread(ml_interface.predict, ...)` inside the `predictor` callable passed to `MLInferenceAdapter`. `MLInferenceAdapter.predict()` already awaits awaitables with `asyncio.wait_for(..., timeout=timeout_seconds)`.
3. **Input / Output Validation:**
   - Always pass `use_whois=False` so inference remains deterministic and `<5 ms` without external network WHOIS blocking.
   - Pass `MLInterface.predict(...)`'s returned `dict` directly to `MLPredictionResult.from_ml_interface(raw_outcome)` (already built into `MLInferenceAdapter.predict` at line 105).
4. **Preserving Gateway V1 Contracts & Authority Boundaries:**
   - Keep `IntegrationScanRequest` / `IntegrationScanResponse` unchanged.
   - Optionally forward bounded structural observations (`form_actions`, `qr_data`, `redirect_count`) from `BrowserExtensionAdapter` into `ScanPipelineService` as non-authoritative ML inputs without altering `PolicyGuard`'s authority rules.

---

## 8. Cross-Platform Risks (Windows ML Lead -> macOS Backend Lead)

1. **Path Assumptions:** `backend/app/config.py:71` defaults `MODEL_PATH: str = "./models/model.pkl"`, which resolves relative to `backend/` (`backend/models/` only has `.gitkeep`). Startup must resolve `MODEL_PATH` via `Path` (relative to `BACKEND_DIR` if relative) or point `MODEL_PATH` to `../ml_engine/models/model.pkl` / package `ml_engine/models/` into `backend/models/`.
2. **Line Endings (`CRLF` vs `LF`):** Windows Git checkouts convert `feature_names.json` to `CRLF` (`80BF962E...`). `MLInterface` already handles this portably via `canonicalize_feature_names_bytes` (`4b77765e...`), which produces identical digests on Windows and macOS.
3. **Serialization & Dependency Portability:** `model_v3.pkl` (`joblib` pickle of `RandomForestClassifier`) requires `Python 3.11.x`, `scikit-learn==1.5.0`, `joblib==1.4.2`, and `numpy<2.5` on macOS. `backend/requirements.txt` now includes `beautifulsoup4==4.12.3` and `Levenshtein==0.25.1` on `ml-v3-runtime-compatible`, but those pins are not yet on `origin/main`.
4. **Unverified macOS Runtime:** All Python `3.11.15` tests were executed on Windows x86_64; macOS (`arm64` / `x86_64`) loading and `40/40` ML tests must be run on the Backend Lead's macOS host to confirm macOS compatibility.

---

## 9. Required Integration Tests

1. **Model Startup (`lifespan`):** App starts with `app.state.ml_adapter.is_ready == True` and `app.state.ml_model_loaded == True` when `model_v3.pkl` is present; starts fail-closed (`is_ready == False`) when `MODEL_PATH` is missing.
2. **Benign & Phishing E2E Predictions:** `POST /api/v1/analyze` and `POST /api/v1/integrations/scans` with benign URL vs. phishing URL return populated `ml_summary` (`available=True`, `model_version="v3"`, `risk_score` in `0..100`).
3. **Invalid Feature Vector & Unavailable Model:** Simulated `MLInterface` returning `status="unavailable"`, `NaN`, `Inf`, or `bool` maps to `MLPredictionStatus.UNAVAILABLE`/`INVALID` and `PolicyGuard` emits `incomplete_analysis=True` (never `ALLOW`).
4. **Version Mismatch & Missing Artifacts:** `strict_version_check=True` with mismatched version or missing `metadata.json`/`feature_names.json` keeps `app.state.ml_adapter.readiness_state == "unavailable"`.
5. **Inference Timeout & Exception:** Slow/raising predictor inside `MLInferenceAdapter.predict` times out cleanly (`MLPredictionStatus.UNAVAILABLE`) without crashing the request.
6. **Concurrent Requests:** `asyncio.gather` of concurrent `/api/v1/analyze` requests completes without blocking the event loop or raising thread-safety errors.
7. **Policy Guard & Gateway Response Correctness:** `ML_RISK_ABOVE_THRESHOLD` (`>= 0.35`) escalates decision; `ML_RISK_BELOW_THRESHOLD` (`< 0.35`) remains evidence-only (`ALLOW` only if all other required checks are clean); `IntegrationScanResponse` serializes `ml_summary` cleanly.

---

## 10. Exact Files & Functions Requiring Changes (When Approved)

| File | Function / Symbol | Required Change | Owner |
|---|---|---|---|
| `backend/requirements.txt` (on `main`) | Dependency list | Include `beautifulsoup4==4.12.3` and `Levenshtein==0.25.1` (already staged on `ml-v3-runtime-compatible`) | Backend Lead |
| `backend/app/services/ml_inference.py` | New startup helper / `MLInferenceAdapter` factory | Load `MLInterface.from_model_path(..., verify_sha256=True, strict_version_check=True)` and wrap `ml.predict` with `asyncio.to_thread` | Backend Lead |
| `backend/app/main.py` | `lifespan` (`lines 32–66`) | Replace `load_model_placeholder` / `unload_model_placeholder` with `MLInferenceAdapter` initialization on `app.state.ml_adapter` | Backend Lead |
| `backend/app/services/integrations/adapters.py` & `scan_pipeline.py` *(optional for full 18-feature fidelity)* | `BrowserExtensionAdapter.to_scan_request`, `ScanPipelineService._run_ml_safe` | Forward `form_actions`, `qr_data`, `redirect_count` for Stage 1 ML extraction | Backend Lead |

---

## 11. Ownership Boundaries

- **ML Lead (`ml_engine/`):** Owns `MLInterface`, `feature_extraction.py`, `sanitizer.py`, `model.pkl`, `feature_names.json`, `metadata.json`, and `requirements-py311.txt`. **No changes needed in `ml_engine/`.**
- **Backend Lead (`backend/`):** Owns `app/main.py`, `app/services/ml_inference.py`, `app/services/scan_pipeline.py`, `app/services/policy_guard.py`, `backend/requirements.txt`, and `backend/tests/`.
- **Extension Lead (`extension/`):** Owns `extension/`. **No changes needed for Backend–ML wiring.**

---

## 12. Outstanding Blockers

1. **Branch Divergence:** `ml_engine/` v3 (`97f1c1f`) is on `ml-v3-runtime-compatible`, while the C2.2.2-B/C backend (`03e5597`) is on `origin/main` (which still has `model_v2.pkl`).
2. **Backend Startup Wiring:** `backend/app/main.py` still uses `load_model_placeholder` and never sets `app.state.ml_adapter`.
3. **macOS Verification Pending:** `phishlens-ml-py311` (`Python 3.11.15`) has only been verified on Windows x86_64 so far.

---

## 13. Recommended Implementation Sequence

1. **Merge/Integrate `ml_engine/` v3 onto `main`** (replacing `model_v2.pkl` with `model_v3.pkl` and bringing `backend/requirements.txt` pins `beautifulsoup4==4.12.3`, `Levenshtein==0.25.1`).
2. **Verify macOS Python `3.11.15` Environment** (`pip install -r backend/requirements.txt` + run `pytest ml_engine` -> `40/40 PASS`).
3. **Wire `MLInterface` into `MLInferenceAdapter` & `app/main.py` `lifespan`** (using `asyncio.to_thread` and `use_whois=False`).
4. **Run Backend Integration Tests** (existing 371 tests + new ML-wired startup/inference/timeout/concurrency/PolicyGuard tests).
5. **Proceed to Extension–Backend–ML End-to-End Trial.**
