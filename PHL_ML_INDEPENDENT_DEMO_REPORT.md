# PHL_ML_INDEPENDENT_DEMO_REPORT.md
## PhishLens AI — ML Lead Mission 01: Independent ML Engine v3 Functional Demonstration

**Role:** Member 3 (ML Engineer)  
**Date:** 2026-12-22  
**Repository:** `C:\Users\User\PycharmProjects\PhishLens-AI`  
**Final Status:** **PASS**  

> **Scope Note:** Strictly read-only demonstration. Zero files in `ml_engine/`, `backend/`, or `extension/` were modified, no packages were installed, and no models were retrained. All results below were freshly reproduced in this mission using `C:\Users\User\venvs\phishlens-ml-py311\Scripts\python.exe` with `PYTHONDONTWRITEBYTECODE=1` and `pytest -p no:cacheprovider`.

---

## 1. Environment Verification (Mission A)

- **Git Branch:** `ml-v3-runtime-compatible`
- **Observed Git HEAD:** `2d0bf45b29578feea80b6c5dafdb21289d2a5888` *(Note: differs from expected `97f1c1fec121006a5930d663f012ec7e6ca924f3` due to an intervening commit on `ml-v3-runtime-compatible`)*
- **Python Executable:** `C:\Users\User\venvs\phishlens-ml-py311\Scripts\python.exe`
- **Python Version:** `3.11.15 (main, Aug  7 2026, 02:24:19) [MSC v.1944 64 bit (AMD64)]`
- **Platform:** `Windows-10-10.0.26300-SP0`
- **Dependency Versions:**
  - `scikit-learn`: `1.5.0`
  - `joblib`: `1.4.2`
  - `numpy`: `2.4.6`
  - `scipy`: `1.17.1`
  - `python-whois`: `0.8.0`
  - `Levenshtein`: `0.25.1`
  - `beautifulsoup4`: `4.12.3`
- **Dependency Consistency:** Exact match for `ml_engine/requirements-py311.txt` and `ml_engine/models/metadata.json`.

---

## 2. Model Loading Evidence (Mission B)

Loaded via `MLInterface.from_model_path(Path("models/model.pkl"), verify_sha256=True, strict_version_check=True)`:

```json
{
  "status": "ok",
  "model_version": "v3",
  "sha256": "5b2e26b01abd1da93372845bfdf42978bc526756ce4e3e48b1b27135383f1484",
  "feature_names_sha256": "4b77765e3348b2fef47aac816a1fd567605fc1a34bf42480e132ddc1587e7ff7",
  "serialization_format": "joblib",
  "python_version": "3.11.15",
  "sklearn_version": "1.5.0",
  "joblib_version": "1.4.2",
  "trained_python_version": "3.11.15",
  "trained_sklearn_version": "1.5.0",
  "trained_joblib_version": "1.4.2",
  "runtime_compatible": true,
  "supports_predict_proba": true,
  "classes": [0, 1],
  "class_mapping": {"0": "benign", "1": "phishing"},
  "feature_count": 18,
  "version_warnings": [],
  "error": null
}
```

- **Model version:** `v3`
- **Runtime compatibility:** `true` (`0` warnings)
- **SHA-256 verification:** `PASS` (both `model.pkl` and canonical LF `feature_names.json`)
- **Feature schema:** `18` features verified
- **Class mapping:** `0 -> benign`, `1 -> phishing`

---

## 3. Benign Prediction Evidence (Mission C)

- **Fixture Identifier:** `contracts/sample_io.json` -> `benign_portal` (`https://sbi.co.in/login`)
- **Observed Output:**
  - `status`: `"ok"`
  - `prediction`: `"SAFE"`
  - `risk_probability`: `0.027857`
  - `risk_score_100`: `3`
  - `model_version`: `"v3"`
  - `feature_len`: `18`
  - `latency_ms`: `2.625`
  - `error`: `null`

---

## 4. Phishing Prediction Evidence (Mission C)

- **Fixture Identifier:** `contracts/sample_io.json` -> `standard_phishing` (`https://sbi-kyc-urgent-verify.test/kyc/update`)
- **Observed Output:**
  - `status`: `"ok"`
  - `prediction`: `"PHISHING"`
  - `risk_probability`: `0.970186`
  - `risk_score_100`: `97`
  - `model_version`: `"v3"`
  - `feature_len`: `18`
  - `latency_ms`: `2.532`
  - `error`: `null`

---

## 5. Fail-Closed Test Results (Mission D)

All 6 invalid/unavailable cases failed closed (`status="unavailable"`, `prediction="UNAVAILABLE"`, `risk_probability=null`, `risk_score_100=null`):

| Case | Input | Observed `error` |
|---|---|---|
| Missing features | `predict_features({'url_length': 10.0})` | `"Expected 18 features, got invalid."` |
| Incorrect feature count | `predict_features([1.0]*17)` | `"Expected 18 features, got 17."` |
| `NaN` values | `predict_features([float('nan')]*18)` | `"Feature vector contains non-finite values."` |
| Infinite values | `predict_features([float('inf')]*18)` | `"Feature vector contains non-finite values."` |
| Boolean values | `predict_features([True]*18)` | `"Feature vector contains non-numeric values."` |
| Missing model directory | `MLInterface(models_dir=Path('models/nonexistent_dir'), ...)` | `"Missing required ML artifact: metadata.json."` |

---

## 6. Test Suite & Verifier Results (Mission E)

### 6.1 Pytest Suite
Command:
```powershell
$env:PYTHONDONTWRITEBYTECODE="1"
& "C:\Users\User\venvs\phishlens-ml-py311\Scripts\python.exe" -m pytest .\ml_engine -v -p no:cacheprovider
```
- **Passed:** `40`
- **Failed:** `0`
- **Skipped:** `0`
- **Warnings:** `0`
- **Runtime:** `34.25s`

### 6.2 Standalone ML Verifier (`scripts.verify_my_part`)
Command:
```powershell
$env:PYTHONDONTWRITEBYTECODE="1"
Set-Location ml_engine
& "C:\Users\User\venvs\phishlens-ml-py311\Scripts\python.exe" -m scripts.verify_my_part
```
- **Result:** **`OVERALL VERDICT: PASS (5/5 Checks Passed)`**
  - Check 1 (`Model Bundle & Health`): `PASS` (`version=v3 | features=18 | py=3.11.15 | sklearn=1.5.0 | joblib=1.4.2`)
  - Check 2 (`Demo Pages, Edge Cases & UPI Quishing`): `PASS` (`7/7` scenarios expected | P95 latency `7.95ms < 50ms`)
  - Check 3 (`Adversarial Sanitizer & PII Redaction`): `PASS` (`hidden_text_removed=True | redactions=9 | leaked_instructions=0 | query_tokens_redacted=True`)
  - Check 4 (`Fail-Closed Security Stress Test`): `PASS` (`missing_model=True | tampered_sha256=True | bad_17_features=True`)
  - Check 5 (`Isolated Stage 7 Feedback & Rollback`): `PASS` (`dashboard_fpr=50.00% | approved=10, rejected_poison=2 | v3->v4->v3 | temp_rows=2000`)

---

## 7. Terminal Output Excerpt

```text
40 passed in 34.25s
OVERALL VERDICT: PASS (5/5 Checks Passed)
PRED_benign_portal: {"fixture": "benign_portal", "status": "ok", "prediction": "SAFE", "risk_probability": 0.027857, "risk_score_100": 3, "model_version": "v3", "feature_len": 18, "latency_ms": 2.625, "error": null}
PRED_standard_phishing: {"fixture": "standard_phishing", "status": "ok", "prediction": "PHISHING", "risk_probability": 0.970186, "risk_score_100": 97, "model_version": "v3", "feature_len": 18, "latency_ms": 2.532, "error": null}
```

---

## 8. Issues Encountered

- **HEAD Commit Note:** Observed `HEAD` on `ml-v3-runtime-compatible` is `2d0bf45b29578feea80b6c5dafdb21289d2a5888` rather than `97f1c1fec121006a5930d663f012ec7e6ca924f3` (expected in prompt). All `ml_engine/` artifacts, hashes, and tests remain intact and pass.
- No runtime, dependency, inference, or test failures encountered under `C:\Users\User\venvs\phishlens-ml-py311\Scripts\python.exe`.

---

## 9. Final Status

**PASS** — All acceptance criteria satisfied under Python `3.11.15` (`scikit-learn==1.5.0`, `joblib==1.4.2`).
