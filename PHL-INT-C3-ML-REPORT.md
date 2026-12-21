# PHL-INT-C3 — Member 3 (ML Engineer) Verification Report

**Milestone:** PHL-INT-C3 (Controlled Plug-and-Play End-to-End Integration Trial)  
**Role:** Member 3 — ML Engineer (`ml_engine/`)  
**Status:** `ACCEPTED — PASS` (Backend Lead Review, Python `3.11.15` Verified)  
**Git Branch:** `ml-v3-runtime-compatible`  
**Git HEAD:** `97f1c1fec121006a5930d663f012ec7e6ca924f3`  
**Files Modified in `ml_engine/`:** None (read-only verification)  

---

## 1. Model Artifact Inventory & SHA-256 Verification

| Artifact | Path | Observed SHA-256 | Metadata Match |
|---|---|---|---|
| Active Model (`v3`) | `ml_engine/models/model.pkl` | `5b2e26b01abd1da93372845bfdf42978bc526756ce4e3e48b1b27135383f1484` | Matches `metadata.json` (`sha256`) |
| Archived `v3` | `ml_engine/models/archive/model_v3.pkl` | `5b2e26b01abd1da93372845bfdf42978bc526756ce4e3e48b1b27135383f1484` | Matches active `model.pkl` |
| Archived `v2` | `ml_engine/models/archive/model_v2.pkl` | `58ce25e576bce45cda75042c02026572ec9a6aca4f9fdbccd6c1e31a6a5122e7` | Matches `HANDOFF.md` |
| Archived `v1` | `ml_engine/models/archive/model_v1.pkl` | `58c8614d8cdb6b88e5773722d0ca866eb59cc0b0b72172c06e4106f470be07c3` | Matches `HANDOFF.md` |
| Feature Names (LF-canonical) | `ml_engine/models/feature_names.json` | `4b77765e3348b2fef47aac816a1fd567605fc1a34bf42480e132ddc1587e7ff7` (via `compute_canonical_feature_names_sha256`) | Matches `metadata.json` (`feature_names_sha256`) |
| Feature Names (raw Windows CRLF file) | `ml_engine/models/feature_names.json` | `80bf962e5141779c879b73ce01af1fd4c10fcf64d94070334c9cee265f31875f` | CRLF on Windows checkout; canonicalized to LF by `ml_interface.py` |
| Metadata | `ml_engine/models/metadata.json` | `3073d87e7dc2f052fe2500ffdc78bcd656a852d9c49f8e5d02ffb3881518151b` | Verified |

---

## 2. Feature Contract & Class Semantics

Verified from `ml_engine/models/feature_names.json`, `ml_engine/models/metadata.json`, `ml_engine/contracts/FEATURE_CONTRACT.md`, and `ml_engine/scripts/ml_interface.py`:

- **Feature count:** `18` (`float64`)
- **Exact ordered 18-feature list:**
  1. `url_length`
  2. `domain_length`
  3. `subdomain_count`
  4. `dot_count`
  5. `hyphen_count`
  6. `at_symbol_count`
  7. `ip_literal`
  8. `suspicious_keywords_count`
  9. `shannon_entropy`
  10. `levenshtein_min_distance`
  11. `whois_age_days`
  12. `form_count`
  13. `cross_origin_form_count`
  14. `has_password_field`
  15. `has_upi_form`
  16. `qr_upi_amount`
  17. `qr_upi_payee_domain_match`
  18. `redirect_count`
- **Class mapping:** `classes: [0, 1]` (`"0": "benign"`, `"1": "phishing"`), `supports_predict_proba: true`.
- **Probability semantics:** `risk_probability` is `P(class == 1)` (`probs[0][1]`) clamped to `[0.0, 1.0]` and rounded to 6 decimals; `risk_score_100 = round(risk_probability * 100)`.
- **WHOIS default:** `use_whois=False` is supported for deterministic `<5 ms` inference without external network calls.

---

## 3. Intended Runtime Verification (`C:\Users\User\venvs\phishlens-ml-py311\Scripts\python.exe`)

- **Executable:** `C:\Users\User\venvs\phishlens-ml-py311\Scripts\python.exe`
- **Python Version:** `3.11.15 (main, Aug  7 2026, 02:24:19) [MSC v.1944 64 bit (AMD64)]`
- **Platform / CPU:** `Windows-10-10.0.26300-SP0 AMD64 Intel64 Family 6 Model 151 Stepping 2, GenuineIntel`

| Component | Target Runtime (`metadata.json`) | Verified `phishlens-ml-py311` | Status |
|---|---|---|---|
| Python | `3.11.15` | `3.11.15` | **Exact Match** |
| `scikit-learn` | `1.5.0` | `1.5.0` | **Exact Match** |
| `joblib` | `1.4.2` | `1.4.2` | **Exact Match** |
| `numpy` | `>=1.26.4,<2.5` | `2.4.6` | **Compatible** |
| `scipy` | `>=1.13.0` | `1.17.1` | **Compatible** |
| `python-whois` | `0.8.0` | `0.8.0` | **Exact Match** |
| `Levenshtein` | `0.25.1` | `0.25.1` | **Exact Match** |
| `beautifulsoup4` | `4.12.3` | `4.12.3` | **Exact Match** |
| `pandas` / `matplotlib` / `seaborn` / `pytest` | — | `3.1.2` / `3.11.2` / `0.13.2` / `9.2.0` | Installed |

### Strict Health Check (`MLInterface(..., verify_sha256=True, strict_version_check=True).health()`)
- `status`: `"ok"`
- `model_version`: `"v3"`
- `runtime_compatible`: `true`
- `supports_predict_proba`: `true`
- `classes`: `[0, 1]`
- `class_mapping`: `{"0": "benign", "1": "phishing"}`
- `feature_count`: `18`
- `version_warnings`: `[]`
- `error`: `null`

---

## 4. Test Suite & Standalone Verifier Results (Python `3.11.15`)

Commands run with `$env:PYTHONDONTWRITEBYTECODE="1"`:
```powershell
& "C:\Users\User\venvs\phishlens-ml-py311\Scripts\python.exe" -m pytest .\ml_engine -v -p no:cacheprovider
& "C:\Users\User\venvs\phishlens-ml-py311\Scripts\python.exe" -m scripts.verify_my_part
```

| Check | Result | Details |
|---|---|---|
| `pytest .\ml_engine -v -p no:cacheprovider` (Python `3.11.15`) | **40 passed, 0 failed, 0 skipped, 0 warnings** (`36.34s`) | All tests pass, including all 3 `test_feature_names_line_ending_portability[lf\|crlf\|cr]` tests with `strict_version_check=True`. |
| `scripts.verify_my_part` (Python `3.11.15`) | **PASS (5/5 Checks)** | Check 1 (Bundle & Health): `py=3.11.15 \| sklearn=1.5.0 \| joblib=1.4.2`; Check 2 (7/7 Demo/Edge/UPI Quishing, P95 latency `8.00ms < 50ms`); Check 3 (Sanitizer & PII redaction, `redactions=9`, `leaked_instructions=0`); Check 4 (Fail-closed missing model, tampered SHA-256, 17-feature vector); Check 5 (Stage 7 feedback & rollback `v3->v4->v3`). |
| `ruff check scripts tests` (from `.venv`) | **PASS** | `All checks passed!` |
| `mypy scripts` (from `.venv`) | **PASS** | `Success: no issues found in 11 source files` |

---

## 5. Controlled Inference Verification (`strict_version_check=True`, Python `3.11.15`)

| Test Case | Input Summary | Observed Output |
|---|---|---|
| 1. Known benign (`sample_io.json` `benign_portal`) | `https://sbi.co.in/login`, `whois_age_override=5200`, `use_whois=False` | `status="ok"`, `prediction="SAFE"`, `risk_probability=0.027857`, `risk_score_100=3`, `feature_len=18`, `error=null` |
| 2. Known suspicious (`sample_io.json` `standard_phishing`) | `https://sbi-kyc-urgent-verify.test/kyc/update`, `redirect_count=2`, `whois_age_override=3`, `use_whois=False` | `status="ok"`, `prediction="PHISHING"`, `risk_probability=0.970186`, `risk_score_100=97`, `feature_len=18`, `error=null` |
| 3. Missing feature (`predict_features({'url_length': 10.0})`) | Partial dict (1 of 18 keys) | `status="unavailable"`, `prediction="UNAVAILABLE"`, `risk_probability=null`, `error="Expected 18 features, got invalid."` |
| 4. Incorrect feature count (`predict_features([1.0]*17)`) | 17-element list | `status="unavailable"`, `prediction="UNAVAILABLE"`, `risk_probability=null`, `error="Expected 18 features, got 17."` |
| 5a. Invalid feature value (`NaN` x 18) | `[float('nan')]*18` | `status="unavailable"`, `prediction="UNAVAILABLE"`, `risk_probability=null`, `error="Feature vector contains non-finite values."` |
| 5b. Invalid feature value (`Inf` x 18) | `[float('inf')]*18` | `status="unavailable"`, `prediction="UNAVAILABLE"`, `risk_probability=null`, `error="Feature vector contains non-finite values."` |
| 5c. Invalid feature value (`bool` x 18) | `[True]*18` | `status="unavailable"`, `prediction="UNAVAILABLE"`, `risk_probability=null`, `error="Feature vector contains non-numeric values."` |
| 6. Model unavailable (`models/nonexistent_dir`) | Missing artifact directory | `status="unavailable"`, `prediction="UNAVAILABLE"`, `risk_probability=null`, `error="Missing required ML artifact: metadata.json."` |

---

## 6. Backend Handoff Notes

- **Adapter Contract:** Use `ml_engine.scripts.ml_interface.MLInterface.from_model_path(Path("ml_engine/models/model.pkl"), verify_sha256=True, strict_version_check=True)` and `ml_engine.scripts.sanitizer.sanitize_for_llm(...)`. Pass `use_whois=False` for synchronous `<5 ms` scoring.
- **Runtime Alignment:** Backend runtime (`Python 3.11.15`, `scikit-learn==1.5.0`, `joblib==1.4.2`) matches `model_v3.pkl` with zero warnings and `runtime_compatible=True`.
- **Workspace Isolation:** No `backend/` or `extension/` files were modified; no commits, merges, or pushes were performed.
