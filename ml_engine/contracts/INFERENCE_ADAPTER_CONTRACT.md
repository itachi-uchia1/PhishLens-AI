# PhishLens AI — ML Inference Adapter Contract (`v3` / Backend Connection)

**Adapter Entrypoint:** `ml_engine.scripts.ml_interface.MLInterface` ([ml_interface.py](../scripts/ml_interface.py))  
**Sanitizer Entrypoint:** `ml_engine.scripts.sanitizer.sanitize_for_llm` ([sanitizer.py](../scripts/sanitizer.py))  
**Bundle Directory:** `ml_engine/models/` (`model.pkl`, `feature_names.json`, `metadata.json`)  
**Target Backend Compatibility:** `Python 3.11.15` | `scikit-learn==1.5.0` | `joblib==1.4.2`  

---

## 1. Integration Boundary & Authority Rules

1. **Evidence Provider Only:** `MLInterface` returns Stage 1 statistical phishing probability evidence (`risk_probability`, `risk_score_100`, `prediction`, `model_version`). It **never** authorizes `ALLOW` or `BLOCK` independently.
2. **Backend Owns Orchestration & Final Decisions:** The FastAPI backend (`Policy Guard`) combines ML evidence with Threat Intelligence, Sanitized LLM analysis, QR/UPI rules, and `Settings.ML_THRESHOLD` (`0.35` default in `backend/app/config.py`) to compute the authoritative `final_decision`.
3. **Display Label Cannot Override Policy:** `MLInterface`'s internal `prediction` label uses a fixed `0.5` cutoff for standalone readability; backend Policy Guard must evaluate `risk_probability` against its configured threshold (`0.35`), never treating `prediction == "SAFE"` at `0.35 <= risk_probability < 0.50` as safe.
4. **Fail-Closed Guarantee:** On missing files, SHA-256 mismatch, feature schema mismatch, runtime version mismatch (`strict_version_check=True`), corrupt pickle, invalid vector, or runtime error, `MLInterface` returns `status="unavailable"`, `prediction="UNAVAILABLE"`, `risk_probability=None`, `risk_score_100=None`. Backend adapters MUST NEVER turn `None` into `0.0` or `ALLOW`.
5. **No Direct Backend DB Access:** `MLInterface` and `sanitizer.py` perform zero database I/O. Only offline Stage 7 tooling (`feedback_manager.py`) reads SQLite `scan_log` / `feedback_log` / `audit_log` during human-reviewed retraining.
6. **Training Isolation:** Backend inference code MUST NEVER import `train_model.py`, `dataset_builder.py`, `fetch_real_datasets.py`, or `benchmark.py`.

---

## 2. Python API Contract

### 2.1 Instantiation & Startup Verification

```python
from pathlib import Path
from ml_engine.scripts.ml_interface import MLInterface

# Either pass the bundle directory or a model.pkl path (matching backend Settings.MODEL_PATH):
ml = MLInterface.from_model_path(
    model_path=Path("ml_engine/models/model.pkl"),
    verify_sha256=True,
    strict_version_check=True,
)
health = ml.health()
```

- `strict_version_check=True` (recommended in backend production startup): verifies `python_version` (`major.minor`), `sklearn_version`, `joblib_version`, `serialization_format == "joblib"`, SHA-256 of `model.pkl` and canonical LF-normalized UTF-8 SHA-256 of `feature_names.json` (portable across Linux/macOS LF and Windows CRLF checkouts), `hasattr(model, "predict_proba")`, `n_features_in_ == 18`, `classes_ == [0, 1]`, and zero unpickle warnings. Any mismatch fails closed (`is_ready=False`, `status="unavailable"`).

### 2.2 `MLInterface.health()` Output Schema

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

### 2.3 `MLInterface.predict(...)` & `MLInterface.predict_features(...)`

**Inputs for `predict(...)`:**
- `url: str` — target URL (or empty string if non-URL context; handles malformed URLs gracefully)
- `dom_text: str = ""` — HTML/DOM excerpt (preserves `<form>` and `<input type="password">` tags for features 12 & 14)
- `form_actions: list[str] | None = None` — list of all `<form action=...>` URLs/paths
- `qr_data: dict[str, Any] | None = None` — e.g. `{"type": "upi", "payload": "upi://pay?pa=...&am=..."}`
- `redirect_count: int = 0` — non-negative hop count
- `use_whois: bool = False` — set `False` for deterministic `<5 ms` Stage 1 scoring without external network WHOIS calls
- `whois_age_override: int | None = None` — optional pre-fetched domain age in days

**Healthy Output (`status == "ok"`):**
- `status`: `"ok"`
- `risk_probability`: `float` in `[0.0, 1.0]` (`P(class == 1)`, rounded to 6 decimals)
- `risk_score_100`: `int` in `[0, 100]`
- `prediction`: `"SAFE"` or `"PHISHING"` (advisory display label at `0.5`)
- `model_version`: `str` (`"v3"`)
- `feature_vector`: `list[float]` (exact length `18`)
- `features_dict`: `dict[str, float]` (ordered by `FEATURE_NAMES`)
- `error`: `null`

**Unavailable Output (`status == "unavailable"` — fail closed):**
- `status`: `"unavailable"`
- `risk_probability`: `null`
- `risk_score_100`: `null`
- `prediction`: `"UNAVAILABLE"`
- `model_version`: `str | null`
- `feature_vector`: `[]`
- `features_dict`: `{}`
- `error`: `str` (sanitized reason; never stack trace or secret)

### 2.4 `sanitize_for_llm(...)` Handoff Contract

```python
from ml_engine.scripts.sanitizer import sanitize_for_llm

sanitized = sanitize_for_llm(
    url=url,
    dom_text=dom_text,
    form_actions=form_actions,
    qr_data=qr_data,
    max_chars=1000,
)
# Returns: {"url", "dom_text", "form_actions", "qr_data", "redaction_count", "hidden_text_removed"}
```

---

## 3. Remaining Connection Blockers Outside `ml_engine/`

Because backend files were not modified in this task, the following backend-side steps remain required when connecting the backend adapter:

1. **Missing Python Dependencies in `backend/requirements.txt`:** `backend/requirements.txt` currently lists `scikit-learn==1.5.0`, `joblib==1.4.2`, and `python-whois==0.8.0`, **but does NOT include `beautifulsoup4` (required by `sanitizer.py`) or `levenshtein` (required by `feature_extraction.py`)**. See [ml_engine/requirements-py311.txt](../requirements-py311.txt) for exact compatible pins.
2. **Backend Service & Endpoint Placeholders:** `backend/app/services/ml_inference.py`, `backend/app/services/sanitizer.py`, `backend/app/services/policy_guard.py`, `backend/app/api/analyze.py`, and `backend/app/schemas/request.py` are still Prompt 1 placeholders returning `501` / raising `NotImplementedError`. `predict_phishing_placeholder(url: str)` must be replaced with an adapter accepting full context (`dom_text`, `form_actions`, `qr_data`, `redirect_count`).
3. **Artifact Placement / Container Packaging:** `backend/models/` contains only `.gitkeep`, and `backend/Dockerfile` does not yet copy `ml_engine/scripts/` or `ml_engine/models/` into the backend image (or mount them as a volume).
4. **Local Root `.venv` Environment Difference:** The workspace root `.venv` on this host runs `Python 3.14.7` (`scikit-learn==1.9.1`, `joblib==1.6.0`), whereas backend runtime compatibility targets `Python 3.11.15` (`scikit-learn==1.5.0`, `joblib==1.4.2`). Backend connection and verification must run inside a Python `3.11` environment.
