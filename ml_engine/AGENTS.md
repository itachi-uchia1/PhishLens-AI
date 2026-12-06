# PhishLens AI — ML & Sanitization Module Rules (`ml_engine/`)

## Governing Skill & Role Scope
- **Governing Project Skill:** Follow [.agents/skills/phishlens-plug-and-play/SKILL.md](../.agents/skills/phishlens-plug-and-play/SKILL.md) (`CONTRACT -> BUILD -> MOCK TEST -> PLUG IN -> VALIDATE`) on all tasks inside PhishLens AI.
- **Owner:** Member 2 — Stage 1 ML, Sanitization & Feedback Engineer
- **Allocated Directory:** `ml_engine/` (strictly code inside `ml_engine/`; never modify teammates' folders such as `backend/` or `extension/` without explicit permission).

## Core Deliverables
- Stage 1 URL ML classifier (`scikit-learn` Random Forest)
- Anti-prompt-injection & privacy sanitizer (`ml_engine/scripts/sanitizer.py`)
- URL lexical & host feature extractor (`feature_extraction.py`)
- SQLite Human Feedback Loop (`retrain_from_feedback.py`)
- 100-sample evaluation benchmark and reports (`reports/`)

## Directory Layout
- `data/` — Datasets and SQLite databases
- `models/` — Latest approved model bundle (`model.pkl`, `feature_names.json`, `metadata.json`) and `models/archive/` (`model_v1.pkl`, `model_v2.pkl`, etc.)
- `scripts/` — Feature extraction, sanitization, training, retraining, and benchmark scripts
- `tests/` — `pytest` unit test suite
- `reports/` — Evaluation metrics, benchmark outputs, and plots

## Integration Contracts (Member 3 Backend Alignment)
1. **Exact 18 ML Features (strict order, exported to `ml_engine/models/feature_names.json`):**
   `["url_length", "domain_length", "subdomain_count", "dot_count", "hyphen_count", "at_symbol_count", "ip_literal", "suspicious_keywords_count", "shannon_entropy", "levenshtein_min_distance", "whois_age_days", "form_count", "cross_origin_form_count", "has_password_field", "has_upi_form", "qr_upi_amount", "qr_upi_payee_domain_match", "redirect_count"]`

2. **Exact 20 Brands for Levenshtein Distance (`TOP_BRANDS`):**
   `["google", "facebook", "amazon", "microsoft", "apple", "paypal", "netflix", "instagram", "whatsapp", "linkedin", "sbi", "hdfc", "icici", "axis", "kotak", "paytm", "phonepe", "googlepay", "amazonpay", "bhim"]`

3. **Exact 27 Suspicious Keywords (`SUSPICIOUS_KEYWORDS`):**
   `["login", "verify", "update", "secure", "account", "banking", "password", "otp", "kyc", "upi", "confirm", "validate", "authenticate", "credential", "wallet", "refund", "cashback", "reward", "bonus", "urgent", "immediate", "action required", "suspended", "blocked", "limited", "restricted", "unusual activity"]`

4. **Sanitizer Contract (`ml_engine/scripts/sanitizer.py`):**
   - Must expose `strip_hidden_text(html_text: str) -> str`, `mask_pii(text: str) -> tuple[str, int]`, and `sanitize_for_llm(url: str, dom_text: str, form_actions: list[str], qr_data: dict | None = None) -> dict`.
   - Must strip CSS-hidden prompt-injection tricks (`display:none`, `opacity:0`, `visibility:hidden`, `font-size:0`, `text-indent:-9999px`), `<script>`, `<style>`, and HTML comments, and redact passwords, OTPs, API tokens, PAN patterns, and 12-digit government ID formats via regex.

5. **Model Delivery Bundle (`ml_engine/models/`):**
   Every training/retraining run exports:
   - `model.pkl` (latest approved Random Forest with `predict_proba`, class 1 = phishing)
   - `feature_names.json` (exact 18-feature list)
   - `metadata.json` (`version`, `trained_at`, `sha256`, `python_version`, `sklearn_version`, `joblib_version`, `dataset_size`, `accuracy`, `precision`, `recall`, `f1`)
   - Versioned backups inside `ml_engine/models/archive/` (e.g., `model_v1.pkl`, `model_v2.pkl`).

6. **Feedback Manager SQLite Contract:**
   - Reads directly from Member 3's SQLite tables (`scan_log`, `feedback_log` with `user_verdict` = `"FALSE_ALARM"` or `"CONFIRMED_SCAM"`, and `audit_log` storing extracted features).
   - Stores human review decisions in a separate `feedback_reviews` table (`feedback_id`, `status`, `reviewed_at`) so Member 3's SQLAlchemy models are never altered.

7. **Cross-Runtime Compatibility Rule:**
   - Write Python 3.11+ compatible syntax only (avoid 3.14-only language features) so shared modules (`feature_extraction.py`, `sanitizer.py`) run cleanly inside Member 3's Python 3.11 backend.

8. **Inference Adapter Contract (`MLInterface`):**
   - Provide a dedicated inference adapter (`MLInterface`) that decouples backend Stage 1 prediction from `train_model.py` (the backend must never import training/retraining scripts into inference).
   - `MLInterface` must load `models/model.pkl`, validate against `models/feature_names.json` and `models/metadata.json` (including SHA-256 and artifact existence checks), expose structured score/label/version/error outputs, and surface load/inference failures explicitly without defaulting to `SAFE`.

## Safety & Engineering Rules
- **Strict Scope Boundary:** Never modify files outside `ml_engine/` without explicit permission.
- **Security & Conflict Resolution Rules:**
  - Backend/model failures must NOT silently become `SAFE`; unavailable or failed ML inference must return an explicit indeterminate/unavailable error state.
  - Trusted UPI payees must NOT automatically make an unrelated webpage `SAFE`.
  - Normalize hostnames and use exact hostname matching (never substring matching); threat-intelligence hits must not be bypassed by trusted-domain shortcuts.
  - If any security rule conflicts with an existing document, schema, or code, stop and document the conflict for team approval before implementing risky behaviour.
- **Human-in-the-Loop Retraining:** Never auto-retrain the ML model without human review (approved status recorded in `feedback_reviews`) and versioned backups (`ml_engine/models/archive/model_v1.pkl`, `model_v2.pkl`, etc.).
- **Defensive Error Handling:** Never crash on malformed URLs, network/WHOIS timeouts, or empty/corrupted HTML—always handle exceptions gracefully and return safe fallback values.
- **No Real Secrets or PII in Tests:** Never hardcode real credentials, API keys, or real personal IDs in test files; use synthetic placeholder strings only.
- **Mandatory Tests:** Every new module must include a corresponding `pytest` unit test file inside `tests/` that passes before finishing.
- **Post-Update Handoff & Plug-and-Test Rule:** After every successful, tested update (`pytest`, `ruff`, `mypy` passing), update `ml_engine/HANDOFF.md` and reproducible sample I/O contract fixtures so teammates can plug modules together and run contract/integration tests immediately.
- **Progress Comment Convention:** Leave a concise comment at the end of every code file summarizing what has been coded so far.
