# PhishLens AI — Exact Stage 1 ML Feature Contract (`v3`)

**Contract Status:** `ACCEPTED / VERIFIED`  
**Canonical Feature Source:** [ml_engine/models/feature_names.json](../models/feature_names.json) & [ml_engine/scripts/feature_extraction.py](../scripts/feature_extraction.py)  
**Feature Count:** `18` (`float64` / Python `float`)  
**`feature_names.json` Canonical SHA-256 (LF-normalized UTF-8):** `4b77765e3348b2fef47aac816a1fd567605fc1a34bf42480e132ddc1587e7ff7`  
**Active Model Version:** `v3` (trained on `Python 3.11.15`, `scikit-learn==1.5.0`, `joblib==1.4.2`)

---

## 1. Strict 18-Feature Vector Order & Semantics

All inference calls (`MLInterface.predict`, `MLInterface.predict_features`) and training runs (`train_model.py`) MUST supply the exact 18 features below in **strictly preserved index order `0..17`**. Reordering, omitting, substituting `bool`, or passing `NaN`/`Inf` fails closed with `status="unavailable"`.

| Index (0-based) | Order (1-based) | Exact Feature Name | Python / NumPy Type | Valid Range | Extraction Rules & Train-Serve Semantics |
| :---: | :---: | :--- | :--- | :--- | :--- |
| `0` | `1` | `url_length` | `float` (`float64`) | `>= 0.0` | `float(len(url.strip()))` |
| `1` | `2` | `domain_length` | `float` (`float64`) | `>= 0.0` | `float(len(domain))` after normalizing URL host (lowercase, IDN Punycode ASCII, strip trailing `.`, strip leading `www.`; non-host schemes `javascript`, `data`, `about`, `blob`, `mailto`, `tel`, `file`, `upi` yield `""` -> `0.0`). |
| `2` | `3` | `subdomain_count` | `float` (`float64`) | `>= 0.0` | Number of subdomain labels above registered domain, recognizing 18 `_MULTI_PART_TLDS` (`.co.in`, `.org.in`, `.net.in`, `.gov.in`, `.ac.in`, `.edu.in`, `.co.uk`, `.org.uk`, `.ac.uk`, `.gov.uk`, `.co.jp`, `.com.au`, `.net.au`, `.org.au`, `.com.br`, `.co.nz`, `.co.za`, `.com.sg`); `0.0` for IPv4/IPv6 literals. |
| `3` | `4` | `dot_count` | `float` (`float64`) | `>= 0.0` | `float(safe_url.count("."))` across trimmed URL. |
| `4` | `5` | `hyphen_count` | `float` (`float64`) | `>= 0.0` | `float(safe_url.count("-"))` across trimmed URL. |
| `5` | `6` | `at_symbol_count` | `float` (`float64`) | `>= 0.0` | `float(safe_url.count("@"))` across trimmed URL. |
| `6` | `7` | `ip_literal` | `float` (`float64`) | `{0.0, 1.0}` | `1.0` if normalized domain is a valid IPv4 or IPv6 address literal (`ipaddress.ip_address`), else `0.0`. |
| `7` | `8` | `suspicious_keywords_count` | `float` (`float64`) | `0.0 .. 27.0` | Count of distinct matching entries from the exact 27-term `SUSPICIOUS_KEYWORDS` list in invisible-Unicode-stripped `(url + " " + dom_text).lower()`. |
| `8` | `9` | `shannon_entropy` | `float` (`float64`) | `>= 0.0` | Character-level Shannon entropy $-\sum p \log_2(p)$ of trimmed `url` (`0.0` if empty). |
| `9` | `10` | `levenshtein_min_distance` | `float` (`float64`) | `>= 0.0` | Minimum Levenshtein edit distance between main domain label (and Punycode/NFKC/homoglyph-folded skeleton) and the 20 `TOP_BRANDS`. Forced to `>= 1.0` if non-ASCII/invisible-Unicode/homoglyph obfuscation yields skeleton distance `0`. |
| `10` | `11` | `whois_age_days` | `float` (`float64`) | `>= 0.0` | Uses `max(0, int(whois_age_override))` if provided; else live WHOIS lookup via `python-whois` (`timeout_sec=3.0`, `3600s` TTL cache) when `use_whois=True`; else `0.0`. Lookup errors/timeouts degrade to `0.0`. |
| `11` | `12` | `form_count` | `float` (`float64`) | `>= 0.0` | `float(len(form_actions))` (all `<form action=...>` entries, not only cross-origin ones). |
| `12` | `13` | `cross_origin_form_count` | `float` (`float64`) | `>= 0.0` | Count of `form_actions` starting with `http://`, `https://`, or `//` whose normalized domain differs from page `domain` (when `domain` is non-empty). |
| `13` | `14` | `has_password_field` | `float` (`float64`) | `{0.0, 1.0}` | `1.0` if regex `_PASSWORD_INPUT_RE` matches `<input ... type=password | name=pass|password>` in `dom_text`, else `0.0`. |
| `14` | `15` | `has_upi_form` | `float` (`float64`) | `{0.0, 1.0}` | `1.0` if `_UPI_DOM_RE` matches `dom_text` OR `"upi://"` in `url.lower()` OR `"upi"` in any `form_actions` string, else `0.0`. |
| `15` | `16` | `qr_upi_amount` | `float` (`float64`) | `>= 0.0` | Non-negative finite float parsed from `am` query parameter in `upi://pay` (`qr_data`) or fallback `qr_data["am"]`, else `0.0`. |
| `16` | `17` | `qr_upi_payee_domain_match` | `float` (`float64`) | `{0.0, 1.0}` | `1.0` if extracted UPI VPA (`pa`) token or prefix matches main domain label (`len >= 2`), else `0.0`. |
| `17` | `18` | `redirect_count` | `float` (`float64`) | `>= 0.0` | `float(max(0, int(redirect_count)))`. |

---

## 2. Canonical Reference Lists (Locked with Model Bundle)

### 2.1 `TOP_BRANDS` (Exact 20 Entries)
`["google", "facebook", "amazon", "microsoft", "apple", "paypal", "netflix", "instagram", "whatsapp", "linkedin", "sbi", "hdfc", "icici", "axis", "kotak", "paytm", "phonepe", "googlepay", "amazonpay", "bhim"]`

### 2.2 `SUSPICIOUS_KEYWORDS` (Exact 27 Entries)
`["login", "verify", "update", "secure", "account", "banking", "password", "otp", "kyc", "upi", "confirm", "validate", "authenticate", "credential", "wallet", "refund", "cashback", "reward", "bonus", "urgent", "immediate", "action required", "suspended", "blocked", "limited", "restricted", "unusual activity"]`

---

## 3. Binary Class Mapping & Probability Semantics

Verified from `model.classes_` (`[0, 1]`), `train_model.py`, `ml_interface.py`, and `metadata.json`:

| Class Integer | Semantic Meaning | `predict_proba` Column | `MLInterface` Display Label |
| :---: | :--- | :---: | :--- |
| `0` | **Benign** | `probs[0][0]` | `"SAFE"` (only when `risk_probability < 0.5`) |
| `1` | **Phishing / Quishing** | `probs[0][1]` (`risk_probability`) | `"PHISHING"` (when `risk_probability >= 0.5`) |

- `risk_probability` is strictly `P(class == 1)` (phishing probability) clamped to `[0.0, 1.0]` and rounded to 6 decimals.
- `risk_score_100` is `round(bounded_prob * 100)` (`0..100`).
- **Train-Serve Skew Guard for Backend Callers:**
  - Feature `14` (`has_password_field`) scans HTML `<input ...>` tags in `dom_text`, and feature `12` (`form_count`) counts entries in `form_actions`. Backend callers MUST pass raw/structural HTML `<form>`/`<input>` snippets as `dom_text` (not plain text only) and **all** form action strings (not only external ones) to avoid undercounting features `12` and `14`.
  - Backend callers MUST pass `use_whois=False` if low-latency synchronous scanning (`<5 ms`) is required, or accept up to `3.0 s` bounded WHOIS timeout on cache miss when `use_whois=True`.
