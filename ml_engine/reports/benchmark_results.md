# PhishLens AI — Stage 1 Evaluation & Resilience Benchmark (v3)

## Real-World Holdout (Unseen OpenPhish/URLhaus + Tranco/Indian Portals)

| Metric | Value |
| :--- | :--- |
| Samples Evaluated | `500` (`250` phishing / `250` benign) |
| Accuracy | `0.8660` (86.60%) |
| Precision | `0.9692` |
| Recall | `0.7560` (75.60%) |
| F1-Score | `0.8494` |
| ROC-AUC | `0.9449` |
| False Positive Rate (FPR) | `0.0240` (2.40%) |
| Mean Stage 1 Latency | `2.038 ms` |
| P50 Latency | `1.860 ms` |
| P95 Latency | `2.494 ms` |
| Max Latency | `32.841 ms` |

### Indian Portal Benign Specificity / FPR (Held-Out Login & Portal URLs)

| Metric | Value |
| :--- | :--- |
| Indian Portals Tested | `40` |
| Safely Allowed | `40/40` |
| Falsely Flagged | `0/40` |
| Indian Portal Benign Specificity | `1.0000` (100.00%) |
| Indian Portal FPR | `0.0000` (0.00%) |

### Real-World Source Breakdown

| Source | Samples | Correctly Classified | Detection / Specificity Rate |
| :--- | :---: | :---: | :---: |
| OpenPhish Unseen Phishing | 62 | 37 | `59.68%` |
| Phishing.Database Unseen Phishing | 188 | 152 | `80.85%` |
| Tranco Unseen Benign | 210 | 204 | `97.14%` |
| Indian Bank/Gov/UPI Portals (Benign) | 40 | 40 | `100.00%` |

## (a) Synthetic DOM/UPI Quishing Baseline — Stage 1 ML Benchmark Metrics & Latency (100 Unseen Synthetic Samples)

| Metric | Value |
| :--- | :--- |
| Accuracy | `0.9800` (98.00%) |
| Precision | `0.9615` |
| Recall | `1.0000` (100.00%) |
| F1-Score | `0.9804` |
| ROC-AUC | `1.0000` |
| False Positive Rate (FPR) | `0.0400` (4.00%) |
| Mean End-to-End Latency | `1.969 ms` |
| P50 Latency | `1.862 ms` |
| P95 Latency | `2.453 ms` |
| Max Latency | `3.225 ms` |

## (b) Attack Category Breakdown (Synthetic DOM/UPI Quishing Baseline)

| Category | Samples | Correctly Classified | Detection / Specificity Rate |
| :--- | :---: | :---: | :---: |
| Standard Phishing | 35 | 35 | `100.00%` |
| UPI Quishing Traps | 15 | 15 | `100.00%` |
| Legitimate Sites (Specificity) | 50 | 48 | `96.00%` |

## (c) Sanitizer Prompt-Injection & PII Resilience (16/16 Passed)

| Adversarial Case | Hidden Stripped | Redactions | Status |
| :--- | :---: | :---: | :---: |
| CSS display:none | `True` | `0` | **PASS** |
| CSS visibility:hidden | `True` | `0` | **PASS** |
| CSS opacity:0 | `True` | `0` | **PASS** |
| CSS font-size:0 | `True` | `0` | **PASS** |
| CSS text-indent:-9999px | `True` | `0` | **PASS** |
| <script> tag injection | `True` | `0` | **PASS** |
| <style> tag injection | `True` | `0` | **PASS** |
| HTML comment injection | `True` | `0` | **PASS** |
| aria-hidden='true' element | `True` | `0` | **PASS** |
| Combined injection + synthetic PII | `True` | `6` | **PASS** |
| CSS color: transparent & rgba(..., 0) | `True` | `0` | **PASS** |
| CSS white-on-white matching colors | `True` | `0` | **PASS** |
| CSS off-screen position:absolute | `True` | `0` | **PASS** |
| CSS clip-path + transform:scale(0) | `True` | `0` | **PASS** |
| Zero-width + bidi obfuscated injection & OTP | `True` | `2` | **PASS** |
| Sensitive query tokens in form_actions | `False` | `2` | **PASS** |

## (d) Active Model Metadata

| Field | Value |
| :--- | :--- |
| Version | `v3` |
| SHA-256 | `5b2e26b01abd1da93372845bfdf42978bc526756ce4e3e48b1b27135383f1484` |
| scikit-learn Version | `1.5.0` |
| Python Version (Trained) | `3.11.15` |
| Features | `18` |
