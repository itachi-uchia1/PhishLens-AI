# PhishLens AI — Week 4 Stage 1 Evaluation & Resilience Benchmark

## (a) Stage 1 ML Benchmark Metrics & Latency (100 Unseen Synthetic Samples)

| Metric | Value |
| :--- | :--- |
| Accuracy | `1.0000` (100.00%) |
| Precision | `1.0000` |
| Recall | `1.0000` (100.00%) |
| F1-Score | `1.0000` |
| ROC-AUC | `1.0000` |
| False Positive Rate (FPR) | `0.0000` (0.00%) |
| Mean End-to-End Latency | `7.353 ms` |
| P50 Latency | `7.202 ms` |
| P95 Latency | `8.303 ms` |
| Max Latency | `10.422 ms` |

## (b) Attack Category Breakdown

| Category | Samples | Correctly Classified | Detection / Specificity Rate |
| :--- | :---: | :---: | :---: |
| Standard Phishing | 35 | 35 | `100.00%` |
| UPI Quishing Traps | 15 | 15 | `100.00%` |
| Legitimate Sites (Specificity) | 50 | 50 | `100.00%` |

## (c) Sanitizer Prompt-Injection & PII Resilience (10/10 Passed)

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

## (d) Active Model Metadata

| Field | Value |
| :--- | :--- |
| Version | `v1` |
| SHA-256 | `58c8614d8cdb6b88e5773722d0ca866eb59cc0b0b72172c06e4106f470be07c3` |
| scikit-learn Version | `1.9.1` |
| Python Version (Trained) | `3.14.7` |
| Features | `18` |
