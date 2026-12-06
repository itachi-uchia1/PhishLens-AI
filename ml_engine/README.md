# PhishLens AI — `ml_engine/` (Member 2: ML Engineer)

Stage 1 Random Forest phishing/quishing classifier, dedicated fail-closed inference adapter (`MLInterface`), HTML/CSS anti-prompt-injection & PII sanitizer, SQLite Human-in-the-Loop feedback manager (Stage 7: LEARN), and 100-sample evaluation benchmark for PhishLens AI v2.

Governed by [.agents/skills/phishlens-plug-and-play/SKILL.md](../.agents/skills/phishlens-plug-and-play/SKILL.md) and [AGENTS.md](AGENTS.md).

## Folder Structure

```text
ml_engine/
├── AGENTS.md                     # Module contracts, feature schema, and safety rules
├── HANDOFF.md                    # Integration guide for Member 1 (Backend) & Member 3 (Extension)
├── pyproject.toml                # Ruff, Mypy (py311), and Pytest configuration
├── requirements.txt              # Pinned runtime dependencies
├── requirements-dev.txt          # Pinned lint/type/test tools
├── contracts/
│   └── sample_io.json            # Reproducible I/O fixtures for v2 MLInterface & sanitizer
├── data/                         # Generated dataset.csv, benchmark_100.csv, mock DB (external/ gitignored)
├── demo_lab/                     # Standalone realistic HTML & UPI Quishing demo test fixtures
├── models/                       # Active v2 model.pkl, feature_names.json, metadata.json, archive/
├── reports/                      # Confusion matrices, feature importance plots, benchmark_results.md
├── scripts/
│   ├── ml_interface.py           # Fail-closed Stage 1 MLInterface inference adapter
│   ├── feature_extraction.py     # Shared 18-feature extractor + registered-domain grouping
│   ├── sanitizer.py              # Hidden-text prompt-injection stripper & PII redactor
│   ├── fetch_real_datasets.py    # Offline-safe OpenPhish, Phishing.Database/URLhaus & Tranco fetcher
│   ├── dataset_builder.py        # Hybrid dataset builder (synthetic + real + --exclude-csv)
│   ├── train_model.py            # 5-fold StratifiedGroupKFold Random Forest trainer & bundle exporter
│   ├── seed_mock_feedback_db.py  # Mock Backend SQLite seeder (16 scans, 12 feedback rows)
│   ├── feedback_manager.py       # Non-intrusive review queue, gated retrain & rollback CLI
│   ├── benchmark.py              # Synthetic DOM/UPI + Real-World Holdout + 16-case sanitizer benchmark
│   └── verify_my_part.py         # One-command 5-check standalone verifier & interactive sandbox
└── tests/                        # Pytest offline unit and contract test suite
```

## Active Production Model (`v2`) Summary

- **Model Bundle:** `ml_engine/models/model.pkl` (`v2`, SHA-256 `58ce25e576bce45cda75042c02026572ec9a6aca4f9fdbccd6c1e31a6a5122e7`; `archive/model_v1.pkl` preserved for rollback)
- **Training Corpus (`13,500` rows, `9,267` unique domains):** `9,500` real URLs (`237` OpenPhish + `4,513` Phishing.Database + `4,750` path-balanced Tranco Top-1M) + `4,000` synthetic HTML/DOM/UPI Quishing examples, strictly domain-disjoint from `data/external/benchmark_real_500.csv`.
- **5-Fold Domain-Grouped CV (`StratifiedGroupKFold`):** Accuracy `0.9279 +/- 0.0077`, F1 `0.9245`, ROC-AUC `0.9773`, FPR `0.0277`.
- **Real-World Holdout (`500` unseen URLs):** Accuracy `0.8800`, Precision `0.9847`, F1 `0.8655`, ROC-AUC `0.9474`, FPR `0.0120`; **Indian Bank/Gov/UPI Portals:** `40/40` (`100.00%` Specificity, `0.00%` FPR), Stage 1 P95 latency `20.980 ms`.
- **Synthetic DOM/UPI Baseline (`100` unseen samples) & Sanitizer:** Accuracy `0.9800`, UPI Quishing Recall `100.00%`, Sanitizer Resilience `16/16 (100%)`.

## Quickstart Setup

From the repository root:

```powershell
# Activate existing virtual environment and install dependencies
.\.venv\Scripts\Activate.ps1
uv pip install -r ml_engine/requirements-dev.txt
```

## CLI Commands Reference

Run from inside `ml_engine/` with `.venv` activated:

```powershell
# 1. Safely fetch public feeds into gitignored data/external/ (never opens phishing links)
python -m scripts.fetch_real_datasets

# 2. Build zero-leakage hybrid 13,500-row dataset excluding held-out benchmark domains
python -m scripts.dataset_builder --external-csv data/external/real_urls_train.csv --exclude-csv data/external/benchmark_real_500.csv

# 3. Train Stage 1 Random Forest v2 with 5-fold StratifiedGroupKFold CV & export bundle
python -m scripts.train_model --version v2

# 4. Run Synthetic DOM/UPI + Real-World Holdout + Sanitizer benchmark
python -m scripts.benchmark

# Seed local mock SQLite database (data/phishlens_mock.db) and exercise Stage 7 feedback loop
python -m scripts.seed_mock_feedback_db
python -m scripts.feedback_manager status --db data/phishlens_mock.db
python -m scripts.feedback_manager review --db data/phishlens_mock.db
python -m scripts.feedback_manager retrain --db data/phishlens_mock.db
python -m scripts.feedback_manager rollback --version v1
```

## Quality Gates & Contract Tests

```powershell
pytest tests/test_ml_interface.py -v
pytest --cov=scripts --cov-report=term-missing
ruff check scripts/ tests/
mypy scripts/
```

## One-Command Solo Verification & Demo

Run from inside `ml_engine/` with `.venv` activated (zero backend or extension needed; uses an isolated temporary workspace for fail-closed and Stage 7 feedback checks):

```powershell
# Automated 5-check PASS/FAIL scorecard + demo_lab/ breakdown
python -m scripts.verify_my_part

# Interactive sandbox to inspect custom URLs, HTML snippets, and upi:// QR payloads
python -m scripts.verify_my_part --interactive
```
