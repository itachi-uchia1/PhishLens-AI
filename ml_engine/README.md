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
│   └── sample_io.json            # Reproducible I/O fixtures for v1 MLInterface & sanitizer
├── data/                         # Generated datasets, benchmark_100.csv, mock SQLite DB
├── models/                       # Active model.pkl, feature_names.json, metadata.json, archive/
├── reports/                      # Confusion matrices, feature importance plots, benchmark_results.md
├── scripts/
│   ├── ml_interface.py           # Fail-closed Stage 1 MLInterface inference adapter
│   ├── feature_extraction.py     # Shared 18-feature extractor (zero train-serve skew)
│   ├── sanitizer.py              # Hidden-text prompt-injection stripper & PII redactor
│   ├── dataset_builder.py        # Deterministic 4,000-row dataset builder + external CSV merge
│   ├── train_model.py            # Stratified 80/20 Random Forest trainer & bundle exporter
│   ├── seed_mock_feedback_db.py  # Mock Backend SQLite seeder (16 scans, 12 feedback rows)
│   ├── feedback_manager.py       # Non-intrusive review queue, gated retrain & rollback CLI
│   └── benchmark.py              # v1 Synthetic Baseline: 100-sample ML & 10-case sanitizer benchmark
└── tests/                        # Pytest unit and contract test suite
```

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
# Build deterministic 4,000-row starter dataset (optionally pass --external-csv <path>)
python -m scripts.dataset_builder

# Train Stage 1 Random Forest and export models/ bundle + reports/ charts
python -m scripts.train_model

# Seed local mock SQLite database (data/phishlens_mock.db)
python -m scripts.seed_mock_feedback_db

# Inspect feedback queue, approve/reject reports, run gated retrain, or rollback
python -m scripts.feedback_manager status --db data/phishlens_mock.db
python -m scripts.feedback_manager review --db data/phishlens_mock.db
python -m scripts.feedback_manager retrain --db data/phishlens_mock.db
python -m scripts.feedback_manager rollback --version v1

# Run v1 Synthetic Baseline (100-sample Stage 1 ML + 10-case Sanitizer benchmark)
python -m scripts.benchmark
```

## Quality Gates & Contract Tests

```powershell
pytest tests/test_ml_interface.py -v
pytest --cov=scripts --cov-report=term-missing
ruff check scripts/ tests/
mypy scripts/
```
