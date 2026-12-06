"""Offline pytest suite for real-world dataset integration, zero-leakage CV, and v2 training."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from pathlib import Path
from typing import Any

import pandas as pd
import pytest

from scripts import fetch_real_datasets
from scripts.benchmark import run_benchmark
from scripts.dataset_builder import build_dataset
from scripts.feature_extraction import extract_registered_domain
from scripts.feedback_manager import rollback_model
from scripts.fetch_real_datasets import (
    HELD_OUT_INDIAN_PORTALS,
    INDIAN_PORTAL_PATHS,
    OPENPHISH_FEED_URL,
    TRANCO_ZIP_URL,
    URLHAUS_ONLINE_URL,
    URLHAUS_RECENT_URL,
    fetch_and_export,
    format_benign_urls_with_path_balance,
    parse_feed_urls,
    sample_malicious_urls,
)
from scripts.train_model import parse_version_number, train_and_export

_ML_ENGINE_ROOT = Path(__file__).resolve().parents[1]


def _make_tranco_zip(domains: list[str]) -> bytes:
    """Create an in-memory Tranco-style rank,domain CSV ZIP archive."""
    buf = io.BytesIO()
    csv_lines = [f"{idx},{dom}" for idx, dom in enumerate(domains, start=1)]
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("top-1m.csv", "\n".join(csv_lines) + "\n")
    return buf.getvalue()


def test_feed_parser_dedup_comment_stripping_and_host_stratification() -> None:
    """Verify comment stripping, non-HTTP skipping, deduplication, and host diversity."""
    raw_feed = (
        "# Abuse.ch comment header\n"
        "\n"
        "   https://Evil-Phish.example/login   \n"
        "https://evil-phish.example/login\n"
        "javascript:alert(1)\n"
        "ftp://files.example.org/payload.exe\n"
        "http://203.0.113.10/bin.sh\n"
        "# inline comment\n"
        "not a valid url\n"
        "HTTPS://PAYPAL-KYC.example.xyz:443/verify?id=1\n"
    )
    parsed = parse_feed_urls(raw_feed)
    assert parsed == [
        "https://evil-phish.example/login",
        "http://203.0.113.10/bin.sh",
        "https://paypal-kyc.example.xyz/verify?id=1",
    ]

    op_urls = ["https://op-one.com/signin", "https://op-two.org/auth"]
    # Dominated host has 20 URLs, while 4 other distinct domains have 1 each.
    uh_urls = [f"https://flood.badhost.net/drop/{i}" for i in range(20)] + [
        f"https://distinct-{j}.com/panel" for j in range(4)
    ]
    sampled = sample_malicious_urls(op_urls, uh_urls, max_total=7, seed=42)
    assert len(sampled) == 7
    assert sampled[0] == ("https://op-one.com/signin", "openphish")
    assert sampled[1] == ("https://op-two.org/auth", "openphish")
    uh_picked = [u for u, src in sampled if src == "urlhaus"]
    distinct_uh_hosts = {extract_registered_domain(u) for u in uh_picked}
    # All 5 unique hosts must be represented before repeating the noisy host.
    assert len(distinct_uh_hosts) == 5


def test_deterministic_path_balancing_and_offline_fetch_zero_domain_overlap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify ~40/60 path balance, URLhaus fallback, and zero train/benchmark overlap."""
    domains = [f"legit-site-{i}.example.org" for i in range(100)]
    balanced_a = format_benign_urls_with_path_balance(domains, root_ratio=0.40, seed=42)
    balanced_b = format_benign_urls_with_path_balance(domains, root_ratio=0.40, seed=42)
    assert balanced_a == balanced_b
    root_count = sum(1 for u in balanced_a if u.endswith("/") and "?" not in u)
    assert root_count == 40

    # Mock all HTTP requests offline; force URLHAUS_RECENT_URL failure to test ONLINE fallback.
    openphish_text = "\n".join(
        [f"https://op-lure-{i}.xyz/verify" for i in range(15)]
    )
    urlhaus_text = "# comment\n" + "\n".join(
        [f"http://uh-host-{i}.club/gate/login" for i in range(60)]
    )
    # Include both HELD_OUT_INDIAN_PORTALS and malicious domains in mock Tranco to test filtering.
    tranco_domains = [
        "sbi.co.in",
        "hdfcbank.com",
        "op-lure-1.xyz",
        *[f"clean-org-{i}.com" for i in range(120)],
    ]
    tranco_zip = _make_tranco_zip(tranco_domains)

    calls: list[str] = []

    def _mock_download(url: str, timeout: float = 30.0) -> bytes:
        calls.append(url)
        if url == OPENPHISH_FEED_URL:
            return openphish_text.encode("utf-8")
        if url == URLHAUS_RECENT_URL:
            raise TimeoutError("simulated timeout")
        if url == URLHAUS_ONLINE_URL:
            return urlhaus_text.encode("utf-8")
        if url == TRANCO_ZIP_URL:
            return tranco_zip
        raise AssertionError(f"Unexpected URL fetch attempt: {url}")

    monkeypatch.setattr(fetch_real_datasets, "_download_bytes", _mock_download)

    out_dir = tmp_path / "external"
    summary = fetch_and_export(
        output_dir=out_dir,
        max_malicious=75,
        max_benign=110,
        holdout_per_class=50,
        seed=42,
    )

    assert URLHAUS_RECENT_URL in calls
    assert URLHAUS_ONLINE_URL in calls
    assert summary["domain_overlap_count"] == 0
    assert summary["feeds"]["secondary_phishing_feed"] == URLHAUS_ONLINE_URL

    train_df = pd.read_csv(out_dir / "real_urls_train.csv")
    bench_df = pd.read_csv(out_dir / "benchmark_real_500.csv")
    assert set(train_df.columns) == {"url", "label", "source"}
    assert set(bench_df.columns) == {"url", "label", "source"}

    train_regs = {extract_registered_domain(str(u)) for u in train_df["url"]}
    bench_regs = {extract_registered_domain(str(u)) for u in bench_df["url"]}
    assert train_regs & bench_regs == set()

    # None of HELD_OUT_INDIAN_PORTALS may leak into training URLs.
    assert train_regs & set(HELD_OUT_INDIAN_PORTALS) == set()
    portal_rows = bench_df[bench_df["source"] == "indian_portal"]
    assert len(portal_rows) == len(HELD_OUT_INDIAN_PORTALS)
    for portal_url in portal_rows["url"]:
        assert any(str(portal_url).endswith(p) for p in INDIAN_PORTAL_PATHS)


def test_hybrid_exclude_cv_preserves_v1_archive_and_rollback(tmp_path: Path) -> None:
    """Verify --exclude-csv strips held-out domains, 5-fold CV works, v1 stays untouched."""
    ext_train_csv = tmp_path / "real_urls_train.csv"
    ext_bench_csv = tmp_path / "benchmark_real_500.csv"

    pd.DataFrame(
        [
            {"url": f"https://tranco-benign-{i}.org/portal/help", "label": 0, "source": "tranco"}
            for i in range(60)
        ]
        + [
            {"url": f"https://urlhaus-bad-{i}.xyz/signin", "label": 1, "source": "urlhaus"}
            for i in range(60)
        ]
    ).to_csv(ext_train_csv, index=False)

    # Include Indian portal domains AND an explicit leakage sentinel domain in exclude benchmark.
    pd.DataFrame(
        [
            {"url": "https://sbi.co.in/login", "label": 0, "source": "indian_portal"},
            {"url": "https://hdfcbank.com/portal", "label": 0, "source": "indian_portal"},
            {"url": "https://paytm.com/portal/login", "label": 0, "source": "indian_portal"},
            {"url": "https://tranco-benign-0.org/portal/help", "label": 0, "source": "tranco"},
            {"url": "https://sub.tranco-benign-1.org/login", "label": 0, "source": "tranco"},
            {"url": "https://urlhaus-bad-0.xyz/signin", "label": 1, "source": "urlhaus"},
        ]
    ).to_csv(ext_bench_csv, index=False)

    dataset_csv = tmp_path / "dataset.csv"
    merged_df = build_dataset(
        output_path=dataset_csv,
        n_per_class=120,
        seed=42,
        external_csv=ext_train_csv,
        exclude_csv=ext_bench_csv,
    )

    train_regs = {extract_registered_domain(str(u)) for u in merged_df["url"]}
    bench_regs = {
        extract_registered_domain(str(u))
        for u in pd.read_csv(ext_bench_csv)["url"]
    }
    assert train_regs & bench_regs == set()
    assert "tranco" in set(merged_df["source"])
    assert "urlhaus" in set(merged_df["source"])

    models_dir = tmp_path / "models"
    reports_dir = tmp_path / "reports"
    assert parse_version_number("v2") == 2

    # First export synthetic v1, record digest, then train v2 and ensure v1 archive stays intact.
    res_v1 = train_and_export(
        data_path=dataset_csv,
        models_dir=models_dir,
        reports_dir=reports_dir,
        version="v1",
        seed=42,
    )
    v1_archive = Path(res_v1["archive_model_path"])
    v1_digest_before = hashlib.sha256(v1_archive.read_bytes()).hexdigest()

    res_v2 = train_and_export(
        data_path=dataset_csv,
        models_dir=models_dir,
        reports_dir=reports_dir,
        version="v2",
        seed=42,
    )
    meta_v2 = res_v2["metadata"]
    v1_digest_after = hashlib.sha256(v1_archive.read_bytes()).hexdigest()
    assert v1_digest_before == v1_digest_after
    assert meta_v2["version"] == "v2"
    assert meta_v2["domain_overlap_count"] == 0
    assert meta_v2["cv_folds"] == 5
    for key in (
        "cv_accuracy_mean",
        "cv_accuracy_std",
        "cv_f1_mean",
        "cv_roc_auc_mean",
        "cv_fpr_mean",
    ):
        assert 0.0 <= float(meta_v2[key]) <= 1.0
    assert meta_v2["dataset_breakdown"]["real_count"] >= 115
    assert meta_v2["dataset_breakdown"]["synthetic_count"] >= 200

    # Verify benchmark.py evaluates optional real holdout CSV and writes report cleanly.
    bench_res = run_benchmark(
        benchmark_csv=tmp_path / "bench_100.csv",
        models_dir=models_dir,
        reports_dir=reports_dir,
        real_benchmark_csv=ext_bench_csv,
    )
    assert bench_res["real_holdout"] is not None
    assert bench_res["real_holdout"]["indian_portal"]["total"] == 3
    report_md = Path(bench_res["report_path"]).read_text(encoding="utf-8")
    assert "Real-World Holdout (Unseen OpenPhish/URLhaus + Tranco/Indian Portals)" in report_md
    assert "Indian Portal Benign Specificity / FPR" in report_md

    # Verify feedback_manager rollback v2 -> v1 still works cleanly.
    rb: dict[str, Any] = rollback_model(
        version="v1",
        models_dir=models_dir,
    )
    assert rb["version"] == "v1"
    active_meta = json.loads((models_dir / "metadata.json").read_text(encoding="utf-8"))
    assert active_meta["version"] == "v1"
    assert active_meta["sha256"] == v1_digest_before


# Coded so far: Offline pytest coverage for feed parsing, URLhaus stratification, path balancing, zero-overlap exclusion, 5-fold CV, real benchmark, and v2->v1 rollback.
