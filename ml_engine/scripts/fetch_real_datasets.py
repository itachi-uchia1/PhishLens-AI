"""Offline-safe public threat feed & Tranco Top-1M dataset fetcher for PhishLens AI v2.

Downloads only public threat feed text lists (OpenPhish, URLhaus) and the
Tranco Top-1M ZIP archive, never opening or crawling individual phishing URLs.
Applies deterministic anti-bias path balancing, removes held-out real Indian
portal domains from training splits, and exports domain-disjoint train/benchmark
CSVs plus provenance metadata under ml_engine/data/external/ (gitignored).
Python 3.11+ compatible.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import random
import urllib.error
import urllib.request
import zipfile
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from scripts.feature_extraction import extract_domain, extract_registered_domain

_ML_ENGINE_ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_EXTERNAL_DIR = _ML_ENGINE_ROOT / "data" / "external"

OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
URLHAUS_RECENT_URL = "https://urlhaus.abuse.ch/downloads/text_recent/"
URLHAUS_ONLINE_URL = "https://urlhaus.abuse.ch/downloads/text_online/"
PHISHING_DATABASE_ACTIVE_URL = (
    "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/"
    "phishing-links-ACTIVE.txt"
)
PHISHUNT_FEED_URL = "https://raw.githubusercontent.com/phishunt/feed/main/feed.txt"
TRANCO_ZIP_URL = "https://tranco-list.eu/top-1m.csv.zip"

_ALLOWED_FEED_HOSTS: frozenset[str] = frozenset(
    {"openphish.com", "urlhaus.abuse.ch", "tranco-list.eu", "raw.githubusercontent.com"}
)
_ALLOWED_RAW_GITHUB_PREFIXES: tuple[str, ...] = (
    "/Phishing-Database/Phishing.Database/",
    "/phishunt/feed/",
)

HELD_OUT_INDIAN_PORTALS: tuple[str, ...] = (
    "sbi.co.in",
    "onlinesbi.sbi",
    "hdfcbank.com",
    "icicibank.com",
    "axisbank.com",
    "kotak.com",
    "pnbindia.in",
    "bankofbaroda.in",
    "canarabank.com",
    "unionbankofindia.co.in",
    "idfcfirstbank.com",
    "indusind.com",
    "npci.org.in",
    "bhimupi.org.in",
    "razorpay.com",
    "paytm.com",
    "phonepe.com",
    "cred.club",
    "zerodha.com",
    "groww.in",
    "uidai.gov.in",
    "incometax.gov.in",
    "irctc.co.in",
    "digilocker.gov.in",
    "parivahan.gov.in",
    "epfindia.gov.in",
    "passportindia.gov.in",
    "gst.gov.in",
    "mygov.in",
    "india.gov.in",
    "makautexam.net",
    "nptel.ac.in",
    "nta.ac.in",
    "iitb.ac.in",
    "ugc.ac.in",
    "flipkart.com",
    "amazon.in",
    "myntra.com",
    "zomato.com",
    "licindia.in",
)

# Realistic benign auth, documentation, and checkout paths (~60% of Tranco benign URLs).
BENIGN_REALISTIC_PATHS: tuple[str, ...] = (
    "/login",
    "/account/signin",
    "/dashboard",
    "/docs/overview",
    "/products/view?id=4821&ref=home",
    "/portal/help",
    "/checkout/pay",
    "/support/verify-status",
    "/auth/session",
    "/services/status",
    "/profile/settings",
    "/search?q=overview&page=2",
)

# Realistic /login and /portal paths used for the 40 held-out real Indian portals.
INDIAN_PORTAL_PATHS: tuple[str, ...] = (
    "/login",
    "/portal",
    "/portal/login",
    "/account/login",
    "/portal/services",
    "/signin",
    "/portal/help",
    "/netbanking/login",
)

_USER_AGENT = "PhishLens-Research-FeedFetcher/2.0"


def _download_bytes(url: str, timeout: float = 300.0) -> bytes:
    """Safely download raw feed bytes only from allowlisted HTTPS threat/ranking hosts."""
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    allowed_raw = host != "raw.githubusercontent.com" or parsed.path.startswith(
        _ALLOWED_RAW_GITHUB_PREFIXES
    )
    if parsed.scheme != "https" or host not in _ALLOWED_FEED_HOSTS or not allowed_raw:
        msg = f"Refusing non-feed download URL: {url}"
        raise ValueError(msg)

    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        content_len_hdr = resp.headers.get("Content-Length")
        total_len = int(content_len_hdr) if content_len_hdr and content_len_hdr.isdigit() else 0
        if total_len and total_len <= 1_048_576:
            return bytes(resp.read())

        chunks: list[bytes] = []
        downloaded = 0
        next_report_mb = 2
        while True:
            chunk = resp.read(524_288)
            if not chunk:
                break
            chunks.append(chunk)
            downloaded += len(chunk)
            if downloaded >= next_report_mb * 1_048_576:
                mb_done = downloaded / 1_048_576
                if total_len:
                    pct = (downloaded / total_len) * 100.0
                    print(f"[fetch]   downloaded {mb_done:.1f} MB ({pct:.0f}%)", flush=True)
                else:
                    print(f"[fetch]   downloaded {mb_done:.1f} MB", flush=True)
                next_report_mb += 2
        return b"".join(chunks)


def normalize_http_url(raw_url: str) -> str:
    """Normalize an HTTP/HTTPS URL cleanly for deduplication; return '' if invalid."""
    if not isinstance(raw_url, str):
        return ""
    candidate = raw_url.strip()
    if not candidate or candidate.startswith("#") or any(ch.isspace() for ch in candidate):
        return ""
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return ""

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        return ""

    try:
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except ValueError:
        return ""

    if not host or "." not in host:
        return ""

    netloc = f"[{host}]" if ":" in host else host
    if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{netloc}:{port}"

    path = parsed.path or "/"
    return urlunsplit((scheme, netloc, path, parsed.query, ""))


def parse_feed_urls(
    raw_text: str,
    max_raw_candidates: int | None = None,
    seed: int = 42,
) -> list[str]:
    """Parse plain-text feed lines, strip # comments, keep valid http/https URLs, dedup."""
    raw_lines = [
        line.strip()
        for line in raw_text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if max_raw_candidates is not None and len(raw_lines) > max_raw_candidates:
        rng = random.Random(seed)
        raw_lines = rng.sample(raw_lines, max_raw_candidates)

    seen: set[str] = set()
    urls: list[str] = []
    for cleaned in raw_lines:
        normalized = normalize_http_url(cleaned)
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        urls.append(normalized)
    return urls


def _stratified_host_sample(
    urls: list[str],
    limit: int,
    seed: int = 42,
) -> list[str]:
    """Sample up to `limit` URLs round-robin across distinct hosts for diversity."""
    if limit <= 0 or not urls:
        return []
    rng = random.Random(seed)
    by_host: dict[str, list[str]] = defaultdict(list)
    for url in urls:
        host = extract_domain(url) or url
        by_host[host].append(url)

    hosts = sorted(by_host.keys())
    rng.shuffle(hosts)
    for host in hosts:
        rng.shuffle(by_host[host])

    selected: list[str] = []
    round_idx = 0
    while len(selected) < limit:
        added_in_round = False
        for host in hosts:
            host_urls = by_host[host]
            if round_idx < len(host_urls):
                selected.append(host_urls[round_idx])
                added_in_round = True
                if len(selected) >= limit:
                    break
        if not added_in_round:
            break
        round_idx += 1
    return selected


def sample_malicious_urls(
    openphish_urls: list[str],
    urlhaus_urls: list[str],
    max_total: int = 5000,
    excluded_domains: set[str] | None = None,
    seed: int = 42,
    secondary_source: str = "urlhaus",
) -> list[tuple[str, str]]:
    """Prioritize OpenPhish URLs, then fill up to `max_total` via stratified secondary hosts."""
    excluded = excluded_domains or set()
    seen_urls: set[str] = set()
    selected: list[tuple[str, str]] = []

    def _is_excluded(url: str) -> bool:
        reg = extract_registered_domain(url)
        dom = extract_domain(url)
        return not reg or reg in excluded or dom in excluded

    filtered_openphish = [u for u in openphish_urls if not _is_excluded(u)]
    if len(filtered_openphish) > max_total:
        filtered_openphish = _stratified_host_sample(filtered_openphish, max_total, seed=seed)

    for url in filtered_openphish:
        if url not in seen_urls:
            seen_urls.add(url)
            selected.append((url, "openphish"))

    remaining = max_total - len(selected)
    if remaining > 0:
        urlhaus_candidates = [
            u for u in urlhaus_urls if u not in seen_urls and not _is_excluded(u)
        ]
        for url in _stratified_host_sample(urlhaus_candidates, remaining, seed=seed + 1):
            if url not in seen_urls:
                seen_urls.add(url)
                selected.append((url, secondary_source))

    return selected


def parse_tranco_zip(zip_bytes: bytes, max_domains: int = 250_000) -> list[str]:
    """Extract normalized domains cleanly from Tranco Top-1M CSV inside ZIP archive."""
    domains: list[str] = []
    seen_domains: set[str] = set()
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        csv_names = [name for name in zf.namelist() if name.lower().endswith(".csv")]
        if not csv_names:
            msg = "Tranco ZIP archive contains no CSV file."
            raise ValueError(msg)
        with zf.open(csv_names[0], "r") as raw_member:
            text_stream = io.TextIOWrapper(raw_member, encoding="utf-8", errors="ignore")
            reader = csv.reader(text_stream)
            for row in reader:
                if not row:
                    continue
                candidate = (row[1] if len(row) >= 2 else row[0]).strip().lower().rstrip(".")
                if candidate.startswith("www.") and len(candidate) > 4:
                    candidate = candidate[4:]
                if not candidate or "." not in candidate or any(ch.isspace() for ch in candidate):
                    continue
                dom = (
                    candidate
                    if candidate.isascii() and "://" not in candidate and ":" not in candidate
                    else extract_domain(candidate)
                )
                if not dom or "." not in dom:
                    continue
                if dom not in seen_domains:
                    seen_domains.add(dom)
                    domains.append(dom)
                    if len(domains) >= max_domains:
                        break
    return domains


def sample_tranco_domains(
    tranco_domains: list[str],
    malicious_domains: set[str],
    excluded_domains: set[str],
    max_total: int = 5000,
    seed: int = 42,
) -> list[str]:
    """Select diverse Tranco domains disjoint from malicious and held-out Indian portals."""
    rng = random.Random(seed)
    blocked = malicious_domains | excluded_domains
    seen_reg: set[str] = set()
    eligible: list[str] = []
    for dom in tranco_domains:
        reg = extract_registered_domain(dom)
        if not reg or reg in blocked or dom in blocked or reg in seen_reg:
            continue
        seen_reg.add(reg)
        eligible.append(dom)

    if len(eligible) <= max_total:
        return eligible

    # Stratified sample: reserve up to ~12% multi-part TLDs (.co.in, .gov.in, .ac.in, .co.uk)
    # present in Tranco so multi-dot regional portals are well represented without eval leakage.
    multipart_suffixes = (
        ".co.in",
        ".gov.in",
        ".ac.in",
        ".nic.in",
        ".org.in",
        ".edu.in",
        ".net.in",
        ".co.uk",
        ".gov.uk",
        ".ac.uk",
        ".org.uk",
        ".com.au",
        ".gov.au",
        ".co.jp",
    )
    multipart_pool = [d for d in eligible if d.endswith(multipart_suffixes)]
    multipart_quota = min(len(multipart_pool), max(0, round(max_total * 0.12)))
    picked_multipart = (
        rng.sample(multipart_pool, multipart_quota) if multipart_quota > 0 else []
    )
    picked_set = set(picked_multipart)

    # Split remaining quota evenly between high-traffic top tier (<=15k) and rank tail (<=250k).
    remaining_target = max(0, max_total - len(picked_multipart))
    top_end = min(len(eligible), 15_000)
    tail_end = min(len(eligible), 250_000)
    top_pool = [d for d in eligible[:top_end] if d not in picked_set]
    tail_pool = [d for d in eligible[top_end:tail_end] if d not in picked_set]

    top_quota = min(len(top_pool), remaining_target // 2)
    picked_top = rng.sample(top_pool, top_quota) if len(top_pool) > top_quota else list(top_pool)

    remaining = remaining_target - len(picked_top)
    if len(tail_pool) >= remaining:
        picked_tail = rng.sample(tail_pool, remaining)
    else:
        picked_tail = list(tail_pool)
        still_needed = remaining - len(picked_tail)
        leftover_top = [d for d in top_pool if d not in set(picked_top)]
        picked_tail.extend(rng.sample(leftover_top, min(len(leftover_top), still_needed)))

    combined = picked_top + picked_tail + picked_multipart
    rng.shuffle(combined)
    return combined[:max_total]


def format_benign_urls_with_path_balance(
    domains: list[str],
    root_ratio: float = 0.40,
    seed: int = 42,
) -> list[str]:
    """Deterministically format ~40% root URLs and ~60% realistic benign paths/queries."""
    if not domains:
        return []
    rng = random.Random(seed)
    root_count = round(len(domains) * root_ratio)
    is_root_flags = ([True] * root_count) + ([False] * (len(domains) - root_count))
    rng.shuffle(is_root_flags)

    formatted: list[str] = []
    for dom, use_root in zip(domains, is_root_flags, strict=True):
        if use_root:
            formatted.append(f"https://{dom}/")
        else:
            path = rng.choice(BENIGN_REALISTIC_PATHS)
            formatted.append(f"https://{dom}{path}")
    return formatted


def _partition_disjoint_malicious(
    malicious_records: list[tuple[str, str]],
    holdout_target: int,
    seed: int,
) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """Split malicious URLs into domain-disjoint (train, benchmark) subsets."""
    rng = random.Random(seed)
    by_reg: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for url, src in malicious_records:
        reg = extract_registered_domain(url) or extract_domain(url) or url
        by_reg[reg].append((url, src))

    openphish_groups = [
        (reg, recs)
        for reg, recs in by_reg.items()
        if any(src == "openphish" for _, src in recs)
    ]
    urlhaus_groups = [
        (reg, recs)
        for reg, recs in by_reg.items()
        if all(src != "openphish" for _, src in recs)
    ]
    openphish_groups.sort(key=lambda item: (len(item[1]), item[0]))
    urlhaus_groups.sort(key=lambda item: (len(item[1]), item[0]))

    # Keep small/medium registered domain clusters first to avoid huge holdout overshoot.
    small_op = [g for g in openphish_groups if len(g[1]) <= 5]
    small_uh = [g for g in urlhaus_groups if len(g[1]) <= 5]
    rng.shuffle(small_op)
    rng.shuffle(small_uh)

    holdout_groups: list[tuple[str, list[tuple[str, str]]]] = []
    holdout_regs: set[str] = set()
    holdout_total = 0

    # Target ~15-20% of phishing holdout from OpenPhish when available, rest from URLhaus.
    op_quota = min(holdout_target // 4, sum(len(g[1]) for g in small_op))
    op_count = 0
    for reg, recs in small_op:
        if op_count >= op_quota or holdout_total + len(recs) > holdout_target:
            continue
        holdout_groups.append((reg, recs))
        holdout_regs.add(reg)
        op_count += len(recs)
        holdout_total += len(recs)

    for reg, recs in small_uh:
        if holdout_total >= holdout_target:
            break
        if holdout_total + len(recs) <= holdout_target:
            holdout_groups.append((reg, recs))
            holdout_regs.add(reg)
            holdout_total += len(recs)

    if holdout_total < holdout_target:
        leftover_groups = [
            (reg, recs)
            for reg, recs in sorted(by_reg.items())
            if reg not in holdout_regs
        ]
        rng.shuffle(leftover_groups)
        for reg, recs in leftover_groups:
            if holdout_total >= holdout_target:
                break
            take = recs[: holdout_target - holdout_total]
            holdout_groups.append((reg, take))
            holdout_regs.add(reg)
            holdout_total += len(take)

    benchmark_phish = [rec for _, recs in holdout_groups for rec in recs][:holdout_target]
    train_phish = [
        (url, src)
        for url, src in malicious_records
        if (extract_registered_domain(url) or extract_domain(url) or url) not in holdout_regs
    ]
    return train_phish, benchmark_phish


def _sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_url_csv(path: Path, rows: list[tuple[str, int, str]]) -> None:
    """Write (url, label, source) rows cleanly as UTF-8 CSV."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["url", "label", "source"])
        writer.writerows(rows)


def build_and_export_real_datasets(
    openphish_text: str,
    urlhaus_text: str,
    tranco_zip_bytes: bytes,
    output_dir: Path = _DEFAULT_EXTERNAL_DIR,
    max_malicious: int = 5000,
    max_benign: int = 5000,
    holdout_per_class: int = 250,
    seed: int = 42,
    urlhaus_feed_used: str = URLHAUS_RECENT_URL,
    secondary_source: str = "urlhaus",
) -> dict[str, Any]:
    """Process feed payloads into domain-disjoint train/benchmark CSVs + fetch_summary.json."""
    rng = random.Random(seed)
    indian_portal_regs = {
        extract_registered_domain(dom) or dom for dom in HELD_OUT_INDIAN_PORTALS
    }

    openphish_urls = parse_feed_urls(openphish_text)
    urlhaus_urls = parse_feed_urls(urlhaus_text, max_raw_candidates=100_000, seed=seed)
    malicious_records = sample_malicious_urls(
        openphish_urls=openphish_urls,
        urlhaus_urls=urlhaus_urls,
        max_total=max_malicious,
        excluded_domains=indian_portal_regs,
        seed=seed,
        secondary_source=secondary_source,
    )

    malicious_regs = {
        extract_registered_domain(url) or extract_domain(url)
        for url, _ in malicious_records
    } - {""}

    tranco_all = parse_tranco_zip(tranco_zip_bytes)
    sampled_tranco = sample_tranco_domains(
        tranco_domains=tranco_all,
        malicious_domains=malicious_regs,
        excluded_domains=indian_portal_regs,
        max_total=max_benign,
        seed=seed,
    )

    train_phish, benchmark_phish = _partition_disjoint_malicious(
        malicious_records=malicious_records,
        holdout_target=min(holdout_per_class, len(malicious_records)),
        seed=seed,
    )

    # Reserve unseen Tranco domains for the remainder of the 250 benign holdout rows.
    indian_holdout_urls: list[tuple[str, int, str]] = []
    for idx, portal_domain in enumerate(HELD_OUT_INDIAN_PORTALS):
        path = INDIAN_PORTAL_PATHS[idx % len(INDIAN_PORTAL_PATHS)]
        indian_holdout_urls.append((f"https://{portal_domain}{path}", 0, "indian_portal"))

    if len(indian_holdout_urls) > holdout_per_class:
        indian_holdout_urls = indian_holdout_urls[:holdout_per_class]

    tranco_holdout_needed = max(0, holdout_per_class - len(indian_holdout_urls))
    tranco_holdout_domains = sampled_tranco[:tranco_holdout_needed]
    tranco_train_domains = sampled_tranco[tranco_holdout_needed:]
    if len(train_phish) > 0 and len(tranco_train_domains) > len(train_phish):
        # Match malicious train count cleanly when abundant benign domains exist (~9,500 balanced).
        tranco_train_domains = tranco_train_domains[: len(train_phish)]

    tranco_holdout_urls = [
        (u, 0, "tranco")
        for u in format_benign_urls_with_path_balance(
            tranco_holdout_domains, root_ratio=0.40, seed=seed + 11
        )
    ]
    tranco_train_urls = [
        (u, 0, "tranco")
        for u in format_benign_urls_with_path_balance(
            tranco_train_domains, root_ratio=0.40, seed=seed
        )
    ]

    train_rows: list[tuple[str, int, str]] = [
        *[(url, 1, src) for url, src in train_phish],
        *tranco_train_urls,
    ]
    benchmark_rows: list[tuple[str, int, str]] = [
        *[(url, 1, src) for url, src in benchmark_phish],
        *indian_holdout_urls,
        *tranco_holdout_urls,
    ]
    rng.shuffle(train_rows)
    rng.shuffle(benchmark_rows)

    train_csv_path = output_dir / "real_urls_train.csv"
    benchmark_csv_path = output_dir / "benchmark_real_500.csv"
    summary_json_path = output_dir / "fetch_summary.json"

    _write_url_csv(train_csv_path, train_rows)
    _write_url_csv(benchmark_csv_path, benchmark_rows)

    train_domains = {
        extract_registered_domain(url) or extract_domain(url) for url, _, _ in train_rows
    } - {""}
    benchmark_domains = {
        extract_registered_domain(url) or extract_domain(url) for url, _, _ in benchmark_rows
    } - {""}
    overlap = sorted(train_domains & benchmark_domains)

    source_counts_train: dict[str, int] = defaultdict(int)
    for _, _, src in train_rows:
        source_counts_train[src] += 1

    source_counts_benchmark: dict[str, int] = defaultdict(int)
    for _, _, src in benchmark_rows:
        source_counts_benchmark[src] += 1

    root_benign_train = sum(1 for url, label, _ in train_rows if label == 0 and urlsplit(url).path in {"", "/"} and not urlsplit(url).query)
    pathed_benign_train = sum(1 for _, label, _ in train_rows if label == 0) - root_benign_train

    summary: dict[str, Any] = {
        "fetched_at": datetime.now(UTC).isoformat(),
        "feeds": {
            "openphish": OPENPHISH_FEED_URL,
            "secondary_phishing_feed": urlhaus_feed_used,
            "secondary_phishing_source": secondary_source,
            "tranco": TRANCO_ZIP_URL,
            "raw_openphish_valid_urls": len(openphish_urls),
            "raw_secondary_valid_urls": len(urlhaus_urls),
            "raw_tranco_domains": len(tranco_all),
        },
        "train_count": len(train_rows),
        "train_phishing_count": sum(1 for _, lbl, _ in train_rows if lbl == 1),
        "train_benign_count": sum(1 for _, lbl, _ in train_rows if lbl == 0),
        "benchmark_count": len(benchmark_rows),
        "benchmark_phishing_count": sum(1 for _, lbl, _ in benchmark_rows if lbl == 1),
        "benchmark_benign_count": sum(1 for _, lbl, _ in benchmark_rows if lbl == 0),
        "indian_portal_count": len(indian_holdout_urls),
        "unique_train_domains": len(train_domains),
        "unique_benchmark_domains": len(benchmark_domains),
        "domain_overlap_count": len(overlap),
        "source_counts_train": dict(sorted(source_counts_train.items())),
        "source_counts_benchmark": dict(sorted(source_counts_benchmark.items())),
        "path_balance_benign_train": {
            "root_urls": root_benign_train,
            "pathed_or_query_urls": pathed_benign_train,
        },
        "sha256": {
            "real_urls_train.csv": _sha256_file(train_csv_path),
            "benchmark_real_500.csv": _sha256_file(benchmark_csv_path),
        },
    }
    summary_json_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def _fetch_secondary_phishing_feed(timeout: float = 300.0) -> tuple[str, str, str]:
    """Fetch secondary phishing feed: URLhaus recent/online, then public Phishing.Database."""
    candidates: tuple[tuple[str, str], ...] = (
        (URLHAUS_RECENT_URL, "urlhaus"),
        (URLHAUS_ONLINE_URL, "urlhaus"),
        (PHISHING_DATABASE_ACTIVE_URL, "phishing_database"),
        (PHISHUNT_FEED_URL, "phishunt"),
    )
    last_error: Exception | None = None
    for feed_url, source_label in candidates:
        try:
            print(f"[fetch] Downloading secondary feed ({source_label}): {feed_url}", flush=True)
            text = _download_bytes(feed_url, timeout=timeout).decode("utf-8", errors="ignore")
            if text and any(
                line.strip() and not line.lstrip().startswith("#")
                for line in text.splitlines()[:200]
            ):
                return feed_url, source_label, text
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            print(f"[fetch] Feed unavailable ({feed_url}): {exc}", flush=True)
            last_error = exc
            continue
    msg = f"All secondary phishing feed downloads failed (last error: {last_error})"
    raise RuntimeError(msg)


def fetch_and_export(
    output_dir: Path = _DEFAULT_EXTERNAL_DIR,
    max_malicious: int = 5000,
    max_benign: int = 5000,
    holdout_per_class: int = 250,
    seed: int = 42,
    timeout: float = 300.0,
) -> dict[str, Any]:
    """Download public OpenPhish, URLhaus/Phishing.Database, and Tranco feeds and export datasets."""
    print(f"[fetch] Downloading OpenPhish: {OPENPHISH_FEED_URL}", flush=True)
    openphish_text = _download_bytes(OPENPHISH_FEED_URL, timeout=timeout).decode(
        "utf-8", errors="ignore"
    )
    secondary_url, secondary_source, secondary_text = _fetch_secondary_phishing_feed(
        timeout=timeout
    )
    print(f"[fetch] Downloading Tranco Top-1M ZIP: {TRANCO_ZIP_URL}", flush=True)
    tranco_zip_bytes = _download_bytes(TRANCO_ZIP_URL, timeout=timeout)
    print("[fetch] Parsing, deduplicating, and exporting datasets...", flush=True)
    return build_and_export_real_datasets(
        openphish_text=openphish_text,
        urlhaus_text=secondary_text,
        tranco_zip_bytes=tranco_zip_bytes,
        output_dir=output_dir,
        max_malicious=max_malicious,
        max_benign=max_benign,
        holdout_per_class=holdout_per_class,
        seed=seed,
        urlhaus_feed_used=secondary_url,
        secondary_source=secondary_source,
    )


def main() -> None:
    """CLI entry point to download public feeds and export real-world datasets."""
    parser = argparse.ArgumentParser(
        description="Fetch OpenPhish, URLhaus/Phishing.Database, and Tranco Top-1M feeds."
    )
    parser.add_argument("--output-dir", type=Path, default=_DEFAULT_EXTERNAL_DIR)
    parser.add_argument("--max-malicious", type=int, default=5000)
    parser.add_argument("--max-benign", type=int, default=5000)
    parser.add_argument("--holdout-per-class", type=int, default=250)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--timeout", type=float, default=300.0)
    args = parser.parse_args()

    summary = fetch_and_export(
        output_dir=args.output_dir,
        max_malicious=args.max_malicious,
        max_benign=args.max_benign,
        holdout_per_class=args.holdout_per_class,
        seed=args.seed,
        timeout=args.timeout,
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()

# Coded so far: Real-world OpenPhish, URLhaus, and Tranco Top-1M feed fetcher with domain-disjoint export.
