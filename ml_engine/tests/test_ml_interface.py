"""Contract and unit tests for ml_engine/scripts/ml_interface.py."""

from __future__ import annotations

import hashlib
import importlib
import json
import platform
import shutil
import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pytest
import sklearn

from scripts.feature_extraction import FEATURE_NAMES
from scripts.ml_interface import (
    MLInterface,
    canonicalize_feature_names_bytes,
    compute_canonical_feature_names_sha256,
)
from scripts.sanitizer import sanitize_for_llm

_ML_ENGINE_ROOT = Path(__file__).resolve().parents[1]
_REPO_ROOT = _ML_ENGINE_ROOT.parent
_MODELS_DIR = _ML_ENGINE_ROOT / "models"
_CONTRACT_FIXTURES = _ML_ENGINE_ROOT / "contracts" / "sample_io.json"


def _copy_valid_bundle(dst_dir: Path) -> None:
    """Copy active model bundle into tmp_path for isolated failure testing."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    for fname in ("model.pkl", "feature_names.json", "metadata.json"):
        shutil.copy2(_MODELS_DIR / fname, dst_dir / fname)


class _NoProbaModel:
    """Stub estimator lacking predict_proba for fail-closed contract tests."""

    classes_ = np.asarray([0, 1])


class _WrongFeatureCountModel:
    """Stub estimator declaring wrong n_features_in_ for fail-closed contract tests."""

    classes_ = np.asarray([0, 1])
    n_features_in_ = 17

    def predict_proba(self, x_arr: np.ndarray) -> np.ndarray:
        return np.zeros((len(x_arr), 2), dtype=np.float64)


class _WrongClassesModel:
    """Stub estimator declaring invalid classes_ for fail-closed contract tests."""

    classes_ = np.asarray([0, 2])
    n_features_in_ = 18

    def predict_proba(self, x_arr: np.ndarray) -> np.ndarray:
        return np.zeros((len(x_arr), 2), dtype=np.float64)


def _assert_prediction_matches(actual: dict[str, Any], expected: dict[str, Any]) -> None:
    """Assert prediction payload matches contract fixture with exact feature ordering."""
    for key in ("status", "risk_probability", "risk_score_100", "prediction", "model_version", "error"):
        assert actual[key] == expected[key]
    assert list(actual["features_dict"].keys()) == FEATURE_NAMES
    assert actual["feature_vector"] == pytest.approx(expected["feature_vector"], rel=1e-12, abs=1e-12)
    for name in FEATURE_NAMES:
        assert actual["features_dict"][name] == pytest.approx(
            expected["features_dict"][name], rel=1e-12, abs=1e-12
        )


def test_ml_interface_health_and_contract_fixtures() -> None:
    """Verify MLInterface.health() and exact reproduction of contracts/sample_io.json."""
    fixtures = json.loads(_CONTRACT_FIXTURES.read_text(encoding="utf-8"))
    ml = MLInterface(_MODELS_DIR)

    health = ml.health()
    assert health["status"] == "ok"
    assert health["model_version"] == fixtures["model_version"]
    assert health["sha256"] == fixtures["model_sha256"]
    assert health["feature_names_sha256"] == fixtures["feature_names_sha256"]
    assert health["serialization_format"] == "joblib"
    assert health["supports_predict_proba"] is True
    assert health["classes"] == [0, 1]
    assert health["class_mapping"] == {"0": "benign", "1": "phishing"}
    assert health["feature_count"] == 18
    assert health["error"] is None

    trained_rt = fixtures["trained_runtime"]
    if (
        platform.python_version().startswith("3.11.")
        and str(sklearn.__version__) == trained_rt["sklearn_version"]
        and str(joblib.__version__) == trained_rt["joblib_version"]
    ):
        assert health["runtime_compatible"] is True
        assert health["version_warnings"] == []
        strict_ml = MLInterface(_MODELS_DIR, verify_sha256=True, strict_version_check=True)
        assert strict_ml.is_ready is True

    via_file = MLInterface.from_model_path(_MODELS_DIR / "model.pkl")
    assert via_file.is_ready is True
    assert via_file.health()["sha256"] == fixtures["model_sha256"]

    cases: dict[str, Any] = fixtures["cases"]
    for case_name in ("benign_portal", "standard_phishing", "upi_quishing"):
        case = cases[case_name]
        expected = case["expected_output"]
        actual = ml.predict(**case["input"])
        _assert_prediction_matches(actual, expected)

        actual_from_vec = ml.predict_features(expected["feature_vector"])
        _assert_prediction_matches(actual_from_vec, expected)

    san_case = cases["sanitizer_prompt_injection_and_pii"]
    assert sanitize_for_llm(**san_case["input"]) == san_case["expected_output"]

    unavail_expected = cases["unavailable_error"]["expected_output"]
    assert unavail_expected["status"] == "unavailable"
    assert unavail_expected["prediction"] == "UNAVAILABLE"
    assert unavail_expected["risk_probability"] is None


def test_ml_interface_fail_closed_security_cases(tmp_path: Path) -> None:
    """Verify missing/tampered/incompatible artifacts and bad features never return SAFE."""
    # 1. Missing model.pkl
    missing_dir = tmp_path / "missing_model"
    _copy_valid_bundle(missing_dir)
    (missing_dir / "model.pkl").unlink()
    ml_missing = MLInterface(missing_dir)
    assert ml_missing.is_ready is False
    assert ml_missing.health()["status"] == "unavailable"
    res_missing = ml_missing.predict("https://sbi.co.in/login")
    assert res_missing["status"] == "unavailable"
    assert res_missing["prediction"] == "UNAVAILABLE"
    assert res_missing["risk_probability"] is None
    assert res_missing["risk_score_100"] is None

    # 2. Tampered model.pkl (SHA-256 mismatch)
    tamper_dir = tmp_path / "tampered_model"
    _copy_valid_bundle(tamper_dir)
    (tamper_dir / "model.pkl").write_bytes(b"corrupted-tampered-bytes")
    ml_tampered = MLInterface(tamper_dir)
    assert ml_tampered.is_ready is False
    assert "SHA-256" in str(ml_tampered.load_error)
    res_tampered = ml_tampered.predict("https://sbi.co.in/login")
    assert res_tampered["status"] == "unavailable"
    assert res_tampered["prediction"] == "UNAVAILABLE"
    assert res_tampered["risk_probability"] is None

    # 3. Wrong feature_names.json order
    wrong_feat_dir = tmp_path / "wrong_features"
    _copy_valid_bundle(wrong_feat_dir)
    feat_list = json.loads((wrong_feat_dir / "feature_names.json").read_text(encoding="utf-8"))
    (wrong_feat_dir / "feature_names.json").write_text(
        json.dumps(list(reversed(feat_list))),
        encoding="utf-8",
    )
    ml_wrong_feat = MLInterface(wrong_feat_dir)
    assert ml_wrong_feat.is_ready is False
    assert ml_wrong_feat.predict("https://sbi.co.in/login")["prediction"] == "UNAVAILABLE"

    # 4. Tampered feature_names.json SHA-256 (same content list, wrong whitespace/digest)
    feat_hash_dir = tmp_path / "feature_hash_mismatch"
    _copy_valid_bundle(feat_hash_dir)
    (feat_hash_dir / "feature_names.json").write_text(
        json.dumps(feat_list, indent=4),
        encoding="utf-8",
    )
    ml_feat_hash = MLInterface(feat_hash_dir)
    assert ml_feat_hash.is_ready is False
    assert "feature_names.json SHA-256 mismatch" in str(ml_feat_hash.load_error)

    # 5. Unsupported serialization_format in metadata.json
    ser_dir = tmp_path / "bad_serialization"
    _copy_valid_bundle(ser_dir)
    ser_meta = json.loads((ser_dir / "metadata.json").read_text(encoding="utf-8"))
    ser_meta["serialization_format"] = "pickle_legacy"
    (ser_dir / "metadata.json").write_text(json.dumps(ser_meta), encoding="utf-8")
    ml_ser = MLInterface(ser_dir)
    assert ml_ser.is_ready is False
    assert "serialization_format" in str(ml_ser.load_error)

    # 6. strict_version_check=True fails closed on version mismatch
    mismatch_dir = tmp_path / "version_mismatch"
    _copy_valid_bundle(mismatch_dir)
    mm_meta = json.loads((mismatch_dir / "metadata.json").read_text(encoding="utf-8"))
    mm_meta["sklearn_version"] = "0.99.0"
    (mismatch_dir / "metadata.json").write_text(json.dumps(mm_meta), encoding="utf-8")
    ml_strict_fail = MLInterface(mismatch_dir, strict_version_check=True)
    assert ml_strict_fail.is_ready is False
    assert ml_strict_fail.predict("https://sbi.co.in/login")["prediction"] == "UNAVAILABLE"

    # 7. Corrupt pickle with matching checksum
    corrupt_dir = tmp_path / "corrupt_pickle"
    _copy_valid_bundle(corrupt_dir)
    bad_bytes = b"not-a-valid-pickle"
    (corrupt_dir / "model.pkl").write_bytes(bad_bytes)
    meta = json.loads((corrupt_dir / "metadata.json").read_text(encoding="utf-8"))
    meta["sha256"] = hashlib.sha256(bad_bytes).hexdigest()
    (corrupt_dir / "metadata.json").write_text(json.dumps(meta), encoding="utf-8")
    ml_corrupt = MLInterface(corrupt_dir)
    assert ml_corrupt.is_ready is False
    assert ml_corrupt.predict("https://sbi.co.in/login")["prediction"] == "UNAVAILABLE"

    # 8. Invalid model objects (missing predict_proba, wrong n_features_in_, or invalid classes_)
    for tag, bad_model, expected_err in (
        ("no_proba", _NoProbaModel(), "predict_proba"),
        ("wrong_n_features", _WrongFeatureCountModel(), "17 features"),
        ("wrong_classes", _WrongClassesModel(), "classes_"),
    ):
        bad_dir = tmp_path / tag
        _copy_valid_bundle(bad_dir)
        bad_path = bad_dir / "model.pkl"
        joblib.dump(bad_model, bad_path)
        bad_meta = json.loads((bad_dir / "metadata.json").read_text(encoding="utf-8"))
        bad_meta["sha256"] = hashlib.sha256(bad_path.read_bytes()).hexdigest()
        (bad_dir / "metadata.json").write_text(json.dumps(bad_meta), encoding="utf-8")
        ml_bad = MLInterface(bad_dir)
        assert ml_bad.is_ready is False
        assert expected_err in str(ml_bad.load_error)
        assert ml_bad.predict("https://sbi.co.in/login")["prediction"] == "UNAVAILABLE"

    # 9. Invalid feature length (17 instead of 18), bool, or NaN on healthy MLInterface
    ml_ok = MLInterface(_MODELS_DIR)
    for bad_vec in (
        [0.0] * 17,
        [True] + [0.0] * 17,
        [float("nan")] + [0.0] * 17,
    ):
        res_bad = ml_ok.predict_features(bad_vec)  # type: ignore[arg-type]
        assert res_bad["status"] == "unavailable"
        assert res_bad["prediction"] == "UNAVAILABLE"
        assert res_bad["risk_probability"] is None
        assert res_bad["risk_score_100"] is None


def test_ml_interface_single_prediction_latency() -> None:
    """Verify MLInterface.predict() executes in strictly under 50ms."""
    ml = MLInterface(_MODELS_DIR)
    _ = ml.predict("https://sbi.co.in/login", whois_age_override=5000)

    latencies: list[float] = []
    for _ in range(25):
        t0 = time.perf_counter()
        res = ml.predict(
            url="https://sbi-kyc-urgent-verify.test/kyc/update",
            dom_text="<form action='https://cred-drop.test/collect'><input type='password'></form>",
            form_actions=["https://cred-drop.test/collect"],
            redirect_count=2,
            whois_age_override=3,
        )
        latencies.append((time.perf_counter() - t0) * 1000.0)
        assert res["status"] == "ok"
        assert res["prediction"] == "PHISHING"

    p95_ms = float(np.percentile(np.asarray(latencies, dtype=np.float64), 95))
    assert p95_ms < 50.0, f"MLInterface.predict P95 took {p95_ms:.2f}ms"


def test_ml_interface_package_root_importability(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify backend can import ml_engine.scripts.ml_interface cleanly via repo root."""
    monkeypatch.syspath_prepend(str(_REPO_ROOT))
    mod = importlib.import_module("ml_engine.scripts.ml_interface")
    san_mod = importlib.import_module("ml_engine.scripts.sanitizer")
    adapter = mod.MLInterface(_MODELS_DIR)
    assert adapter.is_ready is True
    assert hasattr(san_mod, "sanitize_for_llm")


def _write_feature_bundle(
    dst_dir: Path,
    features_bytes: bytes,
    *,
    feature_names_sha256: str | None = None,
    drop_feature_digest: bool = False,
) -> None:
    """Write an isolated bundle with custom feature_names.json bytes and metadata digest."""
    _copy_valid_bundle(dst_dir)
    (dst_dir / "feature_names.json").write_bytes(features_bytes)
    meta_path = dst_dir / "metadata.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    if drop_feature_digest:
        meta.pop("feature_names_sha256", None)
    elif feature_names_sha256 is not None:
        meta["feature_names_sha256"] = feature_names_sha256
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")


def _assert_fails_closed(bundle_dir: Path, expected_error_substr: str) -> None:
    """Verify MLInterface refuses loading and never returns SAFE on invalid bundles."""
    adapter = MLInterface(bundle_dir, verify_sha256=True, strict_version_check=True)
    assert adapter.is_ready is False
    assert expected_error_substr.lower() in str(adapter.load_error).lower()
    health = adapter.health()
    assert health["status"] == "unavailable"
    assert health["runtime_compatible"] is False
    prediction = adapter.predict("https://sbi.co.in/login")
    assert prediction["status"] == "unavailable"
    assert prediction["prediction"] == "UNAVAILABLE"
    assert prediction["risk_probability"] is None
    assert prediction["risk_score_100"] is None


@pytest.mark.parametrize(
    ("eol_name", "newline_seq"),
    [
        ("lf", "\n"),
        ("crlf", "\r\n"),
        ("cr", "\r"),
    ],
)
def test_feature_names_line_ending_portability(
    tmp_path: Path,
    eol_name: str,
    newline_seq: str,
) -> None:
    """Verify equivalent LF, CRLF, and standalone CR feature files verify and predict identically."""
    fixtures = json.loads(_CONTRACT_FIXTURES.read_text(encoding="utf-8"))
    expected_canonical = fixtures["feature_names_sha256"]
    lf_text = json.dumps(FEATURE_NAMES, indent=2) + "\n"
    raw_bytes = lf_text.replace("\n", newline_seq).encode("utf-8")

    normalized_text, actual_digest = canonicalize_feature_names_bytes(raw_bytes)
    assert normalized_text == lf_text
    assert actual_digest == expected_canonical

    bundle_dir = tmp_path / f"bundle_{eol_name}"
    _write_feature_bundle(bundle_dir, raw_bytes)
    assert compute_canonical_feature_names_sha256(bundle_dir / "feature_names.json") == expected_canonical

    ml = MLInterface(bundle_dir, verify_sha256=True, strict_version_check=True)
    assert ml.is_ready is True
    health = ml.health()
    assert health["status"] == "ok"
    assert health["runtime_compatible"] is True
    assert health["feature_names_sha256"] == expected_canonical
    assert health["error"] is None

    benign_case = fixtures["cases"]["benign_portal"]
    _assert_prediction_matches(ml.predict(**benign_case["input"]), benign_case["expected_output"])


def test_feature_names_integrity_and_schema_rejections(tmp_path: Path) -> None:
    """Verify tampered/invalid feature files, bad metadata digests, and missing/tampered artifacts fail closed."""
    canonical_payloads: list[tuple[str, object, str]] = [
        ("modified_name", ["url_len", *FEATURE_NAMES[1:]], "modified or mismatched"),
        ("reordered", [FEATURE_NAMES[1], FEATURE_NAMES[0], *FEATURE_NAMES[2:]], "ordering"),
        ("missing_feature", FEATURE_NAMES[:-1], "missing required features"),
        ("extra_feature", [*FEATURE_NAMES, "extra_signal"], "unexpected extra features"),
        ("duplicate_18", [FEATURE_NAMES[0], FEATURE_NAMES[0], *FEATURE_NAMES[2:]], "duplicate"),
        ("duplicate_19", [*FEATURE_NAMES, FEATURE_NAMES[0]], "duplicate"),
        ("structure_dict", {"features": FEATURE_NAMES}, "invalid feature_names.json structure"),
        ("structure_scalar", "url_length", "invalid feature_names.json structure"),
        ("structure_ints", list(range(18)), "invalid feature_names.json structure"),
        ("structure_blank", ["   ", *FEATURE_NAMES[1:]], "invalid feature_names.json structure"),
    ]

    for case_name, payload, err_substr in canonical_payloads:
        payload_bytes = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
        _, forged_digest = canonicalize_feature_names_bytes(payload_bytes)

        orig_meta_dir = tmp_path / f"{case_name}_orig_meta"
        _write_feature_bundle(orig_meta_dir, payload_bytes)
        _assert_fails_closed(orig_meta_dir, err_substr)

        forged_meta_dir = tmp_path / f"{case_name}_forged_meta"
        _write_feature_bundle(forged_meta_dir, payload_bytes, feature_names_sha256=forged_digest)
        _assert_fails_closed(forged_meta_dir, err_substr)

    # 9. Invalid UTF-8 bytes
    utf8_dir = tmp_path / "invalid_utf8"
    _write_feature_bundle(utf8_dir, b'\xff\xfe["url_length"]')
    _assert_fails_closed(utf8_dir, "invalid utf-8")

    # 10. Malformed JSON
    malformed_dir = tmp_path / "malformed_json"
    _write_feature_bundle(malformed_dir, b'["url_length", ')
    _assert_fails_closed(malformed_dir, "failed to parse feature_names.json")

    # 11. Incorrect / missing / blank metadata digest & altered formatting
    valid_lf_bytes = (json.dumps(FEATURE_NAMES, indent=2) + "\n").encode("utf-8")
    wrong_digest_dir = tmp_path / "wrong_metadata_digest"
    _write_feature_bundle(wrong_digest_dir, valid_lf_bytes, feature_names_sha256="0" * 64)
    _assert_fails_closed(wrong_digest_dir, "feature_names.json sha-256 mismatch")

    blank_digest_dir = tmp_path / "blank_metadata_digest"
    _write_feature_bundle(blank_digest_dir, valid_lf_bytes, feature_names_sha256="")
    _assert_fails_closed(blank_digest_dir, "missing or invalid feature_names_sha256")

    missing_digest_dir = tmp_path / "missing_metadata_digest"
    _write_feature_bundle(missing_digest_dir, valid_lf_bytes, drop_feature_digest=True)
    _assert_fails_closed(missing_digest_dir, "missing or invalid feature_names_sha256")

    # 12. Missing feature_names.json
    missing_file_dir = tmp_path / "missing_feature_file"
    _copy_valid_bundle(missing_file_dir)
    (missing_file_dir / "feature_names.json").unlink()
    _assert_fails_closed(missing_file_dir, "missing required ml artifact: feature_names.json")

    # 13. Tampered model artifact (single-byte bit flip on real model.pkl)
    tampered_model_dir = tmp_path / "tampered_model_single_byte"
    _copy_valid_bundle(tampered_model_dir)
    orig_bytes = bytearray((tampered_model_dir / "model.pkl").read_bytes())
    orig_bytes[-1] ^= 0xFF
    (tampered_model_dir / "model.pkl").write_bytes(bytes(orig_bytes))
    _assert_fails_closed(tampered_model_dir, "model sha-256 checksum mismatch")


# Coded so far: Added contract reproduction, strict version/hash checks, fail-closed security tests, root package import test, and <50ms P95 latency checks for MLInterface.