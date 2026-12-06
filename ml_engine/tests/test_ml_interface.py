"""Contract and unit tests for ml_engine/scripts/ml_interface.py."""

from __future__ import annotations

import hashlib
import json
import shutil
import time
from pathlib import Path
from typing import Any

from scripts.ml_interface import MLInterface
from scripts.sanitizer import sanitize_for_llm

_ML_ENGINE_ROOT = Path(__file__).resolve().parents[1]
_MODELS_DIR = _ML_ENGINE_ROOT / "models"
_CONTRACT_FIXTURES = _ML_ENGINE_ROOT / "contracts" / "sample_io.json"


def _copy_valid_bundle(dst_dir: Path) -> None:
    """Copy active v1 model bundle into tmp_path for isolated failure testing."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    for fname in ("model.pkl", "feature_names.json", "metadata.json"):
        shutil.copy2(_MODELS_DIR / fname, dst_dir / fname)


def test_ml_interface_health_and_contract_fixtures() -> None:
    """Verify MLInterface.health() and exact reproduction of contracts/sample_io.json."""
    fixtures = json.loads(_CONTRACT_FIXTURES.read_text(encoding="utf-8"))
    ml = MLInterface(_MODELS_DIR)

    health = ml.health()
    assert health["status"] == "ok"
    assert health["model_version"] == fixtures["model_version"]
    assert health["sha256"] == fixtures["model_sha256"]
    assert health["feature_count"] == 18
    assert health["error"] is None

    cases: dict[str, Any] = fixtures["cases"]
    for case_name in ("benign_portal", "standard_phishing", "upi_quishing"):
        case = cases[case_name]
        expected = case["expected_output"]
        actual = ml.predict(**case["input"])
        assert actual == expected

        actual_from_vec = ml.predict_features(expected["feature_vector"])
        assert actual_from_vec == expected

    san_case = cases["sanitizer_prompt_injection_and_pii"]
    assert sanitize_for_llm(**san_case["input"]) == san_case["expected_output"]

    unavail_expected = cases["unavailable_error"]["expected_output"]
    assert unavail_expected["status"] == "unavailable"
    assert unavail_expected["prediction"] == "UNAVAILABLE"
    assert unavail_expected["risk_probability"] is None


def test_ml_interface_fail_closed_security_cases(tmp_path: Path) -> None:
    """Verify missing/tampered/corrupt artifacts and bad features never return SAFE."""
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

    # 4. Corrupt pickle with matching checksum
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

    # 5. Invalid feature length (17 instead of 18), bool, or NaN on healthy MLInterface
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

    t0 = time.perf_counter()
    res = ml.predict(
        url="https://sbi-kyc-urgent-verify.test/kyc/update",
        dom_text="<form action='https://cred-drop.test/collect'><input type='password'></form>",
        form_actions=["https://cred-drop.test/collect"],
        redirect_count=2,
        whois_age_override=3,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert res["status"] == "ok"
    assert res["prediction"] == "PHISHING"
    assert elapsed_ms < 50.0, f"MLInterface.predict took {elapsed_ms:.2f}ms"


# Coded so far: Added contract reproduction tests, fail-closed security tests, and <50ms latency checks for MLInterface.
