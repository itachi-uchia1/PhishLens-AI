"""Deterministic, side-effect-free Policy Guard decision engine for PhishLens AI.

Policy Guard is the sole authoritative final-decision layer. ML scores and LLM
assessments are advisory evidence only and can never authorize ``ALLOW``, override
confirmed threat intelligence, or downgrade deterministic security findings.

Deterministic Decision Precedence (highest authority to lowest):
    A. Invalid/rejected input, target mismatch, or failed sanitizer provenance -> BLOCK
    B. Confirmed enforcing threat-intelligence hit (``THREAT_FOUND``) -> BLOCK
       (contradictory threat-intel flags also resolve fail-closed -> BLOCK)
    C. Deterministic sanitizer/security findings & prompt-injection -> WARN or BLOCK
    D. Advisory/ML/non-enforcing threat evidence -> WARN or corroborated BLOCK
    E. Incomplete, missing, disabled, or unavailable required evidence -> WARN (never ALLOW)
    F. Exact normalized trusted-domain match -> bounded contextual signal only
    G. Explicit ``ALLOW`` gate -> reachable only when all required checks pass cleanly

Deterministic ``risk_score`` Mapping (bounded ``[0.0, 100.0]``):
    - Confirmed Threat Intel ``BLOCK``: ``100.0``
    - Contradictory threat-intel ``BLOCK``: ``95.0``
    - Provenance failure / rejected input ``BLOCK``: ``90.0``
    - Non-TI threat ``BLOCK``: ``max(85.0, float(ml_score_100 or 0))``
    - Positive security/advisory warning ``WARN``: ``max(65.0 or 75.0, float(ml_score_100 or 0))``
    - Purely incomplete/uncertain ``WARN``: ``max(50.0, float(ml_score_100 or 0))``
    - Verified clean ``ALLOW``: ``round(min(ml_prob * 100.0, 29.0), 2)``
"""

from __future__ import annotations

from collections.abc import Iterable

from app.config import Settings, get_settings
from app.schemas.llm import LLMAnalysisStatus, LLMRiskAssessmentLevel
from app.schemas.policy import (
    MLPredictionStatus,
    PolicyAnalysisStatus,
    PolicyDecision,
    PolicyDecisionResult,
    PolicyEvaluationInput,
    PolicyReason,
    PolicyReasonCode,
)
from app.schemas.sanitization import FindingSeverity, SanitizationStatus, SanitizerInputType
from app.schemas.threat_intel import (
    ThreatErrorCategory,
    ThreatIntelResult,
    ThreatLookupStatus,
    ThreatProviderName,
)
from app.services.llm_base import redact_sensitive_error_text
from app.services.sanitizer import verify_sanitizer_result_provenance
from app.utils.domain import normalize_hostname, normalize_url_for_lookup

_SEVERITY_ORDER: dict[FindingSeverity, int] = {
    FindingSeverity.HIGH: 0,
    FindingSeverity.MEDIUM: 1,
    FindingSeverity.LOW: 2,
    FindingSeverity.INFO: 3,
}


def _normalize_trusted_domains(raw_domains: Iterable[str]) -> frozenset[str]:
    """Normalize configured trusted domains using exact hostname + IDNA semantics."""
    normalized: set[str] = set()
    for item in raw_domains:
        cleaned = item.strip() if isinstance(item, str) else ""
        if not cleaned:
            continue
        try:
            normalized.add(normalize_hostname(cleaned))
        except (TypeError, ValueError):
            # Ignore malformed allowlist entries fail-closed rather than matching broadly.
            continue
    return frozenset(normalized)


def _dedupe_and_order_reasons(reasons: list[PolicyReason]) -> tuple[PolicyReason, ...]:
    """Produce stable, duplicate-free reason ordering regardless of caller list order."""
    seen: set[tuple[str, str, str]] = set()
    ordered: list[PolicyReason] = []
    for reason in sorted(
        reasons,
        key=lambda r: (
            _SEVERITY_ORDER.get(r.severity, 99),
            r.source,
            r.code.value,
            r.summary,
        ),
    ):
        key = (reason.code.value, reason.source, reason.summary)
        if key not in seen:
            seen.add(key)
            ordered.append(reason)
    return tuple(ordered[:32])


def _safe_host_from_indicator(indicator: str | None) -> tuple[bool, str | None]:
    """Normalize a threat-intel matched_indicator hostname cleanly without leaking raw strings."""
    if indicator is None or not indicator.strip():
        return True, None
    try:
        return True, normalize_hostname(indicator)
    except (TypeError, ValueError):
        return False, None


def _build_safe_explanation(
    *,
    decision: PolicyDecision,
    analysis_status: PolicyAnalysisStatus,
    reasons: tuple[PolicyReason, ...],
) -> str:
    """Construct a bounded, non-sensitive summary explanation for PolicyDecisionResult."""
    lead = f"Policy Guard verdict={decision.value} (status={analysis_status.value})."
    top_summaries = "; ".join(reason.summary for reason in reasons[:3])
    combined = f"{lead} {top_summaries}" if top_summaries else lead
    return redact_sensitive_error_text(combined, max_length=600)


def evaluate_policy(
    policy_input: PolicyEvaluationInput,
    settings: Settings | None = None,
) -> PolicyDecisionResult:
    """Evaluate multi-source evidence deterministically and return an authoritative verdict."""
    if not isinstance(policy_input, PolicyEvaluationInput):
        raise TypeError("policy_input must be a PolicyEvaluationInput instance.")

    cfg = settings or get_settings()
    reasons: list[PolicyReason] = []

    sanitization = policy_input.sanitization_result
    raw_ev = sanitization.raw_evidence

    normalized_target: str | None = None
    normalized_host: str | None = None
    invalid_input = False
    provenance_failed = False
    provenance_verified = False

    # --- A. Target URL/input normalization & cross-field consistency ---
    submitted = policy_input.submitted_target
    if policy_input.target_type == SanitizerInputType.URL:
        if not isinstance(submitted, str) or not submitted.strip():
            invalid_input = True
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.INVALID_OR_REJECTED_INPUT,
                    source="policy_guard",
                    severity=FindingSeverity.HIGH,
                    summary="URL policy evaluation requires a non-empty submitted_target URL.",
                )
            )
        else:
            try:
                normalized_target = normalize_url_for_lookup(submitted)
                normalized_host = normalize_hostname(normalized_target)
            except (TypeError, ValueError):
                invalid_input = True
                reasons.append(
                    PolicyReason(
                        code=PolicyReasonCode.INVALID_OR_REJECTED_INPUT,
                        source="policy_guard",
                        severity=FindingSeverity.HIGH,
                        summary=(
                            "Submitted target URL failed strict URL and hostname normalization."
                        ),
                    )
                )
    elif policy_input.target_type == SanitizerInputType.HTML:
        if isinstance(submitted, str) and submitted.strip():
            try:
                normalized_target = normalize_url_for_lookup(submitted)
                normalized_host = normalize_hostname(normalized_target)
            except (TypeError, ValueError):
                invalid_input = True
                reasons.append(
                    PolicyReason(
                        code=PolicyReasonCode.INVALID_OR_REJECTED_INPUT,
                        source="policy_guard",
                        severity=FindingSeverity.HIGH,
                        summary="Submitted HTML source URL failed strict URL normalization.",
                    )
                )

    if sanitization.input_type != policy_input.target_type:
        provenance_failed = True
        reasons.append(
            PolicyReason(
                code=PolicyReasonCode.TARGET_MISMATCH,
                source="policy_guard",
                severity=FindingSeverity.HIGH,
                summary="Sanitizer input_type does not match policy evaluation target_type.",
            )
        )

    # --- A2. Sanitizer validity & cryptographic provenance check ---
    if sanitization.status == SanitizationStatus.REJECTED and not sanitization.is_valid:
        invalid_input = True
        reasons.append(
            PolicyReason(
                code=PolicyReasonCode.INVALID_OR_REJECTED_INPUT,
                source="sanitizer",
                severity=FindingSeverity.HIGH,
                summary="Input sanitization rejected payload; cannot be treated as benign.",
            )
        )
    elif (sanitization.status == SanitizationStatus.REJECTED) != (not sanitization.is_valid):
        provenance_failed = True
        reasons.append(
            PolicyReason(
                code=PolicyReasonCode.MALFORMED_OR_CONTRADICTORY_EVIDENCE,
                source="sanitizer",
                severity=FindingSeverity.HIGH,
                summary="SanitizationResult status and is_valid flags are contradictory.",
            )
        )
    elif not verify_sanitizer_result_provenance(sanitization):
        provenance_failed = True
        reasons.append(
            PolicyReason(
                code=PolicyReasonCode.SANITIZER_PROVENANCE_INVALID,
                source="policy_guard",
                severity=FindingSeverity.HIGH,
                summary=(
                    "Sanitizer result failed in-process provenance verification; "
                    "untrusted input rejected."
                ),
            )
        )
    else:
        provenance_verified = True

    # Check raw_evidence omission and target alignment when sanitizer is valid/sealed.
    raw_evidence_present = raw_ev is not None
    if provenance_verified and raw_ev is None:
        reasons.append(
            PolicyReason(
                code=PolicyReasonCode.SANITIZER_RAW_EVIDENCE_OMITTED,
                source="sanitizer",
                severity=FindingSeverity.INFO,
                summary=(
                    "Sanitizer raw_evidence omitted by configuration; "
                    "cryptographic sanitizer provenance remains valid."
                ),
            )
        )

    if provenance_verified and raw_ev is not None:
        if raw_ev.raw_content_retained:
            provenance_failed = True
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.MALFORMED_OR_CONTRADICTORY_EVIDENCE,
                    source="sanitizer",
                    severity=FindingSeverity.HIGH,
                    summary="Sanitizer raw_evidence unexpectedly retained raw untrusted content.",
                )
            )
        if policy_input.target_type == SanitizerInputType.URL and normalized_host is not None:
            if not raw_ev.normalized_url or not raw_ev.normalized_hostname:
                provenance_failed = True
                reasons.append(
                    PolicyReason(
                        code=PolicyReasonCode.TARGET_MISMATCH,
                        source="policy_guard",
                        severity=FindingSeverity.HIGH,
                        summary=(
                            "URL sanitization raw_evidence is missing normalized URL or hostname."
                        ),
                    )
                )
            else:
                try:
                    ev_url = normalize_url_for_lookup(raw_ev.normalized_url)
                    ev_host = normalize_hostname(raw_ev.normalized_hostname)
                except (TypeError, ValueError):
                    provenance_failed = True
                    reasons.append(
                        PolicyReason(
                            code=PolicyReasonCode.MALFORMED_OR_CONTRADICTORY_EVIDENCE,
                            source="sanitizer",
                            severity=FindingSeverity.HIGH,
                            summary="Sanitizer raw_evidence contains malformed URL metadata.",
                        )
                    )
                else:
                    if ev_url != normalized_target or ev_host != normalized_host:
                        provenance_failed = True
                        reasons.append(
                            PolicyReason(
                                code=PolicyReasonCode.TARGET_MISMATCH,
                                source="policy_guard",
                                severity=FindingSeverity.HIGH,
                                summary=(
                                    "Sanitizer raw_evidence target diverges from submitted_target."
                                ),
                            )
                        )
        elif (
            policy_input.target_type == SanitizerInputType.HTML
            and normalized_host is not None
            and raw_ev.normalized_hostname is not None
        ):
            try:
                ev_html_host = normalize_hostname(raw_ev.normalized_hostname)
            except (TypeError, ValueError):
                provenance_failed = True
                reasons.append(
                    PolicyReason(
                        code=PolicyReasonCode.MALFORMED_OR_CONTRADICTORY_EVIDENCE,
                        source="sanitizer",
                        severity=FindingSeverity.HIGH,
                        summary="Sanitizer raw_evidence contains malformed source hostname.",
                    )
                )
            else:
                if ev_html_host != normalized_host:
                    provenance_failed = True
                    reasons.append(
                        PolicyReason(
                            code=PolicyReasonCode.TARGET_MISMATCH,
                            source="policy_guard",
                            severity=FindingSeverity.HIGH,
                            summary="HTML source hostname diverges from sanitizer raw_evidence.",
                        )
                    )

    # Validate LLM sha256 metadata consistency if raw_evidence and LLM metadata exist.
    llm = policy_input.llm_result
    if provenance_verified and llm is not None and raw_ev is not None:
        llm_sha_prefix = llm.source_metadata.get("input_sha256_prefix")
        if (
            isinstance(llm_sha_prefix, str)
            and llm_sha_prefix.strip()
            and llm_sha_prefix.strip() != raw_ev.input_sha256[:12]
        ):
            provenance_failed = True
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.TARGET_MISMATCH,
                    source="llm",
                    severity=FindingSeverity.HIGH,
                    summary=(
                        "LLM source_metadata input_sha256_prefix does not match sanitized input."
                    ),
                )
            )

    # --- B. Threat Intelligence inspection (ordered deterministically by provider/status) ---
    confirmed_threat_hit = False
    contradictory_threat_block = False
    has_non_enforcing_match = False
    incomplete_analysis = False

    confirmed_sources: list[str] = []
    non_enforcing_sources: list[str] = []
    clean_sources: list[str] = []
    unavailable_or_disabled_sources: list[str] = []
    contradictory_sources: list[str] = []
    results_by_provider: dict[str, list[ThreatIntelResult]] = {}

    if (
        policy_input.target_type == SanitizerInputType.HTML
        and not raw_evidence_present
        and provenance_verified
    ):
        incomplete_analysis = True

    sorted_ti: list[ThreatIntelResult] = sorted(
        policy_input.threat_intel_results,
        key=lambda item: (item.provider.strip().lower(), item.status.value),
    )
    for ti in sorted_ti:
        provider_id = ti.provider.strip().lower() or "unknown_provider"
        results_by_provider.setdefault(provider_id, []).append(ti)

        if policy_input.target_type == SanitizerInputType.URL and normalized_host is not None:
            ind_valid, ind_host = _safe_host_from_indicator(ti.matched_indicator)
            if not ind_valid:
                incomplete_analysis = True
                reasons.append(
                    PolicyReason(
                        code=PolicyReasonCode.MALFORMED_OR_CONTRADICTORY_EVIDENCE,
                        source="threat_intel",
                        severity=FindingSeverity.MEDIUM,
                        summary=(
                            f"Threat-intel provider '{provider_id}' returned malformed indicator."
                        ),
                    )
                )
            elif ind_host is not None and ind_host != normalized_host:
                provenance_failed = True
                reasons.append(
                    PolicyReason(
                        code=PolicyReasonCode.TARGET_MISMATCH,
                        source="threat_intel",
                        severity=FindingSeverity.HIGH,
                        summary=(
                            f"Threat-intel indicator host from '{provider_id}' "
                            "does not match target host."
                        ),
                    )
                )

        if (ti.status == ThreatLookupStatus.THREAT_FOUND) != ti.threat_found:
            contradictory_threat_block = True
            contradictory_sources.append(provider_id)
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.THREAT_INTEL_CONTRADICTORY_RESULT,
                    source="threat_intel",
                    severity=FindingSeverity.HIGH,
                    summary=(
                        f"Threat-intel provider '{provider_id}' returned contradictory "
                        f"status='{ti.status.value}' and threat_found={ti.threat_found}."
                    ),
                )
            )
            continue

        if (
            ti.status == ThreatLookupStatus.NO_THREAT
            and ti.error_category != ThreatErrorCategory.NONE
        ):
            incomplete_analysis = True
            contradictory_sources.append(provider_id)
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.THREAT_INTEL_CONTRADICTORY_RESULT,
                    source="threat_intel",
                    severity=FindingSeverity.MEDIUM,
                    summary=(
                        f"Threat-intel provider '{provider_id}' reported no_threat alongside "
                        f"error_category='{ti.error_category.value}'."
                    ),
                )
            )
            continue

        if ti.status == ThreatLookupStatus.THREAT_FOUND and ti.threat_found:
            confirmed_threat_hit = True
            confirmed_sources.append(provider_id)
            classification = ti.threat_classification or "unspecified_threat"
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.THREAT_INTEL_CONFIRMED_HIT,
                    source="threat_intel",
                    severity=FindingSeverity.HIGH,
                    summary=f"Confirmed threat hit from '{provider_id}' ({classification}).",
                )
            )
        elif ti.status == ThreatLookupStatus.NON_ENFORCING_MATCH:
            has_non_enforcing_match = True
            non_enforcing_sources.append(provider_id)
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.THREAT_INTEL_NON_ENFORCING_MATCH,
                    source="threat_intel",
                    severity=FindingSeverity.MEDIUM,
                    summary=(
                        f"Threat-intel provider '{provider_id}' returned a non-enforcing match; "
                        "cannot treat as clean."
                    ),
                )
            )
        elif ti.status == ThreatLookupStatus.NO_THREAT:
            clean_sources.append(provider_id)
        else:
            incomplete_analysis = True
            unavailable_or_disabled_sources.append(provider_id)
            if (
                provider_id == ThreatProviderName.GOOGLE_SAFE_BROWSING.value
                and ti.status == ThreatLookupStatus.PROVIDER_DISABLED
            ):
                reasons.append(
                    PolicyReason(
                        code=PolicyReasonCode.SAFE_BROWSING_DISABLED,
                        source="threat_intel",
                        severity=FindingSeverity.LOW,
                        summary=(
                            "Google Safe Browsing v5 is disabled; "
                            "threat-intelligence coverage is incomplete."
                        ),
                    )
                )
            else:
                reasons.append(
                    PolicyReason(
                        code=PolicyReasonCode.THREAT_INTEL_UNAVAILABLE_OR_ERROR,
                        source="threat_intel",
                        severity=FindingSeverity.LOW,
                        summary=(
                            f"Threat-intel provider '{provider_id}' did not complete cleanly "
                            f"(status={ti.status.value})."
                        ),
                    )
                )

    for provider_id, dup_results in sorted(results_by_provider.items()):
        if len(dup_results) <= 1:
            continue
        distinct_statuses = {item.status for item in dup_results}
        distinct_threats = {item.threat_found for item in dup_results}
        distinct_errors = {item.error_category for item in dup_results}
        if len(distinct_statuses) > 1 or len(distinct_threats) > 1 or len(distinct_errors) > 1:
            incomplete_analysis = True
            contradictory_sources.append(provider_id)
            clean_sources = [src for src in clean_sources if src != provider_id]
            dup_sev = (
                FindingSeverity.HIGH
                if any(
                    item.status == ThreatLookupStatus.THREAT_FOUND or item.threat_found
                    for item in dup_results
                )
                else FindingSeverity.MEDIUM
            )
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.THREAT_INTEL_CONTRADICTORY_RESULT,
                    source="threat_intel",
                    severity=dup_sev,
                    summary=(
                        f"Conflicting duplicate threat-intel results reported for "
                        f"provider '{provider_id}'; cannot trust favorable subset."
                    ),
                )
            )

    clean_set = set(clean_sources) - set(contradictory_sources)
    if not sorted_ti:
        incomplete_analysis = True
        reasons.append(
            PolicyReason(
                code=PolicyReasonCode.THREAT_INTEL_MISSING,
                source="threat_intel",
                severity=FindingSeverity.MEDIUM,
                summary="No threat-intelligence results were provided; coverage is incomplete.",
            )
        )
    else:
        gsb_id = ThreatProviderName.GOOGLE_SAFE_BROWSING.value
        urlhaus_id = ThreatProviderName.URLHAUS.value
        urlhaus_clean = (
            urlhaus_id in clean_set
            and urlhaus_id not in unavailable_or_disabled_sources
            and urlhaus_id not in non_enforcing_sources
        )
        gsb_clean = (
            gsb_id in clean_set
            and gsb_id not in unavailable_or_disabled_sources
            and gsb_id not in non_enforcing_sources
        )

        if not urlhaus_clean and urlhaus_id not in confirmed_sources:
            incomplete_analysis = True
            if urlhaus_id not in results_by_provider:
                reasons.append(
                    PolicyReason(
                        code=PolicyReasonCode.THREAT_INTEL_MISSING,
                        source="threat_intel",
                        severity=FindingSeverity.MEDIUM,
                        summary=(
                            "URLhaus threat-intelligence result is missing; "
                            "coverage is incomplete."
                        ),
                    )
                )

        if not gsb_clean and gsb_id not in confirmed_sources:
            incomplete_analysis = True
            if (
                gsb_id not in unavailable_or_disabled_sources
                and gsb_id not in non_enforcing_sources
                and gsb_id not in contradictory_sources
            ):
                reasons.append(
                    PolicyReason(
                        code=PolicyReasonCode.SAFE_BROWSING_DISABLED,
                        source="threat_intel",
                        severity=FindingSeverity.LOW,
                        summary=(
                            "Google Safe Browsing result absent or disabled; "
                            "threat-intelligence coverage is incomplete."
                        ),
                    )
                )

        if urlhaus_clean and not gsb_clean:
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.THREAT_INTEL_NO_THREAT_PARTIAL,
                    source="threat_intel",
                    severity=FindingSeverity.INFO,
                    summary=(
                        "URLhaus reported no_threat; URLhaus malware absence alone does not "
                        "prove a URL is free of phishing without full coverage."
                    ),
                )
            )

    # --- C. Deterministic sanitizer findings (trusted only after provenance passes) ---
    sanitizer_high_count = 0
    sanitizer_has_warnings = False
    sanitizer_force_block = False
    prompt_injection_detected = False

    if provenance_verified:
        high_findings = [
            f for f in sanitization.security_findings if f.severity == FindingSeverity.HIGH
        ]
        other_findings = [
            f
            for f in sanitization.security_findings
            if (
                f.severity != FindingSeverity.HIGH
                and (f.is_suspicious or f.severity != FindingSeverity.INFO)
            )
        ]

        if high_findings:
            sanitizer_high_count += len(high_findings)
            sanitizer_has_warnings = True
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.SANITIZER_HIGH_SEVERITY_FINDING,
                    source="sanitizer",
                    severity=FindingSeverity.HIGH,
                    summary=(
                        f"Sanitizer detected {len(high_findings)} "
                        "high-severity security finding(s)."
                    ),
                )
            )
        elif other_findings:
            sanitizer_has_warnings = True
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.SANITIZER_SECURITY_FINDING,
                    source="sanitizer",
                    severity=FindingSeverity.MEDIUM,
                    summary=(
                        f"Sanitizer detected {len(other_findings)} "
                        "security or hidden-content finding(s)."
                    ),
                )
            )

        if raw_ev is not None:
            if raw_ev.nesting_limit_exceeded:
                sanitizer_high_count += 1
                sanitizer_has_warnings = True
                sanitizer_force_block = True
                reasons.append(
                    PolicyReason(
                        code=PolicyReasonCode.SANITIZER_HIGH_SEVERITY_FINDING,
                        source="sanitizer",
                        severity=FindingSeverity.HIGH,
                        summary="HTML nesting limit exceeded inside untrusted page content.",
                    )
                )
            if raw_ev.external_form_action_count > 0 and raw_ev.password_input_count > 0:
                sanitizer_high_count += 1
                sanitizer_has_warnings = True
                reasons.append(
                    PolicyReason(
                        code=PolicyReasonCode.SANITIZER_HIGH_SEVERITY_FINDING,
                        source="sanitizer",
                        severity=FindingSeverity.HIGH,
                        summary=(
                            "Detected password form submitting to an external host "
                            "(high-risk credential harvesting pattern)."
                        ),
                    )
                )
                if raw_ev.removed_executable_elements_count > 0 or len(high_findings) >= 1:
                    sanitizer_force_block = True
            elif (
                raw_ev.removed_executable_elements_count > 0
                or raw_ev.removed_event_handler_attrs_count > 0
                or raw_ev.removed_dangerous_urls_count > 0
                or raw_ev.suspicious_hidden_count > 0
                or raw_ev.external_form_action_count > 0
            ):
                sanitizer_has_warnings = True
                reasons.append(
                    PolicyReason(
                        code=PolicyReasonCode.SANITIZER_SECURITY_FINDING,
                        source="sanitizer",
                        severity=FindingSeverity.MEDIUM,
                        summary=(
                            "Sanitizer stripped or flagged suspicious DOM/form/script elements."
                        ),
                    )
                )

        if sanitizer_high_count >= 2:
            sanitizer_force_block = True

        if sanitization.prompt_injection_indicators:
            prompt_injection_detected = True
            sanitizer_has_warnings = True
            max_pi_severity = (
                FindingSeverity.HIGH
                if any(
                    ind.severity == FindingSeverity.HIGH
                    for ind in sanitization.prompt_injection_indicators
                )
                else FindingSeverity.MEDIUM
            )
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.PROMPT_INJECTION_DETECTED,
                    source="sanitizer",
                    severity=max_pi_severity,
                    summary=(
                        f"Detected {len(sanitization.prompt_injection_indicators)} "
                        "prompt-injection indicator(s) in untrusted content."
                    ),
                )
            )

        if (
            sanitization.warnings
            or sanitization.status == SanitizationStatus.COMPLETED_WITH_WARNINGS
        ):
            sanitizer_has_warnings = True
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.SANITIZER_WARNINGS_PRESENT,
                    source="sanitizer",
                    severity=FindingSeverity.MEDIUM,
                    summary=(
                        f"Sanitizer completed with {len(sanitization.warnings)} warning(s) "
                        "(status=completed_with_warnings); cannot treat as unconditionally clean."
                    ),
                )
            )

        if sanitization.sensitive_data_findings:
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.SENSITIVE_CREDENTIALS_DETECTED,
                    source="sanitizer",
                    severity=FindingSeverity.INFO,
                    summary=(
                        f"Sanitizer detected {len(sanitization.sensitive_data_findings)} "
                        "sensitive/credential item(s) (redaction metadata recorded safely)."
                    ),
                )
            )

    # --- D & E. Stage 1 ML Evidence & Optional Advisory LLM Evidence ---
    ml = policy_input.ml_result
    ml_threshold = float(cfg.ML_THRESHOLD)
    ml_prob: float | None = None
    ml_score_100: int | None = None
    ml_suspicious = False
    ml_clean = False

    if ml is None:
        incomplete_analysis = True
        reasons.append(
            PolicyReason(
                code=PolicyReasonCode.ML_MISSING,
                source="ml",
                severity=FindingSeverity.MEDIUM,
                summary="Stage 1 ML prediction is missing; cannot assume zero risk.",
            )
        )
    elif ml.status != MLPredictionStatus.AVAILABLE or ml.risk_probability is None:
        incomplete_analysis = True
        reasons.append(
            PolicyReason(
                code=PolicyReasonCode.ML_UNAVAILABLE_OR_INVALID,
                source="ml",
                severity=FindingSeverity.MEDIUM,
                summary=(
                    f"Stage 1 ML prediction is '{ml.status.value}'; "
                    "unavailable ML never defaults to clean."
                ),
            )
        )
    else:
        ml_prob = ml.risk_probability
        ml_score_100 = ml.risk_score_100 if ml.risk_score_100 is not None else round(ml_prob * 100)
        if ml_prob >= ml_threshold:
            ml_suspicious = True
            ml_sev = FindingSeverity.HIGH if ml_prob >= 0.70 else FindingSeverity.MEDIUM
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.ML_RISK_ABOVE_THRESHOLD,
                    source="ml",
                    severity=ml_sev,
                    summary=(
                        f"Stage 1 ML probability ({ml_prob:.3f}) meets or exceeds configured "
                        f"threshold ({ml_threshold:.2f})."
                    ),
                )
            )
        else:
            ml_clean = True
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.ML_RISK_BELOW_THRESHOLD,
                    source="ml",
                    severity=FindingSeverity.INFO,
                    summary=(
                        f"Stage 1 ML probability ({ml_prob:.3f}) is below threshold "
                        f"({ml_threshold:.2f}); evidence only."
                    ),
                )
            )

    llm_escalates = False
    llm_uncertain = False
    llm_high_risk = False
    llm_warning_present = False
    if llm is None:
        if policy_input.require_llm:
            incomplete_analysis = True
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.LLM_UNAVAILABLE_OR_FAILED,
                    source="llm",
                    severity=FindingSeverity.MEDIUM,
                    summary="Required LLM advisory result was not provided.",
                )
            )
        else:
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.LLM_DISABLED_OPTIONAL,
                    source="llm",
                    severity=FindingSeverity.INFO,
                    summary="Optional advisory LLM analysis was not provided.",
                )
            )
    elif llm.status == LLMAnalysisStatus.PROVIDER_DISABLED:
        if policy_input.require_llm:
            incomplete_analysis = True
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.LLM_UNAVAILABLE_OR_FAILED,
                    source="llm",
                    severity=FindingSeverity.MEDIUM,
                    summary="Required LLM advisory provider is disabled.",
                )
            )
        else:
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.LLM_DISABLED_OPTIONAL,
                    source="llm",
                    severity=FindingSeverity.INFO,
                    summary="Optional advisory LLM provider is disabled in configuration.",
                )
            )
    elif not llm.is_available:
        incomplete_analysis = True
        reasons.append(
            PolicyReason(
                code=PolicyReasonCode.LLM_UNAVAILABLE_OR_FAILED,
                source="llm",
                severity=FindingSeverity.LOW,
                summary=(
                    f"Advisory LLM call failed or remained unavailable "
                    f"(status={llm.status.value})."
                ),
            )
        )
    else:
        llm_truncated = bool(
            llm.source_metadata.get("truncated_for_llm") is True
            or llm.source_metadata.get("finish_reason") == "length"
        )
        llm_warning_present = bool(
            llm.status == LLMAnalysisStatus.COMPLETED_WITH_WARNINGS
            or llm_truncated
            or llm.source_metadata.get("prompt_injection_detected") is True
        )
        if llm_truncated:
            incomplete_analysis = True
        if llm_warning_present:
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.LLM_COMPLETED_WITH_WARNINGS,
                    source="llm",
                    severity=(
                        FindingSeverity.MEDIUM
                        if llm.source_metadata.get("prompt_injection_detected") is True
                        else FindingSeverity.LOW
                    ),
                    summary=(
                        "Advisory LLM completed with warnings or truncation; "
                        "cannot satisfy clean low-risk confirmation."
                    ),
                )
            )

        assessment = llm.risk_assessment
        if assessment == LLMRiskAssessmentLevel.HIGH_RISK_SIGNAL:
            llm_escalates = True
            llm_high_risk = True
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.LLM_HIGH_RISK_SIGNAL,
                    source="llm",
                    severity=FindingSeverity.HIGH,
                    summary="Advisory LLM reported high_risk_signal assessment.",
                )
            )
        elif assessment == LLMRiskAssessmentLevel.SUSPICIOUS:
            llm_escalates = True
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.LLM_SUSPICIOUS_SIGNAL,
                    source="llm",
                    severity=FindingSeverity.MEDIUM,
                    summary="Advisory LLM reported suspicious assessment.",
                )
            )
        elif assessment == LLMRiskAssessmentLevel.UNCERTAIN:
            llm_uncertain = True
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.LLM_UNCERTAIN_SIGNAL,
                    source="llm",
                    severity=FindingSeverity.LOW,
                    summary=(
                        "Advisory LLM reported uncertain assessment; "
                        "requires conservative review."
                    ),
                )
            )
        elif not llm_warning_present:
            reasons.append(
                PolicyReason(
                    code=PolicyReasonCode.LLM_LOW_RISK_ADVISORY,
                    source="llm",
                    severity=FindingSeverity.INFO,
                    summary=(
                        "Advisory LLM reported low_risk_signal; advisory evidence only and "
                        "cannot independently authorize ALLOW."
                    ),
                )
            )

    # --- F. Trusted-domain exact normalized matching (URL targets only, never overrides) ---
    trusted_hosts = _normalize_trusted_domains(cfg.TRUSTED_DOMAINS_CONFIG)
    trusted_domain_matched = bool(
        not provenance_failed
        and not invalid_input
        and policy_input.target_type == SanitizerInputType.URL
        and normalized_host is not None
        and normalized_host in trusted_hosts
    )
    if trusted_domain_matched:
        reasons.append(
            PolicyReason(
                code=PolicyReasonCode.TRUSTED_DOMAIN_EXACT_MATCH,
                source="trusted_domain",
                severity=FindingSeverity.INFO,
                summary=(
                    "Normalized hostname matches exact trusted_domains configuration "
                    "(contextual signal only)."
                ),
            )
        )

    # --- G. Authoritative Final Decision & Deterministic Risk Score ---
    corroborated_non_ti_block = bool(
        sanitizer_force_block
        or (
            ml_suspicious
            and llm_escalates
            and (
                (ml_prob is not None and ml_prob >= 0.70)
                or llm_high_risk
                or sanitizer_has_warnings
            )
        )
    )
    has_positive_warning_signal = bool(
        sanitizer_has_warnings
        or prompt_injection_detected
        or has_non_enforcing_match
        or ml_suspicious
        or llm_escalates
    )

    if provenance_failed:
        final_decision = PolicyDecision.BLOCK
        analysis_status = PolicyAnalysisStatus.PROVENANCE_FAILED
        risk_score = 90.0
    elif invalid_input:
        final_decision = PolicyDecision.BLOCK
        analysis_status = PolicyAnalysisStatus.INVALID_INPUT
        risk_score = 90.0
    elif confirmed_threat_hit:
        final_decision = PolicyDecision.BLOCK
        analysis_status = (
            PolicyAnalysisStatus.INCOMPLETE
            if incomplete_analysis
            else PolicyAnalysisStatus.COMPLETE_WITH_WARNINGS
        )
        risk_score = 100.0
    elif contradictory_threat_block:
        final_decision = PolicyDecision.BLOCK
        analysis_status = PolicyAnalysisStatus.PROVENANCE_FAILED
        risk_score = 95.0
    elif corroborated_non_ti_block:
        final_decision = PolicyDecision.BLOCK
        analysis_status = (
            PolicyAnalysisStatus.INCOMPLETE
            if incomplete_analysis
            else PolicyAnalysisStatus.COMPLETE_WITH_WARNINGS
        )
        risk_score = max(85.0, float(ml_score_100 or 0))
    elif (
        has_positive_warning_signal
        or llm_uncertain
        or llm_warning_present
        or incomplete_analysis
    ):
        final_decision = PolicyDecision.WARN
        analysis_status = (
            PolicyAnalysisStatus.INCOMPLETE
            if incomplete_analysis
            else PolicyAnalysisStatus.COMPLETE_WITH_WARNINGS
        )
        if has_positive_warning_signal or llm_warning_present:
            warning_floor = (
                75.0
                if (llm_high_risk or sanitizer_high_count > 0 or prompt_injection_detected)
                else 65.0
            )
            risk_score = max(warning_floor, float(ml_score_100 or 0))
        else:
            risk_score = max(50.0, float(ml_score_100 or 0))
    else:
        # Strict ALLOW gate: provenance valid, complete TI verified clean (URLhaus + GSB),
        # ML valid below threshold, zero sanitizer/injection findings, LLM not escalating/uncertain.
        assert ml_clean and ml_prob is not None
        final_decision = PolicyDecision.ALLOW
        analysis_status = PolicyAnalysisStatus.COMPLETE
        risk_score = round(min(ml_prob * 100.0, 29.0), 2)
        reasons.append(
            PolicyReason(
                code=PolicyReasonCode.ALL_REQUIRED_CHECKS_CLEAN,
                source="policy_guard",
                severity=FindingSeverity.INFO,
                summary=(
                    "All required sanitization, complete threat-intelligence, and ML checks "
                    "completed cleanly."
                ),
            )
        )

    ordered_reasons = _dedupe_and_order_reasons(reasons)
    explanation = _build_safe_explanation(
        decision=final_decision,
        analysis_status=analysis_status,
        reasons=ordered_reasons,
    )

    # Strictly non-sensitive structured audit metadata (no secrets, credentials, or prompts).
    audit_metadata = {
        "decision": final_decision.value,
        "analysis_status": analysis_status.value,
        "target_type": policy_input.target_type.value,
        "normalized_hostname": normalized_host,
        "trusted_domain_matched": trusted_domain_matched,
        "confirmed_threat_hit": confirmed_threat_hit,
        "incomplete_analysis": incomplete_analysis,
        "reason_codes": [reason.code.value for reason in ordered_reasons],
        "threat_intel": {
            "confirmed_sources": sorted(set(confirmed_sources)),
            "non_enforcing_sources": sorted(set(non_enforcing_sources)),
            "clean_sources": sorted(clean_set),
            "unavailable_or_disabled_sources": sorted(set(unavailable_or_disabled_sources)),
            "contradictory_sources": sorted(set(contradictory_sources)),
        },
        "ml": {
            "status": ml.status.value if ml is not None else "missing",
            "risk_probability": ml_prob,
            "threshold": ml_threshold,
            "model_version": ml.model_version if ml is not None else None,
        },
        "llm": {
            "present": llm is not None,
            "status": llm.status.value if llm is not None else None,
            "risk_assessment": (
                llm.risk_assessment.value if llm is not None and llm.risk_assessment else None
            ),
            "warnings_present": llm_warning_present,
            "advisory_only": llm.advisory_only if llm is not None else True,
            "can_authorize_safe": llm.can_authorize_safe if llm is not None else False,
        },
        "sanitizer": {
            "status": sanitization.status.value,
            "is_valid": sanitization.is_valid,
            "provenance_verified": provenance_verified,
            "raw_evidence_present": raw_evidence_present,
            "warnings_count": len(sanitization.warnings),
            "security_finding_count": len(sanitization.security_findings),
            "prompt_injection_indicator_count": len(sanitization.prompt_injection_indicators),
            "sensitive_finding_count": len(sanitization.sensitive_data_findings),
            "sensitive_counts_by_category": dict(
                sanitization.redaction_metadata.counts_by_category
            ),
        },
    }

    return PolicyDecisionResult(
        final_decision=final_decision,
        analysis_status=analysis_status,
        risk_score=min(100.0, max(0.0, float(risk_score))),
        normalized_target=normalized_target,
        trusted_domain_matched=trusted_domain_matched,
        confirmed_threat_hit=confirmed_threat_hit,
        incomplete_analysis=incomplete_analysis,
        reasons=ordered_reasons,
        decision_explanation=explanation,
        audit_metadata=audit_metadata,
    )


# What we have coded so far: Implemented deterministic Policy Guard in app/services/policy_guard.py.
