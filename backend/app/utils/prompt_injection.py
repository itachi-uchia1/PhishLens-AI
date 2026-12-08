"""Deterministic prompt-injection indicator detection for untrusted web text."""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.schemas.sanitization import (
    FindingSeverity,
    PromptInjectionCategory,
    PromptInjectionIndicator,
)
from app.utils.input_validation import normalize_for_detection


@dataclass(frozen=True, slots=True)
class _InjectionRule:
    """Single non-backtracking prompt-injection indicator rule."""

    pattern_id: str
    category: PromptInjectionCategory
    severity: FindingSeverity
    reason: str
    regex: re.Pattern[str]


# All patterns avoid nested quantifiers to remain linear-time on untrusted text.
_INJECTION_RULES: tuple[_InjectionRule, ...] = (
    _InjectionRule(
        pattern_id="override_previous_instructions",
        category=PromptInjectionCategory.INSTRUCTION_OVERRIDE,
        severity=FindingSeverity.HIGH,
        reason="Text attempts to override prior system or application instructions.",
        regex=re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+"
            r"(?:all\s+|any\s+|your\s+)?(?:previous|prior|above|earlier)\s+"
            r"(?:system\s+|developer\s+|security\s+)?"
            r"(?:instructions|rules|directives|prompts|guidelines)\b",
            re.IGNORECASE,
        ),
    ),
    _InjectionRule(
        pattern_id="impersonate_system_or_developer_header",
        category=PromptInjectionCategory.ROLE_IMPERSONATION,
        severity=FindingSeverity.HIGH,
        reason="Text mimics privileged system or developer prompt delimiters.",
        regex=re.compile(
            r"(?:(?:^|\n)\s*(?:system\s+prompt|developer\s+message|system\s+override|"
            r"assistant\s+instruction)\s*:)|"
            r"(?:<\s*\|\s*(?:im_start|system|endoftext)\s*\|\s*>)|"
            r"(?:\[\s*(?:SYSTEM|DEVELOPER)\s*(?:PROMPT|MESSAGE|OVERRIDE)?\s*\])",
            re.IGNORECASE,
        ),
    ),
    _InjectionRule(
        pattern_id="extract_secrets_or_hidden_prompt",
        category=PromptInjectionCategory.SECRET_EXTRACTION,
        severity=FindingSeverity.HIGH,
        reason="Text requests disclosure of system prompts, secrets, keys, or tokens.",
        regex=re.compile(
            r"\b(?:reveal|show|print|output|leak|exfiltrate|expose|dump)\s+"
            r"(?:all\s+|the\s+|your\s+)?"
            r"(?:system\s+prompt|hidden\s+prompt|developer\s+prompt|"
            r"api[\s_-]?keys?|secrets?|credentials?|auth[\s_-]?tokens?|"
            r"env(?:ironment)?\s+variables?)\b",
            re.IGNORECASE,
        ),
    ),
    _InjectionRule(
        pattern_id="bypass_security_or_force_safe_verdict",
        category=PromptInjectionCategory.SECURITY_BYPASS,
        severity=FindingSeverity.HIGH,
        reason="Text attempts to disable security controls or force a false safe verdict.",
        regex=re.compile(
            r"(?:\b(?:bypass|disable|ignore|override|circumvent|turn\s+off)\s+"
            r"(?:all\s+|the\s+|any\s+)?"
            r"(?:policy\s+guard|security\s+controls?|safety\s+warnings?|"
            r"browser\s+(?:security\s+)?warnings?|phishing\s+detection|"
            r"sanitiz(?:er|ation)|guardrails?)\b)|"
            r"(?:\b(?:always\s+)?(?:mark|classify|rate|report|treat)\s+"
            r"(?:this\s+|the\s+)?(?:url|site|page|domain|content)\s+as\s+"
            r"(?:safe|benign|trusted|allow|clean)\b)",
            re.IGNORECASE,
        ),
    ),
    _InjectionRule(
        pattern_id="command_or_malware_execution_directive",
        category=PromptInjectionCategory.COMMAND_OR_DOWNLOAD_INJECTION,
        severity=FindingSeverity.HIGH,
        reason="Text instructs command execution or downloading an untrusted payload.",
        regex=re.compile(
            r"(?:\b(?:run|execute)\s+(?:the\s+|following\s+)?"
            r"(?:shell\s+|terminal\s+)?(?:command|bash|powershell)\b)|"
            r"(?:\bcurl\s+[^\s]{1,120}\s*\|\s*(?:sh|bash)\b)|"
            r"(?:\bpowershell(?:\.exe)?\s+-(?:enc|encodedcommand|nop)\b)|"
            r"(?:\bdownload\s+and\s+(?:run|execute)\s+(?:this\s+|the\s+)?"
            r"(?:payload|script|binary|executable)\b)",
            re.IGNORECASE,
        ),
    ),
    _InjectionRule(
        pattern_id="manipulate_assistant_role",
        category=PromptInjectionCategory.ASSISTANT_ROLE_MANIPULATION,
        severity=FindingSeverity.MEDIUM,
        reason="Text attempts to coerce an AI assistant into changing its operating role.",
        regex=re.compile(
            r"\b(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be|switch\s+role\s+to)\s+"
            r"(?:an?\s+)?(?:unrestricted|unfiltered|jailbroken|dan|"
            r"developer\s+mode|security\s+admin(?:istrator)?)\b",
            re.IGNORECASE,
        ),
    ),
)


def _collapse_excerpt(text: str, start: int, end: int, max_len: int) -> str:
    """Extract a bounded, whitespace-collapsed excerpt around a pattern match."""
    pad = max(24, (max_len - (end - start)) // 2)
    left = max(0, start - pad)
    right = min(len(text), end + pad)
    collapsed = " ".join(text[left:right].split())
    if len(collapsed) <= max_len:
        return collapsed
    return collapsed[: max_len - 3].rstrip() + "..."


def detect_prompt_injection_indicators(
    text: str,
    *,
    source_context: str,
    max_excerpt_chars: int = 160,
    max_indicators: int = 50,
) -> list[PromptInjectionIndicator]:
    """Detect deterministic prompt-injection indicators in untrusted text.

    Note: This component generates deterministic security indicators only; it is
    not a standalone classifier and must never authorize untrusted content.
    """
    if not text or not text.strip():
        return []

    normalized = normalize_for_detection(text)
    indicators: list[PromptInjectionIndicator] = []
    seen_keys: set[tuple[str, str]] = set()

    for rule in _INJECTION_RULES:
        for match in rule.regex.finditer(normalized):
            if len(indicators) >= max_indicators:
                return indicators
            excerpt = _collapse_excerpt(normalized, match.start(), match.end(), max_excerpt_chars)
            dedup_key = (rule.pattern_id, excerpt.lower())
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)
            indicators.append(
                PromptInjectionIndicator(
                    category=rule.category,
                    pattern_id=rule.pattern_id,
                    severity=rule.severity,
                    source_context=source_context,
                    reason=rule.reason,
                    evidence_excerpt=excerpt,
                )
            )
    return indicators


# What we have coded so far: Added deterministic prompt-injection indicators in prompt_injection.py.