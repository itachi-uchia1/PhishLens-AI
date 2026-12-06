"""Placeholder LLM contextual analyzer adapter (deferred beyond Prompt 1)."""

from __future__ import annotations


async def analyze_with_llm_placeholder(sanitized_context: dict[str, object]) -> dict[str, object]:
    """Placeholder LLM contextual analyzer; deferred to later milestone."""
    raise NotImplementedError(
        "LLM analyzer service is a Prompt 1 placeholder and not yet implemented."
    )


# What we have coded so far: Created LLM analyzer stub in app/services/llm_analyzer.py.
