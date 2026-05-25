"""Normalize/validate the LLM outputs of stage 1 (verification) and stage 2 (confidence)."""
from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")


def normalize_verification(result: Dict[str, Any]) -> Tuple[Optional[bool], Optional[str], Optional[str]]:
    """Return (verification_tag, severity, verdict) with invalid values coerced to None."""
    v_tag = result.get("verification_tag")
    severity = result.get("severity")
    verdict = result.get("verdict")

    if v_tag not in (True, False, None):
        v_tag = None
    if severity is not None and severity not in VALID_SEVERITIES:
        severity = None
    if verdict is not None:
        verdict = str(verdict)

    return v_tag, severity, verdict


def normalize_confidence(result: Optional[Dict[str, Any]]) -> Optional[float]:
    """Return confidence_score clamped to [0, 1], or None."""
    if not result:
        return None
    cs = result.get("confidence_score")
    if cs is None:
        return None
    try:
        cs = float(cs)
    except (ValueError, TypeError):
        return None
    return max(0.0, min(1.0, cs))
