"""Two-stage triage of a single Nuclei finding.

Stage 1 (verification): falsifier-first verdict → verification_tag (true/false/null) + severity + verdict text.
Stage 2 (confidence): red-team challenge of stage 1 → confidence_score in [0, 1].

Stage 2 runs only when stage 1 produced a definite true/false (null findings get no confidence).
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from importlib import resources
from typing import Any, Dict, Optional

from .llm import LLMClient, build_confidence_prompt, build_verification_prompt
from .normalize import normalize_confidence, normalize_verification
from .preprocess import preprocess_nuclei_debug
from .templates import default_templates_dir, load_template_text

MAX_TOKENS_STAGE1 = 4000
MAX_TOKENS_STAGE2 = 2000


@dataclass
class Prompts:
    verification: str
    confidence_true: str
    confidence_false: str

    @classmethod
    def load_default(cls) -> "Prompts":
        pkg = resources.files(__package__) / "prompts"
        return cls(
            verification=(pkg / "verification.txt").read_text(encoding="utf-8"),
            confidence_true=(pkg / "confidence_true.txt").read_text(encoding="utf-8"),
            confidence_false=(pkg / "confidence_false.txt").read_text(encoding="utf-8"),
        )


def triage_finding(
    finding: Dict[str, Any],
    *,
    llm: LLMClient,
    prompts: Prompts,
    templates_dir: Optional[str] = None,
    max_body_chars: int = 2000,
) -> Dict[str, Any]:
    """Triage one raw nuclei finding. Returns the `triage` sub-object."""
    templates_dir = templates_dir or default_templates_dir()

    template_path, template_text = load_template_text(finding, templates_dir)
    degraded = None
    if not template_text:
        template_text = ""
        degraded = "template_yaml_missing"

    preprocessed = preprocess_nuclei_debug(finding, templates_dir, max_body_chars=max_body_chars)

    # Stage 1 — verification
    t0 = time.monotonic()
    prompt1 = build_verification_prompt(prompts.verification, preprocessed, template_text)
    stage1_raw = llm.complete_json(prompt1, temperature=0.0, top_p=0.4, max_tokens=MAX_TOKENS_STAGE1)
    stage1_ms = int((time.monotonic() - t0) * 1000)

    v_tag, severity, verdict = normalize_verification(stage1_raw)

    # Stage 2 — confidence (only for definite true/false)
    confidence: Optional[float] = None
    stage2_ms: Optional[int] = None
    if v_tag is not None:
        prompt2_text = prompts.confidence_true if v_tag is True else prompts.confidence_false
        first_result = {"verification_tag": v_tag, "severity": severity, "verdict": verdict}
        prompt2 = build_confidence_prompt(prompt2_text, first_result, preprocessed, template_text)
        t1 = time.monotonic()
        stage2_raw = llm.complete_json(prompt2, temperature=0.0, top_p=0.2, max_tokens=MAX_TOKENS_STAGE2)
        stage2_ms = int((time.monotonic() - t1) * 1000)
        confidence = normalize_confidence(stage2_raw)

    out: Dict[str, Any] = {
        "verdict": v_tag,
        "confidence": confidence,
        "reason": verdict,
        "severity": severity,
        "model": llm.model,
        "stage1_ms": stage1_ms,
        "stage2_ms": stage2_ms,
    }
    if degraded:
        out["degraded"] = degraded
    return out
