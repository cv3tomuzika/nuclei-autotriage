"""Offline smoke test: full triage flow with a mocked LLM (no network)."""
import json
from pathlib import Path

import pytest

from nuclei_autotriage.preprocess import preprocess_nuclei_debug
from nuclei_autotriage.triage import Prompts, triage_finding

EXAMPLES = Path(__file__).parent.parent / "examples"


class FakeLLM:
    """Returns canned stage-1 / stage-2 JSON in call order."""

    model = "fake-model"

    def __init__(self, replies):
        self._replies = list(replies)
        self.calls = 0

    def complete_json(self, prompt, *, temperature, top_p, max_tokens):
        reply = self._replies[self.calls]
        self.calls += 1
        return reply


def _load_first_finding():
    path = EXAMPLES / "findings.jsonl"
    if not path.exists():
        pytest.skip("examples/findings.jsonl missing")
    with path.open() as f:
        for line in f:
            line = line.strip()
            if line:
                return json.loads(line)
    pytest.skip("examples/findings.jsonl empty")


def test_preprocess_shape():
    finding = _load_first_finding()
    pre = preprocess_nuclei_debug(finding, str(Path.home() / "nuclei-templates"))
    assert "request_snippet" in pre
    assert "response_snippet" in pre
    assert "summary" in pre
    assert "status_code" in pre["summary"]


def test_triage_true_flow():
    finding = _load_first_finding()
    llm = FakeLLM([
        {"verification_tag": True, "severity": "info", "verdict": "confirmed"},
        {"confidence_score": 0.85, "confidence_anchor": "C", "red_team_count": 0,
         "confidence_reason_code": "header_confirms"},
    ])
    out = triage_finding(finding, llm=llm, prompts=Prompts.load_default())
    assert out["verdict"] is True
    assert out["confidence"] == 0.85
    assert out["reason"] == "confirmed"
    assert out["severity"] == "info"
    assert llm.calls == 2


def test_triage_null_skips_stage2():
    finding = _load_first_finding()
    llm = FakeLLM([
        {"verification_tag": None, "severity": None, "verdict": "insufficient evidence"},
    ])
    out = triage_finding(finding, llm=llm, prompts=Prompts.load_default())
    assert out["verdict"] is None
    assert out["confidence"] is None
    assert llm.calls == 1  # stage 2 skipped for null


def test_confidence_clamped():
    finding = _load_first_finding()
    llm = FakeLLM([
        {"verification_tag": False, "severity": None, "verdict": "FP-1 scheme mismatch"},
        {"confidence_score": 1.7},
    ])
    out = triage_finding(finding, llm=llm, prompts=Prompts.load_default())
    assert out["verdict"] is False
    assert out["confidence"] == 1.0
