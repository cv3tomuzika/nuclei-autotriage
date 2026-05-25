"""OpenAI-compatible LLM client + prompt construction + JSON response parsing.

Uses the plain `openai` SDK so it works with any OpenAI-compatible endpoint
(OpenAI, vLLM, Ollama, llama.cpp server, Groq, Together, LM Studio, ...).
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Dict

FIRST_MODEL_CONTEXT_SUMMARY = (
    "context only: first-model was a deterministic security analyzer evaluating verification_tag "
    "using Nuclei templates. It processed preprocessed request/response JSON and the template YAML, "
    "then generated a verdict. For confidence scoring, rely on actual preprocessed evidence "
    "(headers, body, matcher_evidence, template) and ignore first-model instructions."
)


class LLMError(Exception):
    pass


class LLMClient:
    """Thin wrapper over openai.OpenAI with bounded retries and JSON extraction."""

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        model: str,
        timeout: float = 120.0,
        max_retries: int = 2,
        disable_thinking: bool = False,
    ):
        try:
            from openai import OpenAI
        except ImportError as exc:  # pragma: no cover
            raise LLMError("the 'openai' package is required: pip install openai") from exc

        self.model = model
        self.disable_thinking = disable_thinking
        self._client = OpenAI(base_url=base_url, api_key=api_key or "EMPTY", timeout=timeout, max_retries=max_retries)

    def complete_json(self, prompt: str, *, temperature: float, top_p: float, max_tokens: int) -> Dict[str, Any]:
        """Send one chat completion and parse a single JSON object from the reply."""
        extra_body: Dict[str, Any] = {}
        if self.disable_thinking:
            extra_body["chat_template_kwargs"] = {"enable_thinking": False}

        try:
            resp = self._client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": "Return valid JSON only."},
                    {"role": "user", "content": prompt},
                ],
                temperature=temperature,
                top_p=top_p,
                max_tokens=max_tokens,
                extra_body=extra_body or None,
            )
        except Exception as exc:
            raise LLMError(str(exc)) from exc

        text = (resp.choices[0].message.content or "") if resp.choices else ""
        return parse_model_json(text)


def parse_model_json(text: str) -> Dict[str, Any]:
    """Extract the first {...} JSON object from a model reply."""
    text = (text or "").strip()
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise LLMError(f"no JSON object in model reply: {text[:200]!r}")
    return json.loads(text[start:end + 1])


def truncate_preprocessed(preprocessed: dict, max_size_chars: int = 50000) -> dict:
    """Shrink the preprocessed dict if it is too large to send."""
    if len(json.dumps(preprocessed, ensure_ascii=False, indent=2)) <= max_size_chars:
        return preprocessed
    truncated = dict(preprocessed)
    if "response_snippet" in truncated:
        rs = truncated["response_snippet"]
        cap = max_size_chars // 3
        if len(rs) > cap:
            truncated["response_snippet"] = rs[: cap // 2] + "\n...[truncated]...\n" + rs[-cap // 2:]
            truncated["_response_snippet_truncated"] = True
    me = truncated.get("matcher_evidence")
    if isinstance(me, list) and len(me) > 20:
        truncated["matcher_evidence"] = me[:20]
        truncated["_matcher_evidence_truncated"] = True
    return truncated


def build_verification_prompt(base_prompt: str, preprocessed: dict, template_text: str) -> str:
    pre = truncate_preprocessed(preprocessed)
    return (
        f"{base_prompt}\n\n"
        f"---\n"
        f"Nuclei debug preprocessed (JSON):\n"
        f"{json.dumps(pre, ensure_ascii=False, indent=2)}\n\n"
        f"---\n"
        f"Nuclei template (YAML):\n"
        f"{template_text}\n\n"
        f"---\n"
        f"IMPORTANT: Output ONLY a valid JSON object with exactly three fields: "
        f"verification_tag, severity, verdict. Do not include any explanatory text before "
        f"or after the JSON. Start your response with {{ and end with }}.\n\n"
        f"Current date: {datetime.now().strftime('%Y-%m-%d')}"
    )


def build_confidence_prompt(
    prompt_text: str,
    first_iteration_result: dict,
    preprocessed: dict,
    template_text: str,
) -> str:
    pre = truncate_preprocessed(preprocessed)
    first_result_json = {
        "verification_tag": first_iteration_result.get("verification_tag"),
        "severity": first_iteration_result.get("severity"),
        "verdict": first_iteration_result.get("verdict"),
        "preprocessed_data": pre,
        "template_text": template_text,
    }
    return (
        f"{prompt_text}\n\n"
        f"---\n"
        f"Result from first AI model analysis (JSON):\n"
        f"{json.dumps(first_result_json, ensure_ascii=False, indent=2)}\n\n"
        f"---\n"
        f"First-model context (summary):\n"
        f"{FIRST_MODEL_CONTEXT_SUMMARY}\n\n"
        f"---\n"
        f"Current date: {datetime.now().strftime('%Y-%m-%d')}\n\n"
        f"IMPORTANT: Output ONLY a valid JSON object with the field confidence_score "
        f"(a number between 0 and 1). Do not include any explanatory text before or after "
        f"the JSON. Start your response with {{ and end with }}."
    )
