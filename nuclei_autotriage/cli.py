"""CLI: read nuclei JSONL findings, triage each, write findings + `triage` field as JSONL.

    nuclei -u http://target/ -jsonl -irr -debug-resp | nuclei-autotriage > triaged.jsonl
    nuclei-autotriage findings.jsonl -o triaged.jsonl
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional, TextIO

from .llm import LLMClient, LLMError
from .templates import default_templates_dir
from .triage import Prompts, triage_finding


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="nuclei-autotriage",
        description="LLM triage for raw Nuclei findings: verdict + confidence + reason.",
    )
    p.add_argument("input", nargs="?", default="-", help="nuclei JSONL file, or '-'/omitted for stdin.")
    p.add_argument("-o", "--output", default="-", help="output JSONL file, or '-'/omitted for stdout.")
    p.add_argument("--base-url", default=os.environ.get("OPENAI_BASE_URL", "http://localhost:8000/v1"),
                   help="OpenAI-compatible base URL (env OPENAI_BASE_URL).")
    p.add_argument("--api-key", default=os.environ.get("OPENAI_API_KEY", ""),
                   help="API key (env OPENAI_API_KEY). Empty is fine for local vLLM/Ollama.")
    p.add_argument("--model", default=os.environ.get("OPENAI_MODEL"),
                   help="Model name (env OPENAI_MODEL). Required.")
    p.add_argument("--templates-dir", default=None,
                   help="Nuclei templates dir override (env NUCLEI_TEMPLATES_DIR, else ~/nuclei-templates).")
    p.add_argument("--concurrency", type=int, default=4, help="Parallel findings (default 4).")
    p.add_argument(
        "--max-body-chars", type=int, default=2000,
        help="Response-body budget (chars) before evidence-aware truncation. The model still "
             "receives the head, the tail, and windows around matched evidence, so the snippet "
             "may exceed this; larger = more context, more tokens (default 2000).",
    )
    p.add_argument("--disable-thinking", action="store_true",
                   help="Disable model thinking (Qwen/vLLM chat_template_kwargs.enable_thinking=false).")
    p.add_argument("--only-verdict", choices=["true", "false", "null"], default=None,
                   help="Only emit findings with this verdict.")
    p.add_argument("--min-confidence", type=float, default=None, help="Only emit findings with confidence >= this.")
    p.add_argument("-v", "--verbose", action="store_true", help="Verbose errors to stderr.")
    return p


def _open_input(path: str) -> TextIO:
    if path in ("-", ""):
        return sys.stdin
    return open(path, "r", encoding="utf-8")


def _open_output(path: str) -> TextIO:
    if path in ("-", ""):
        return sys.stdout
    return open(path, "w", encoding="utf-8")


def _read_findings(stream: TextIO) -> List[Dict[str, Any]]:
    findings = []
    for line_num, line in enumerate(stream, 1):
        line = line.strip()
        if not line:
            continue
        try:
            findings.append(json.loads(line))
        except json.JSONDecodeError as exc:
            print(f"[warn] skipping line {line_num}: invalid JSON ({exc})", file=sys.stderr)
    return findings


def _verdict_label(verdict: Optional[bool]) -> str:
    return {True: "true", False: "false", None: "null"}[verdict]


def _passes_filters(triage: Dict[str, Any], args: argparse.Namespace) -> bool:
    if args.only_verdict is not None and _verdict_label(triage.get("verdict")) != args.only_verdict:
        return False
    if args.min_confidence is not None:
        conf = triage.get("confidence")
        if conf is None or conf < args.min_confidence:
            return False
    return True


def main(argv: Optional[List[str]] = None) -> int:
    args = _build_arg_parser().parse_args(argv)

    if not args.model:
        print(
            "error: model not set. Pass --model or set OPENAI_MODEL.\n"
            "  export OPENAI_BASE_URL=http://localhost:8000/v1\n"
            "  export OPENAI_API_KEY=...        # empty ok for local vLLM/Ollama\n"
            "  export OPENAI_MODEL=<model-name>",
            file=sys.stderr,
        )
        return 2

    templates_dir = args.templates_dir or default_templates_dir()
    prompts = Prompts.load_default()
    llm = LLMClient(
        base_url=args.base_url,
        api_key=args.api_key,
        model=args.model,
        disable_thinking=args.disable_thinking,
    )

    in_stream = _open_input(args.input)
    try:
        findings = _read_findings(in_stream)
    finally:
        if in_stream is not sys.stdin:
            in_stream.close()

    total = len(findings)
    if total == 0:
        print("[warn] no findings on input", file=sys.stderr)
        return 0

    def work(idx_finding):
        idx, finding = idx_finding
        try:
            triage = triage_finding(
                finding, llm=llm, prompts=prompts,
                templates_dir=templates_dir, max_body_chars=args.max_body_chars,
            )
            return idx, finding, triage, None
        except (LLMError, Exception) as exc:  # noqa: BLE001 — keep going on per-finding errors
            return idx, finding, None, str(exc)

    results: Dict[int, Dict[str, Any]] = {}
    counts = {"true": 0, "false": 0, "null": 0, "error": 0}

    with ThreadPoolExecutor(max_workers=max(1, args.concurrency)) as ex:
        futures = [ex.submit(work, (i, f)) for i, f in enumerate(findings)]
        done = 0
        for fut in as_completed(futures):
            idx, finding, triage, err = fut.result()
            done += 1
            tid = finding.get("template-id") or "?"
            mname = finding.get("matcher-name") or "-"
            if err is not None:
                counts["error"] += 1
                print(f"[{done}/{total}] {tid}/{mname}  → ERROR: {err}", file=sys.stderr)
                if args.verbose:
                    import traceback
                    traceback.print_exc(file=sys.stderr)
                continue
            counts[_verdict_label(triage["verdict"])] += 1
            conf = triage.get("confidence")
            conf_s = f"{conf:.2f}" if isinstance(conf, float) else "  - "
            print(f"[{done}/{total}] {tid}/{mname}  → {_verdict_label(triage['verdict']):<5} conf={conf_s}", file=sys.stderr)
            enriched = dict(finding)
            enriched["triage"] = triage
            results[idx] = enriched

    out_stream = _open_output(args.output)
    emitted = 0
    try:
        for idx in range(total):
            enriched = results.get(idx)
            if enriched is None:
                continue
            if not _passes_filters(enriched["triage"], args):
                continue
            out_stream.write(json.dumps(enriched, ensure_ascii=False) + "\n")
            emitted += 1
    finally:
        if out_stream is not sys.stdout:
            out_stream.close()

    print(
        "─" * 60 + "\n"
        f"{total} findings | true={counts['true']} false={counts['false']} "
        f"null={counts['null']} error={counts['error']} | emitted={emitted}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
