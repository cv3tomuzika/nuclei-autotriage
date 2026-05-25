"""Parse matchers/extractors from a Nuclei template YAML and find their evidence in text.

Supports the modern `http:` block and the legacy `requests:` block, plus:
- word / regex / status matchers,
- DSL matchers (strings pulled out of contains()/contains_any()/contains_all()),
- regex extractors used as evidence hints.
"""
from __future__ import annotations

import re
import warnings
from typing import Any, Dict, List

import yaml

from .templates import read_file_text, resolve_template_path

_matchers_cache: Dict[str, List[Dict[str, Any]]] = {}


def extract_matchers(yaml_text: str) -> List[Dict[str, Any]]:
    """Extract matchers (words, regex, status, DSL-derived) from a template YAML."""
    try:
        tpl = yaml.safe_load(yaml_text)
    except Exception:
        return []

    matchers: List[Dict[str, Any]] = []
    if not isinstance(tpl, dict):
        return matchers

    requests_list = None
    if "http" in tpl and isinstance(tpl["http"], list):
        requests_list = tpl["http"]
    elif "requests" in tpl and isinstance(tpl["requests"], list):
        requests_list = tpl["requests"]

    if not requests_list:
        return matchers

    for req in requests_list:
        if not isinstance(req, dict):
            continue

        if "matchers" in req and isinstance(req["matchers"], list):
            for m in req["matchers"]:
                if not isinstance(m, dict):
                    continue
                matcher_type = m.get("type", "")

                if matcher_type == "status":
                    matchers.append({
                        "type": "status",
                        "status": m.get("status", []) or [],
                        "source": "matcher",
                    })
                    continue

                if matcher_type == "dsl":
                    matchers.extend(_extract_dsl_matchers(m.get("dsl", []) or []))
                    continue

                matchers.append({
                    "type": matcher_type,
                    "part": m.get("part", "body"),
                    "words": m.get("words", []) or [],
                    "regex": m.get("regex", []) or [],
                    "source": "matcher",
                })

        if "extractors" in req and isinstance(req["extractors"], list):
            for ex in req["extractors"]:
                if not isinstance(ex, dict):
                    continue
                if ex.get("type") == "regex":
                    regex_list = ex.get("regex", []) or []
                    if isinstance(regex_list, list) and regex_list:
                        matchers.append({
                            "type": "regex",
                            "part": ex.get("part", "body"),
                            "words": [],
                            "regex": regex_list,
                            "source": "extractor",
                            "name": ex.get("name"),
                        })

    return matchers


def _extract_dsl_matchers(dsl_expressions: List[Any]) -> List[Dict[str, Any]]:
    """Pull literal strings out of contains()/contains_any()/contains_all() in DSL expressions."""
    out: List[Dict[str, Any]] = []
    for expr in dsl_expressions:
        if not isinstance(expr, str):
            continue

        for func_match in re.finditer(r"contains(?:_any|_all)?\s*\([^)]+\)", expr, flags=re.IGNORECASE):
            func_call = func_match.group(0)
            bracket_content = re.search(r"\((.+)\)", func_call)
            if not bracket_content:
                continue
            args_str = bracket_content.group(1)

            first_arg_match = re.match(r"\s*(\w+)(?:_\d+)?", args_str)
            if first_arg_match and first_arg_match.group(1).lower() == "header":
                func_part = "header"
            else:
                func_part = "body"

            pattern_matches: List[str] = []
            i = 0
            while i < len(args_str) and args_str[i] != ",":
                i += 1
            if i < len(args_str):
                i += 1

            while i < len(args_str):
                while i < len(args_str) and args_str[i] in " ,":
                    i += 1
                if i >= len(args_str):
                    break
                if args_str[i] in "\"'":
                    quote_char = args_str[i]
                    i += 1
                    start = i
                    while i < len(args_str):
                        if args_str[i] == "\\" and i + 1 < len(args_str):
                            i += 2
                        elif args_str[i] == quote_char:
                            if i + 1 >= len(args_str) or args_str[i + 1] in " ,)":
                                pattern = args_str[start:i]
                                pattern = pattern.replace('\\"', '"').replace("\\'", "'")
                                pattern = pattern.replace("\\\\", "\\")
                                if pattern:
                                    pattern_matches.append(pattern)
                                i += 1
                                break
                            i += 1
                        else:
                            i += 1
                else:
                    while i < len(args_str) and args_str[i] != ",":
                        i += 1

            words_from_func: List[str] = []
            regex_from_func: List[str] = []
            for pattern in pattern_matches:
                pattern = pattern.replace("\\\\", "\\").replace('\\"', '"').replace("\\'", "'")
                while len(pattern) >= 2 and pattern[0] == "\\" and pattern[1] in "\"'":
                    pattern = pattern[1:]
                if "{{" in pattern and "}}" in pattern:
                    regex_pattern = re.escape(pattern)
                    regex_pattern = re.sub(r"\\\{\\\{[^}]+\\\}\\\}", r"[^\"'<>]+", regex_pattern)
                    regex_from_func.append(regex_pattern)
                else:
                    words_from_func.append(pattern)

            if words_from_func or regex_from_func:
                out.append({
                    "type": "word" if words_from_func else "regex",
                    "part": func_part,
                    "words": words_from_func,
                    "regex": regex_from_func,
                    "source": "dsl_matcher",
                })
    return out


def find_matches(text: str, matchers: List[Dict[str, Any]], part: str = "body", max_matches_per_pattern: int = 5):
    """Find template patterns in text, returning evidence dicts with surrounding context."""
    evidence = []
    pattern_counts: Dict[str, int] = {}

    for m in matchers:
        matcher_part = m.get("part", "body")
        if part != "all" and matcher_part != part:
            continue

        for w in m.get("words", []):
            pattern_key = f"word:{w}"
            count = pattern_counts.get(pattern_key, 0)
            for match in re.finditer(re.escape(w), text, flags=re.I):
                if count >= max_matches_per_pattern:
                    break
                start = max(0, match.start() - 50)
                end = min(len(text), match.end() + 50)
                context = text[start:end].replace("\r", "").replace("\n", " ")
                evidence.append({
                    "type": "word", "pattern": w, "source": m.get("source", "matcher"),
                    "part": matcher_part, "context": context,
                })
                count += 1
                pattern_counts[pattern_key] = count

        for r in m.get("regex", []):
            pattern_key = f"regex:{r}"
            count = pattern_counts.get(pattern_key, 0)
            try:
                with warnings.catch_warnings():
                    warnings.filterwarnings("ignore", category=FutureWarning, module="re")
                    try:
                        regex_pattern = re.compile(r, flags=re.I)
                    except re.error:
                        regex_pattern = re.compile(r, flags=0)
                    for match in regex_pattern.finditer(text):
                        if count >= max_matches_per_pattern:
                            break
                        start = max(0, match.start() - 50)
                        end = min(len(text), match.end() + 50)
                        context = text[start:end].replace("\r", "").replace("\n", " ")
                        evidence.append({
                            "type": "regex", "pattern": r, "source": m.get("source", "matcher"),
                            "part": matcher_part, "context": context,
                        })
                        count += 1
                        pattern_counts[pattern_key] = count
            except re.error:
                continue
    return evidence


def load_matchers_from_template(template_value: str, templates_dir: str) -> List[Dict[str, Any]]:
    cache_key = f"{template_value}||{templates_dir}"
    if cache_key in _matchers_cache:
        return _matchers_cache[cache_key]
    template_path = resolve_template_path(template_value, templates_dir)
    if not template_path:
        _matchers_cache[cache_key] = []
        return []
    text = read_file_text(template_path)
    if text is None:
        _matchers_cache[cache_key] = []
        return []
    result = extract_matchers(text)
    _matchers_cache[cache_key] = result
    return result
