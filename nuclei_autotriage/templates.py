"""Resolve and load Nuclei template YAML files.

Resolution order for a finding's template (highest priority first):
1. explicit --templates-dir (passed in as templates_dir)
2. the absolute `template-path` emitted by nuclei in the finding itself
3. ~/nuclei-templates (nuclei's default install location)

Each finding carries `template` (relative path), `template-path` (absolute),
and `template-id`; we try all of them.

Safety: the `template` / `template-path` values come from the input findings. To keep a
malicious or malformed finding from turning template loading into an arbitrary file read
(`template: "../../../etc/passwd"`, or an absolute `template-path` pointing anywhere), every
file we load must (a) end in `.yaml`/`.yml` and (b) resolve inside one of the allowed roots
(--templates-dir, $NUCLEI_TEMPLATES_DIR, ~/nuclei-templates). Anything outside is ignored.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, List, Optional, Tuple

_resolve_cache: Dict[str, Optional[str]] = {}
_text_cache: Dict[str, Tuple[Optional[str], Optional[str]]] = {}


def read_file_text(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read()
    except Exception:
        return None


def default_templates_dir() -> str:
    """nuclei's default template install dir."""
    env = os.environ.get("NUCLEI_TEMPLATES_DIR")
    if env:
        return env
    return str(Path.home() / "nuclei-templates")


def _allowed_roots(templates_dir: str) -> List[str]:
    """Directories under which template files may be read."""
    roots = []
    for r in (templates_dir, os.environ.get("NUCLEI_TEMPLATES_DIR"), str(Path.home() / "nuclei-templates")):
        if r and os.path.isdir(r):
            try:
                roots.append(os.path.realpath(r))
            except Exception:
                continue
    return roots


def _is_safe_template_file(path: str, roots: List[str]) -> bool:
    """True if `path` is an existing .yaml/.yml file inside one of `roots` (no traversal escape)."""
    if not path.lower().endswith((".yaml", ".yml")):
        return False
    try:
        rp = os.path.realpath(path)
    except Exception:
        return False
    if not os.path.isfile(rp):
        return False
    return any(rp == root or rp.startswith(root + os.sep) for root in roots)


def resolve_template_path(template_value: str, templates_dir: str) -> Optional[str]:
    """Find a template file inside templates_dir by its relative path or id. Cached."""
    cache_key = f"{template_value}||{templates_dir}"
    if cache_key in _resolve_cache:
        return _resolve_cache[cache_key]
    result = _resolve_template_path_impl(template_value, templates_dir)
    _resolve_cache[cache_key] = result
    return result


def _resolve_template_path_impl(template_value: str, templates_dir: str) -> Optional[str]:
    if not template_value:
        return None

    roots = _allowed_roots(templates_dir)

    candidate = os.path.join(templates_dir, template_value)
    if _is_safe_template_file(candidate, roots):
        return candidate

    base, ext = os.path.splitext(template_value)
    if ext.lower() not in {".yaml", ".yml"}:
        for add_ext in (".yaml", ".yml"):
            candidate2 = os.path.join(templates_dir, base + add_ext)
            if _is_safe_template_file(candidate2, roots):
                return candidate2

    # Fall back to matching by basename within templates_dir (walk stays inside the tree).
    filename = os.path.basename(template_value)
    if filename and os.path.isdir(templates_dir):
        for root, _, files in os.walk(templates_dir):
            for name in (filename, filename + ".yaml", filename + ".yml"):
                if name in files:
                    cand = os.path.join(root, name)
                    if _is_safe_template_file(cand, roots):
                        return cand

    return None


def load_template_text(entry: dict, templates_dir: str) -> Tuple[Optional[str], Optional[str]]:
    """Return (template_path, template_text) for a finding. Cached by template id + dir.

    Tries, in order:
    - explicit relative path / template-path within templates_dir
    - the absolute template-path emitted by nuclei (works when triaging on the same machine)
    - a walk of templates_dir matching `id:` inside YAML files
    """
    template_id = entry.get("template-id") or entry.get("template") or ""
    cache_key = f"{template_id}||{templates_dir}"
    if cache_key in _text_cache:
        return _text_cache[cache_key]
    result = _load_template_text_impl(entry, templates_dir)
    _text_cache[cache_key] = result
    return result


def _load_template_text_impl(entry: dict, templates_dir: str) -> Tuple[Optional[str], Optional[str]]:
    # 1) relative path within templates_dir
    template_rel = entry.get("template") or entry.get("template-path")
    if template_rel:
        tpath = resolve_template_path(template_rel, templates_dir)
        if tpath:
            ttext = read_file_text(tpath)
            if ttext:
                return tpath, ttext

    # 2) absolute template-path emitted by nuclei (must resolve inside an allowed root)
    abs_path = entry.get("template-path")
    if abs_path and _is_safe_template_file(abs_path, _allowed_roots(templates_dir)):
        ttext = read_file_text(abs_path)
        if ttext:
            return abs_path, ttext

    # 3) walk templates_dir, match by `id:`
    template_id = entry.get("template-id") or entry.get("template")
    if template_id and os.path.isdir(templates_dir):
        for root, _, files in os.walk(templates_dir):
            for fname in files:
                if not fname.lower().endswith((".yaml", ".yml")):
                    continue
                fpath = os.path.join(root, fname)
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        head = f.read(2000)
                    for line in head.splitlines():
                        s = line.strip()
                        if s.startswith("id:"):
                            value = s.split(":", 1)[1].strip().strip("\"'")
                            if value == template_id:
                                ttext = read_file_text(fpath)
                                if ttext:
                                    return fpath, ttext
                except Exception:
                    continue

    return None, None
