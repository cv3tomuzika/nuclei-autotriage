"""Compress a raw Nuclei `-jsonl -irr -debug-resp` finding into the JSON the LLM sees.

Produces: request_snippet, response_headers_snippet, response_snippet (evidence-aware
truncation), matcher_evidence, summary{body_truncated, match_count, status_code,
injected_headers_checked, waf_or_block_page?, waf_info?}, plus
matched-at / extracted_results / ip / port / url / template_id / matcher_name passthrough.
"""
from __future__ import annotations

import html
import re
import warnings
from typing import Any, Dict, List, Optional

from .matchers import find_matches, load_matchers_from_template


def detect_waf_or_block_page(headers: str, body: str) -> Optional[str]:
    """Detect whether a response is a WAF / proxy / security-device block page."""
    hl = headers.lower()
    bl = body.lower()

    block_phrases = (
        "web page blocked", "the url you requested has been blocked", "request blocked",
        "access denied", "access is denied", "request was blocked", "blocked by security",
        "blocked by policy", "this request has been blocked", "your request has been blocked",
        "url has been blocked", "site blocked", "page has been blocked", "request rejected",
        "the requested url was rejected",
    )
    for phrase in block_phrases:
        if phrase in bl:
            if any(t in bl for t in (
                "attack id", "incident id", "block id", "transaction id",
                "support id", "message id", "ray id", "reference #",
            )):
                return "WAF/security device block page"
            return "Security block page"

    if "fgd_icon" in bl or "fortiguard" in bl or "fortiweb" in bl:
        return "FortiGuard/FortiWeb WAF block page"
    if ("the requested url was rejected" in bl or "request rejected" in bl) and "support id" in bl:
        return "F5 ASM/BIG-IP WAF block page"
    if (
        "attention required" in bl or "cf-browser-verification" in bl or "/cdn-cgi/" in bl
        or ("cloudflare" in bl and ("ray id" in bl or "captcha" in bl or "challenge" in bl))
    ):
        return "Cloudflare WAF block page"
    if "modsecurity" in bl or "mod_security" in bl or "modsecurity" in hl:
        return "ModSecurity WAF block page"
    if "incapsula" in bl or "_incapsula_resource" in bl or "imperva" in bl:
        return "Imperva/Incapsula WAF block page"
    if "aws" in hl and "request blocked" in bl:
        return "AWS WAF block page"
    if "barracuda" in bl or "barra_counter_session" in bl:
        return "Barracuda WAF block page"
    if "wallarm" in bl and ("blocked" in bl or "denied" in bl or "request" in bl):
        return "Wallarm WAF block page"
    if "pt application firewall" in bl or "pt_waf" in bl:
        return "PT Application Firewall block page"
    if "application firewall" in bl and "positive" in bl:
        return "Positive Technologies AF block page"
    if "ddos-guard" in bl and ("captcha" in bl or "checking your browser" in bl or "challenge" in bl or "blocked" in bl):
        return "DDoS-Guard block page"
    if "qrator" in bl and ("captcha" in bl or "challenge" in bl or "blocked" in bl or "denied" in bl):
        return "Qrator WAF block page"
    if "stormwall" in bl and ("captcha" in bl or "challenge" in bl or "blocked" in bl or "denied" in bl):
        return "StormWall WAF block page"
    if "sucuri" in bl and ("access denied" in bl or "blocked" in bl or "deny" in bl):
        return "Sucuri WAF block page"
    if "akamaighost" in hl or ("akamai" in bl and "reference #" in bl):
        return "Akamai WAF block page"

    parking_phrases = (
        "this site is suspended", "account suspended", "account has been suspended",
        "domain has expired", "domain is for sale", "this domain is parked",
        "web hosting — pair networks",
    )
    for phrase in parking_phrases:
        if phrase in bl:
            return "Hosting/parking page (not a real application response)"

    return None


def _decode_body(resp_body: str) -> str:
    if not resp_body:
        return resp_body
    try:
        if "\\u" in resp_body:
            def repl(m):
                try:
                    return chr(int(m.group(1), 16))
                except (ValueError, OverflowError):
                    return m.group(0)
            resp_body = re.sub(r"\\u([0-9a-fA-F]{4})", repl, resp_body)
    except Exception:
        resp_body = resp_body.replace("\\u003c", "<").replace("\\u003e", ">")
        resp_body = resp_body.replace("\\u0022", '"').replace("\\u0027", "'")
    resp_body = resp_body.replace("\\/", "/").replace('\\"', '"').replace("\\'", "'").replace("\\\\", "\\")
    try:
        resp_body = html.unescape(resp_body)
    except Exception:
        pass
    return resp_body


def preprocess_nuclei_debug(entry: dict, templates_dir: str, max_body_chars: int = 800) -> Dict[str, Any]:
    """Compress a nuclei finding and find matcher evidence using the template file."""
    request = entry.get("request", "") or ""
    response = entry.get("response", "") or ""
    template_value = entry.get("template") or entry.get("template-id") or ""

    matchers = load_matchers_from_template(template_value, templates_dir)

    req_headers = request.split("\r\n\r\n", 1)[0] if request else ""

    injected_values: List[str] = []
    for line in req_headers.split("\r\n"):
        low = line.lower()
        if low.startswith("host:"):
            v = line.split(":", 1)[1].strip()
            if v:
                injected_values.append(v)
        elif low.startswith("x-forwarded-host:") or low.startswith("x-forwarded-for:"):
            v = line.split(":", 1)[1].strip()
            if v:
                injected_values.append(v)

    resp_parts = response.split("\r\n\r\n", 1)
    resp_headers = resp_parts[0] if resp_parts else ""
    resp_body = _decode_body(resp_parts[1] if len(resp_parts) > 1 else "")

    status_code = None
    if resp_headers:
        first_line = resp_headers.split("\r\n", 1)[0]
        parts = first_line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            try:
                status_code = int(parts[1])
            except ValueError:
                status_code = None

    evidence: List[Dict[str, Any]] = []
    evidence_positions_in_body: List[tuple] = []
    global_pattern_counts: Dict[str, int] = {}
    max_evidence_per_pattern = 5

    for m in matchers:
        m_type = m.get("type", "")
        if m_type == "status":
            expected = [int(s) for s in m.get("status", []) if isinstance(s, int) or (isinstance(s, str) and s.isdigit())]
            if expected and status_code is not None and status_code in expected:
                evidence.append({
                    "type": "status", "pattern": expected, "actual": status_code,
                    "source": m.get("source", "matcher"), "part": "status",
                    "context": f"HTTP status {status_code}",
                })
            continue

        matcher_part = m.get("part", "body")
        if matcher_part == "header":
            found = find_matches(resp_headers, [m], part="header")
        elif matcher_part == "all":
            found = find_matches(response, [m], part="all")
        else:
            found = find_matches(resp_body, [m], part="body", max_matches_per_pattern=999)

        for ev in found:
            key = str(ev.get("pattern", ""))
            count = global_pattern_counts.get(key, 0)
            if count < max_evidence_per_pattern:
                evidence.append(ev)
                global_pattern_counts[key] = count + 1

        if matcher_part not in ("header", "all"):
            for w in m.get("words", []):
                for match in re.finditer(re.escape(w), resp_body, flags=re.I):
                    evidence_positions_in_body.append((match.start(), match.end()))
            for r in m.get("regex", []):
                try:
                    with warnings.catch_warnings():
                        warnings.filterwarnings("ignore", category=FutureWarning, module="re")
                        try:
                            rx = re.compile(r, flags=re.I)
                        except re.error:
                            rx = re.compile(r, flags=0)
                        for match in rx.finditer(resp_body):
                            evidence_positions_in_body.append((match.start(), match.end()))
                except re.error:
                    continue

    for injected_val in injected_values:
        key = str(injected_val)
        for match in re.finditer(re.escape(injected_val), resp_body, flags=re.I):
            count = global_pattern_counts.get(key, 0)
            if count >= max_evidence_per_pattern:
                break
            start = max(0, match.start() - 50)
            end = min(len(resp_body), match.end() + 50)
            context = resp_body[start:end].replace("\r", "").replace("\n", " ")
            evidence.append({
                "type": "injected_header", "pattern": injected_val, "source": "heuristic",
                "part": "body", "context": context,
            })
            global_pattern_counts[key] = count + 1
            evidence_positions_in_body.append((match.start(), match.end()))
        for match in re.finditer(re.escape(injected_val), resp_headers, flags=re.I):
            count = global_pattern_counts.get(key, 0)
            if count >= max_evidence_per_pattern:
                break
            start = max(0, match.start() - 50)
            end = min(len(resp_headers), match.end() + 50)
            context = resp_headers[start:end].replace("\r", "").replace("\n", " ")
            evidence.append({
                "type": "injected_header", "pattern": injected_val, "source": "heuristic",
                "part": "header", "context": context,
            })
            global_pattern_counts[key] = count + 1

    snippet = _build_snippet(resp_body, resp_headers, matchers, evidence_positions_in_body, max_body_chars)
    truncated = len(resp_body) > max_body_chars

    summary: Dict[str, Any] = {
        "body_truncated": truncated,
        "match_count": len(evidence),
        "status_code": status_code,
        "injected_headers_checked": injected_values,
    }
    waf_info = detect_waf_or_block_page(resp_headers, resp_body)
    if waf_info:
        summary["waf_or_block_page"] = True
        summary["waf_info"] = waf_info

    result: Dict[str, Any] = {
        "request_snippet": req_headers,
        "response_headers_snippet": resp_headers,
        "response_snippet": snippet,
        "matcher_evidence": evidence,
        "summary": summary,
    }

    if "matched-at" in entry:
        result["matched-at"] = entry["matched-at"]
    extracted = entry.get("extracted-results")
    if extracted is not None:
        result["extracted_results"] = extracted
    if "ip" in entry:
        result["ip"] = entry["ip"]
    if "port" in entry:
        result["port"] = entry["port"]
    if "url" in entry:
        result["url"] = entry["url"]

    template_id_val = entry.get("template-id") or entry.get("template")
    if template_id_val:
        result["template_id"] = template_id_val
    matcher_name_val = entry.get("matcher-name")
    if matcher_name_val is not None:
        result["matcher_name"] = matcher_name_val

    return result


def _build_snippet(resp_body, resp_headers, matchers, evidence_positions_in_body, max_body_chars) -> str:
    """Evidence-aware truncation: keep head + tail + windows around matched evidence."""
    truncated = len(resp_body) > max_body_chars
    if not truncated:
        return resp_body

    head_size = max_body_chars // 4
    tail_size = max_body_chars // 4
    body_len = len(resp_body)

    snippet_parts = [resp_body[:head_size]]
    evidence_regions: List[tuple] = []

    for pos_start, pos_end in sorted(set(evidence_positions_in_body)):
        if pos_start < head_size or pos_end > body_len - tail_size:
            continue
        evidence_regions.append((
            max(head_size, pos_start - 200),
            min(body_len - tail_size, pos_end + 200),
        ))

    # Fallback: search body matchers directly if no in-window evidence positions.
    if not evidence_regions and matchers:
        for m in matchers:
            if m.get("part") != "body":
                continue
            for w in (m.get("words") or []):
                if not isinstance(w, str) or not w:
                    continue
                match = re.search(re.escape(w), resp_body, flags=re.I)
                if match and head_size <= match.start() < body_len - tail_size:
                    evidence_regions.append((
                        max(head_size, match.start() - 200),
                        min(body_len - tail_size, match.end() + 200),
                    ))
            for r in (m.get("regex") or []):
                try:
                    with warnings.catch_warnings():
                        warnings.filterwarnings("ignore", category=FutureWarning, module="re")
                        try:
                            rx = re.compile(r, flags=re.I)
                        except re.error:
                            rx = re.compile(r, flags=0)
                    match = rx.search(resp_body)
                    if match and head_size <= match.start() < body_len - tail_size:
                        evidence_regions.append((
                            max(head_size, match.start() - 200),
                            min(body_len - tail_size, match.end() + 200),
                        ))
                except re.error:
                    continue

    # Content-type aware fallbacks for structured bodies with no matched evidence.
    if not evidence_regions:
        evidence_regions.extend(_structured_fallback_regions(resp_body, resp_headers, head_size, tail_size, body_len))

    if evidence_regions:
        evidence_regions.sort()
        merged = []
        cur_start, cur_end = evidence_regions[0]
        for start, end in evidence_regions[1:]:
            if start <= cur_end + 100:
                cur_end = max(cur_end, end)
            else:
                merged.append((cur_start, cur_end))
                cur_start, cur_end = start, end
        merged.append((cur_start, cur_end))
        for ctx_start, ctx_end in sorted(merged, key=lambda r: r[0]):
            snippet_parts.append("\n...[truncated]...\n")
            snippet_parts.append(resp_body[ctx_start:ctx_end])

    snippet_parts.append("\n...[truncated]...\n")
    snippet_parts.append(resp_body[-tail_size:])
    return "".join(snippet_parts)


def _structured_fallback_regions(resp_body, resp_headers, head_size, tail_size, body_len) -> List[tuple]:
    """Pick informative middle windows for JSON / config / HTML-form / XML / debug-page bodies."""
    regions: List[tuple] = []
    hl = resp_headers.lower()
    stripped = resp_body.strip()

    def add(keyword, find_all=False):
        it = re.finditer(re.escape(keyword), resp_body, flags=re.I) if find_all else [re.search(re.escape(keyword), resp_body, flags=re.I)]
        for match in it:
            if not match:
                continue
            pos = match.start()
            if pos < head_size or pos >= body_len - tail_size:
                continue
            regions.append((max(head_size, pos - 200), min(body_len - tail_size, match.end() + 200)))
            if not find_all:
                break

    is_json = "application/json" in hl or stripped.startswith("{") or stripped.startswith("[")
    if is_json:
        for kw in ("require", '"require"', "packages", '"name"', '"file"', '"sources"', '"version"', '"version":', "sources", "version"):
            add(kw)

    is_plain_config = "text/plain" in hl and any(
        mk in resp_body for mk in ("Options ", "<FilesMatch", "<IfModule", "RewriteRule", "RewriteCond")
    )
    if is_plain_config:
        for kw in ("Options -Indexes", "Options +", "<FilesMatch", "<IfModule", "RewriteRule"):
            add(kw)
            if regions:
                break

    is_html = "text/html" in hl or stripped.lower().startswith("<!doctype") or stripped.lower().startswith("<html")
    if is_html:
        for kw in (
            "multipart/form-data", 'enctype="multipart/form-data"', "method=\"post\"",
            "type=\"file\"", "<form ", "<form>",
        ):
            add(kw)
        for kw in (
            "type-page status-draft", "type-post status-draft", "type-page status-publish",
            "type-post status-publish", "status-draft", "status-publish", "type-page", "type-post", "hentry",
        ):
            add(kw, find_all=True)

    is_xml = (
        "application/rdf+xml" in hl or "application/xml" in hl
        or stripped.startswith("<?xml") or stripped.lower().startswith("<rdf:") or stripped.lower().startswith("<rss")
    )
    if is_xml:
        for kw in ("<dc:creator>", "<dc:creator", "</dc:creator>", "<item ", "<item>", "rdf:about", "<dc:date>"):
            add(kw)

    looks_like_debug = is_html and any(t in resp_body.lower() for t in (
        "exception", "methodnotallowed", "stack trace", "whoops!", "symfony", "laravel",
    ))
    if looks_like_debug or ('"env":' in resp_body or "'env':" in resp_body):
        for kw in ("APP_KEY", "DB_PASSWORD", "APP_ENV", "APP_DEBUG", "APP_", "DB_", "laravel_version", '"env":', "'env':"):
            add(kw)
            if regions:
                break

    return regions
