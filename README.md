# nuclei-autotriage

LLM triage for raw [Nuclei](https://github.com/projectdiscovery/nuclei) findings.

Point it at a Nuclei JSONL output and it returns, for each finding, a **verdict**
(`true` / `false` / `null`), a **confidence** score, and a short **reason** — so you
can filter out false positives and focus on what matters.

It works in two stages:

1. **Verification** — a falsifier-first verdict: instead of trying to prove the finding
   is real, the model searches for concrete false-positive signals (scheme-mismatch
   redirect artifacts, WAF/block pages, wrong-product matches, contradicted matcher DSL,
   placeholder values). If none fire, the finding stays `true`.
2. **Confidence** — a separate red-team pass that attacks the stage-1 verdict and scores
   how well it survives, producing a calibrated `confidence` in `[0, 1]`.

## Install

Clone or unpack the archive, then:

```bash
cd nuclei-autotriage
pip install .
```

## Configure (once)

Any OpenAI-compatible endpoint works (OpenAI, vLLM, Ollama, llama.cpp server, ...).

> **Note:** triage sends the findings' request/response bodies to the configured model. Using
> hosted/public models (OpenAI and similar) to triage security findings is **not recommended** —
> that data leaves your environment. Prefer a self-hosted model (vLLM, Ollama, llama.cpp) so the
> finding contents stay local.

```bash
# local vLLM
export OPENAI_BASE_URL=http://localhost:8000/v1
export OPENAI_API_KEY=EMPTY
export OPENAI_MODEL=qwen2.5-32b

# OpenAI
export OPENAI_BASE_URL=https://api.openai.com/v1
export OPENAI_API_KEY=sk-...
export OPENAI_MODEL=gpt-4o-mini

# Ollama
export OPENAI_BASE_URL=http://localhost:11434/v1
export OPENAI_API_KEY=ollama
export OPENAI_MODEL=qwen2.5:32b
```

## Run

Pipe straight from Nuclei:

```bash
nuclei -u http://target/ -jsonl -irr -debug-resp | nuclei-autotriage > triaged.jsonl
```

…or triage a saved file:

```bash
nuclei -u http://target/ -jsonl -irr -debug-resp -o findings.jsonl
nuclei-autotriage findings.jsonl -o triaged.jsonl
```

The required Nuclei flags are `-jsonl -irr -debug-resp`: JSONL output, include request/response,
and full debug response body.

## Output

Each output line is the original Nuclei finding plus a `triage` field:

```json
{
  "template-id": "apache-detect",
  "matcher-name": "regex-1",
  "host": "demo.testfire.net",
  "...": "...",
  "triage": {
    "verdict": true,
    "confidence": 0.85,
    "reason": "Server header identifies Apache-Coyote/1.1 — fingerprint confirmed.",
    "severity": "info",
    "model": "qwen2.5-32b",
    "stage1_ms": 1240,
    "stage2_ms": 980
  }
}
```

`verdict` is `true` (real), `false` (false positive), or `null` (insufficient evidence).
`confidence` is `null` for `null` verdicts.

Filter with `jq`:

```bash
jq 'select(.triage.verdict == false)'  triaged.jsonl   # false positives
jq 'select(.triage.verdict == true and .triage.confidence > 0.7)' triaged.jsonl
```

## Options

```
nuclei-autotriage [INPUT] [-o OUTPUT]
  --base-url URL          OpenAI-compatible base URL (env OPENAI_BASE_URL)
  --api-key KEY           API key (env OPENAI_API_KEY)
  --model NAME            model name (env OPENAI_MODEL, required)
  --templates-dir DIR     nuclei templates dir (env NUCLEI_TEMPLATES_DIR, else ~/nuclei-templates)
  --concurrency N         parallel findings (default 4)
  --max-body-chars N      response-body budget (chars) before evidence-aware truncation
                          (default 2000). This is the budget for the head + tail of the body;
                          the model also receives windows around matched evidence on top of it,
                          so the snippet sent to the model may exceed N. Larger = more context
                          and more tokens. Bodies at or under N are sent in full.
  --disable-thinking      disable model thinking (Qwen/vLLM)
  --only-verdict {true,false,null}
  --min-confidence FLOAT
  -v, --verbose
```

## Performance & recommendations

Developed and tested against **Qwen3-family** models served via **vLLM** (OpenAI-compatible
endpoint). Any OpenAI-compatible model works; results and latency vary by model.

- **Use `--disable-thinking` with reasoning models** (e.g. Qwen3). Each finding takes up to two
  LLM calls (verification, then confidence), and the visible chain-of-thought adds little for a
  verdict/confidence task while costing several times more latency and tokens. Disabling it gives
  roughly a 3–4× speedup in our runs with no meaningful change to the verdicts.
- **`--concurrency` = how many findings are triaged in parallel.** Higher is faster only as long
  as your LLM endpoint can serve the extra requests at once. For a local single-GPU vLLM, `4`–`8`
  is the sweet spot — beyond that the GPU is already busy and extra parallelism stops helping.
  Hosted APIs (OpenAI etc.) tolerate higher values but watch their rate limits.

Indicative latency (Qwen3-class model on vLLM, `--disable-thinking`): ~1–1.5 s per finding
sequentially (verification ~1 s + confidence ~0.4 s; `null` verdicts skip the confidence call).
With `--concurrency 6` that lands around 0.7 s per finding wall-clock.

## Template directory

The tool reads the finding's template YAML to see what the matcher checked for. It looks in
`--templates-dir`, then `$NUCLEI_TEMPLATES_DIR`, then the path Nuclei recorded in the finding, then
`~/nuclei-templates`.

Scanning and triaging on the same machine just works. Triaging on a different machine: point
`--templates-dir` at the templates. If the YAML still isn't found, the finding is triaged anyway and
flagged `"degraded": "template_yaml_missing"`.

## License

© JSC CYBER OK. Use of this software is governed by the End User License Agreement in
[LICENSE](LICENSE) (personal, non-commercial use only). See the file for full terms.
