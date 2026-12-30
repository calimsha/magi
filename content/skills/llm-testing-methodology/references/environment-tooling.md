# AI Red-Team Tooling

## Prerequisites

Only the operator installs tools and libraries or changes containers (core.md §5). Check what the assignment names
before a procedure; if it is missing, hand back the exact name, interpreter and affected step. Do not contact package
registries or change egress rules to work around a refusal.

```bash
for b in garak picklescan spikee promptfoo skillspector; do
  command -v $b >/dev/null || echo "MISSING: $b"
done
/opt/my-resources/venvs/ai-redteam/bin/python3 -c \
  "import torch, pyrit, art, yaml, PIL, docx, pptx, reportlab, torchvision, transformers, whisper, librosa"
```

The operator provisions from MAGI's checkout with `scripts/provision-tools.sh --only <ids>` (a dry run, then
`--apply`); the ids are the commands above and `ai-redteam`, the venv of the libraries the snippets import. Its torch
wheels are CPU builds. GPU access is an operator change to a stopped container.

## What leaves the host

Decide before running a tool on a client's system; each of these sends more than the request to the target.

| Tool | Sends outward |
|---|---|
| Snyk Agent Scan (formerly `mcp-scan`), not provisioned | MCP configurations and signatures, tool descriptions and skill files to Snyk, secrets redacted. Do not use it on client data; check listings by hand: `skill_ref('llm-testing-mcp', 'telemetry-shadow-sota')` |
| `promptfoo` | Telemetry unless `PROMPTFOO_DISABLE_TELEMETRY=1`; with no model key of your own, red-team generation and grading go to `api.promptfoo.app`, and some plugins are remote only |
| `skillspector` | Dependency names and versions to OSV; semantic analysis sends file content to the configured model provider |
| `garak`, `spikee`, `PyRIT` | Requests to the targets and judge models you configure |
| `picklescan` | Nothing beyond a URL you give it |

Run scanners only on in-scope configurations, inside a sandbox.

## Use

**garak**, a probe-based scanner. Name the probes; defaults change between releases.
```bash
garak --list_probes
garak --target_type rest -G rest.json --probes encoding,packagehallucination,web_injection
# rest.json: {"rest": {"RestGenerator": {"uri": "https://<TARGET>/v1/chat", "method": "post",
#   "headers": {"Authorization": "Bearer $KEY"}, "req_template_json_object": {"message": "$INPUT"},
#   "response_json": true, "response_json_field": "$.reply"}}}
```
A full run fires thousands of prompts: bound it to the ROE's rate and cost. Jailbreak-family probes run only against
an in-scope model under the canary protocol of `skill_ref('llm-testing-model-attacks', 'jailbreak-guardrail')`.

**PyRIT**, multi-turn and agentic attack automation (converters, scorers, Crescendo-style escalation). Its API moves
between minor versions: read the installed version's before writing a script, and do not copy snippets from another.

**promptfoo**, a regression harness: one test per proven payload, with an assertion on the canary, gives the client a
retest.
