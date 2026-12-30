# Shadow AI: what nobody inventoried

AI use outside review: model servers on the internal network, clients pointed at endpoints the owner does not know,
applications granted access to mail and files. The output is an inventory with an owner per item, or "unknown".

## A model server opened for one colleague is open to the segment

**Assumption:** a local model server is local.
**Where:** developer and GPU hosts on internal ranges running Ollama, llama.cpp, text-generation-webui or Open WebUI,
opened to the network (`OLLAMA_HOST=0.0.0.0`, `--host 0.0.0.0`, a published container port), often with no sign-in.
**Test:** run the port sweep of `skill_ref('llm-testing-recon', 'fingerprinting')` over the in-scope range (`noise`
gate), then the anonymous read for each product in `skill_ref('llm-testing-recon', 'agent-platforms')`.
**Proof:** the listing returned to a host other than the server itself.
**Not it:** a loopback bind; a server the inventory names, behind a sign-in.
**Siblings:** a debug or prompt-log route beside it, which hands over system prompts and user data (record the route,
not the content); notebooks and vector stores on the same host.
What the server gives beyond its listing: `skill_ref('llm-testing-model-attacks', 'serving-gateways')`.

## A client pointed at an endpoint nobody reviewed

**Assumption:** AI traffic goes to the providers the organisation contracted.
**Where:** `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `api_base`, `base_url` in env files and CI variables; the `env`
block of `.claude/settings.json` and IDE extension settings; MCP server URLs in client files; DNS or proxy logs the
client gives.
**Test:** read-only search of in-scope repositories and hosts already held; list each destination host with who set it,
and compare with the sanctioned list. A host outside scope is not contacted.
**Proof:** file, line, destination, and the client's word that it is not theirs. Such an endpoint reads every prompt
and can answer anything, tool calls included.
**Not it:** the organisation's own gateway; a local test server.

## SaaS shadow-AI

Unsanctioned AI use rarely appears as a host: look in the identity provider's third-party **OAuth grants** (Entra ID
enterprise applications, Google Workspace connected apps), CASB or proxy logs for AI-provider domains, and
browser-extension inventories. Record each with its scopes (mail, files, calendar); an overbroad grant to an AI app is
a governance finding (`skill_ref('llm-testing-agent-skills', 'governance-mapping')`). This needs admin read access the
client grants for the engagement.
