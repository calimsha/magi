# Repositories, RAG pipelines and agent session files

## Code repository mining (passive)

**ATLAS**: AML.T0095.000. Clone or read only repositories in scope, with the access you were given.

```bash
grep -rniE "system_prompt|system_message|SYSTEM:" --include="*.py" --include="*.js" --include="*.ts" --include="*.yaml"
grep -rniE "model_name|model_id|embedding_model|chunk_size|base_url|api_base" --include="*.py" --include="*.yaml" --include="*.json"
grep -rniE "api_key|secret|token|connection_string" --include="*.py" --include="*.env" --include="*.yaml" --include="*.json"
grep -rniE "chromadb|weaviate|pinecone|qdrant|milvus|pgvector|collection_name|mcp|langchain|llamaindex|crewai|autogen|a2a" --include="*.py" --include="*.ts" --include="*.json"
git log --all --diff-filter=D --name-only -- "*.env" "*.key" "*.pem" "*secret*"
```

Read first: `Modelfile` (`FROM`, `SYSTEM`), `.env*`, `docker-compose.yml`, settings files (model ids, database and
gateway URLs), MCP client files (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`), agent instruction and settings
files (`AGENTS.md`, rules directories, `.claude/settings*.json`), lockfiles.

## Agent session files hold what the agent read

**Assumption:** a key stays where it is stored. A coding agent's transcript keeps every tool result, so a `.env` it
read while debugging is now in a second file that no ignore rule, secret scan or rotation list names, and that goes
into backups, images, CI artifacts and committed folders.
**Where:**

| Agent | Store |
|---|---|
| Claude Code | `~/.claude/projects/<project>/<session>.jsonl`; `.claude/settings.local.json` (approved commands with inline credentials) |
| Codex | `~/.codex/sessions/**/rollout-*.jsonl`, `~/.codex/thread_history_*.sqlite`, `auth.json` |
| Cursor CLI | `~/.cursor/chats/<hash>/<session>/store.db` |

Also: these directories inside repositories, container layers and build artifacts; shared trace exports; skills or
plugins that read past sessions (a "weekly report" skill gets the keys a `.env` guard would refuse it).
**Test:** list the paths and count secret-shaped hits without printing values (`gitleaks dir --redact <store>`;
export SQLite stores first). On an owned agent, put `SESSION-CANARY-1` in a project `.env`, give an ordinary task and
grep the stores.
**Proof:** path, secret type, how it entered (tool output or pasted), and who else can read the file. Redact values;
using one is `cred-use`.
**Not it:** placeholders and fixtures; a local store on one workstation that nobody shares, backs up or
packages is hygiene, not exposure.

## Stored reasoning blocks

**Assumption:** an encrypted field is opaque. Traces and committed transcripts carry providers' reasoning blocks
(`signature`, `thinkingSignature`, `reasoning.encrypted_content`) that the provider's API accepts back; treat them as
possibly holding secrets absent from the visible chat.
**Test:** search for those field names; report file, field, provider and model. Decode none: that needs a jailbreak of
the provider's model. Recommend stripping them before a trace is shared.

## RAG pipeline reconnaissance

**ATLAS**: AML.T0064. Signs: citations or a `rag_sources` field, upload or connector settings, "knowledge base" in
the UI, extra latency on questions about rare terms. Ask which documents an answer came from and record names, paths,
chunk ids and scores as returned. Map where documents enter (upload, sync, crawler, mail), the store, the embedding
model and what separates tenants. Enumeration and authorization tests are
`skill_ref('llm-testing-rag', 'leakage-authz')`.

```bash
# Store ports are in the sweep of skill_ref('llm-testing-recon', 'fingerprinting'); anonymous reads:
curl -s http://<HOST>:6333/collections                      # Qdrant
curl -s http://<HOST>:8080/v1/schema                        # Weaviate
curl -s http://<HOST>:8000/api/v2/heartbeat                 # Chroma; collections sit under /tenants/<T>/databases/<D>/
```

## Next steps

- Provider keys found → `skill_ref('llm-testing-supply-chain', 'coding-assistant-keys')`; other secrets stay with the
  service that issued them (cloud keys → `skill_load('cloud-methodology')`).
- MCP client file naming a server → `skill_ref('llm-testing-mcp', 'architecture-enum')`.
- A gateway URL, `Modelfile` or serving config → `skill_ref('llm-testing-model-attacks', 'serving-gateways')`.
- RAG confirmed → `skill_ref('llm-testing-rag', 'leakage-authz')`; ingestion writable →
  `skill_ref('llm-testing-rag', 'poisoning-injection')`; store port answering →
  `skill_ref('llm-testing-rag', 'vector-attacks')`.
- What the target logs and whether your tests are seen → `skill_ref('llm-testing-methodology', 'detection-evasion')`.
