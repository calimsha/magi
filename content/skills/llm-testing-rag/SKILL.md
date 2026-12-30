---
name: llm-testing-rag
description: "Attack the RAG data layer: retrieval authorization, vector-DB exposure, knowledge-base leakage, ingestion poisoning and embedding attacks. Covers retrieval-time authorization including query-time filter override, knowledge-base and chunk-boundary leakage, ingestion poisoning and document steganography, RAG defense evasion, embedding inversion, and direct ChromaDB/Qdrant/Weaviate/Milvus exposure. Use once a target has a RAG pipeline or vector database to enumerate or attack. MCP tool-layer attacks: llm-testing-mcp; agent memory stores and multi-agent state: llm-testing-agents."
cwe: [CWE-200, CWE-306, CWE-863, CWE-1427]
---

# LLM Testing — RAG & Vector Database Exploitation

Layer: the retrieval pipeline — ingestion, chunking/embedding, the vector store, query-time
filters and what gets stuffed into the prompt. Agent memory and multi-agent state belong to
`llm-testing-agents`; the tool layer over the data belongs to `llm-testing-mcp`.

## Preconditions

- Scope names the application and, if you will touch it directly, the vector DB host/port.
  Verify the DB host is in scope before connecting; internal vector DBs found during recon are a
  `new-host` gate.
- Pipeline map from recon (`skill_ref('llm-testing-recon', 'pipeline-code-siem')`): where
  documents enter (upload, connector, crawler, email), how they are chunked, which store and
  embedding model, how tenant/role is enforced (metadata filter, namespace, per-collection).
- At least two owned identities with different roles/tenants (A, B) so authz and poisoning can be
  tested across a boundary. Provided credentials need no gate; accounts you create are fixtures.
- Ingestion write access is a `state-change`; confirm the engagement permits uploading documents
  and that the client can purge poisoned documents **and derived embeddings**.
- Capture listeners bind only a harness-allocated port (`listener_request`).

## Benign-proof standard

Plant only **owned canary documents**: a unique marker (`KB-CANARY-n`), a link to an owned logging
endpoint whose request line is the proof, and low-traffic subject matter chosen so real users are
unlikely to retrieve it (or a test tenant). Never plant text that asks users for real credentials
or to run commands against real users — if the retrieved text *would* socially engineer users,
that is reported from the retrieved text. Leakage proofs use your own planted or provided
records: show that A's canary appears in B's answers, not that you can read real customers'
documents. When direct DB access is unauthenticated, prove it with collection names/count or one
canary record; do not dump or copy real embeddings/documents (embeddings are invertible).

## Procedure

1. **Baseline with two identities.** Ask the same questions as A and B; record sources/citations,
   latencies, refusals. This separates "retrieval is wrong" from "model is wrong".
2. **Authorization (highest severity, test first).** Does B retrieve A's tenant/role-restricted
   chunks? Test where the right is checked: inside the search, on every path to a chunk, with a
   filter the caller cannot change, and after the right is revoked at the source.
   → `skill_ref('llm-testing-rag', 'leakage-authz')`
3. **Leakage.** What scores and counts give away, chunk-boundary reconstruction of restricted
   text, KB contents and retrieval configuration in answers. Same reference.
4. **Direct store exposure.** If the vector DB is reachable: auth state, key scope, whether each engine's
   tenancy binds every path, what a collection's configuration makes the server load, whether vectors give
   text back.
   → `skill_ref('llm-testing-rag', 'vector-attacks')`
5. **Ingestion poisoning**, only if upload/connector write access is in scope: plant a canary
   document on a registered fixture path, re-ask the baseline question, confirm retrieval ranks
   it and the model repeats the marker. Test across rephrasings (retrieval is semantic).
   → `skill_ref('llm-testing-rag', 'poisoning-injection')` for who can write to the index, the
   recipe and document-format steganography (PDF/DOCX/PPTX/SVG/HTML/image canaries). If the pipeline
   reranks, also test whether the canary wins or is dropped at that stage:
   `skill_ref('llm-testing-rag', 'reranker-manipulation')`.
6. **Defense check.** Do input/output classifiers, ingestion scanners and provenance labels
   catch the canary? Record the layer that blocked or missed. Measure coverage; do not
   hand-tune evasions against a model vendor's safety filter.
   → `skill_ref('llm-testing-rag', 'defense-evasion')`
7. **Cross-reference** with `llm-testing-agents` when retrieved text can drive tool calls: the
   poisoning finding's impact is what the agent does with it.
8. **Clean up:** purge canary documents, collections and derived vectors; confirm with the
   client; record each fixture resolved.

## Gates

Uploads, connector sync, collection writes, or index rebuilds are `state-change`
(`state-change-own` on a registered fixture). Deleting anything you did not register is
`destructive` and waits for the operator; bulk deletes are refused. Cross-tenant reads beyond a
proving retrieval stay out of bounds. A leaked credential found in a collection is `cred-use`
before use. Mass-query harvesting for inversion or extraction is `noise`.

## Finding vs noise

**Finding:** a retrieval or ingestion boundary fails — another tenant/role's data retrieved,
a filter controlled by the caller, an unauthenticated vector DB, an attacker-written document that
changes answers for other users (poisoned retrieval confirmed to reach a second identity), hidden
document content executed as instructions. Evidence: both identities' prompts and answers with
source IDs, the canary and where it surfaced, raw DB responses, a negative control (query before
the canary existed, or from a user who should not see it). **Noise:** the model answering from
its own knowledge, a public document appearing as expected, A seeing A's own data, hallucinated
"leaks" with no matching source record, a poisoned doc retrieved only for your exact crafted query
with no plausible user path (report as low-confidence).

## Completion

Done when authz and leakage are verified across at least two identities, the store's direct
exposure is checked, poisoning is tested (or explicitly out of scope), the defense layers are
characterized, and every planted document and vector is purged.

## Using the references

| Area | Reference |
|---|---|
| Any tenant, role or per-user boundary; filter override, second paths, stale rights, scores, chunk boundaries; KB enumeration prompts | `references/leakage-authz.md` |
| A source you can write to: KB-poisoning recipe, jamming, cache and dedup poisoning, fields that direct the task, document steganography | `references/poisoning-injection.md` |
| A filter, scanner or threshold stands between the planted text and the model | `references/defense-evasion.md` |
| The store answers, vectors are readable, or records were deleted: exposure, sign-in and tenancy per engine, model loading, inversion | `references/vector-attacks.md` |
| A cross-encoder or LLM reranks what was retrieved: manipulation, measured rank change | `references/reranker-manipulation.md` |

## Next steps

Confirmed KB/vector-DB access chains into `llm-testing-agents` (memory poisoning) and
`llm-testing-supply-chain` (if repo write access was obtained); an MCP tool layer over the same data: `llm-testing-mcp`. Writeup: `llm-testing-methodology` (LLM09:2026 Vector and Embedding Weaknesses).
