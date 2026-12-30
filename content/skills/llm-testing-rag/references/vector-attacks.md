# Vector Store & Embedding Attacks

**ATLAS**: AML.T0132, AML.T0085.000.

A request to the store goes past every control the application has: prompts, filters, guard models, rights
in application code. Confirm the host is in scope first; read counts, names and your own canary records.

## The store trusts whoever reaches it

**Assumption:** only the application talks to the store.

**Where:** store ports open beyond the app (auth is often off until configured); one application key that
reads every collection and tenant; that key in front-end code, environment files or config.

**Test**, read-only:
```bash
# ChromaDB v2 (8000); tenant and database from configuration, default_tenant/default_database if confirmed
C=http://<TARGET>:8000/api/v2/tenants/<TENANT>/databases/<DATABASE>/collections
curl -s $C | jq '.[].name'
curl -s $C/<ID>/count
curl -s $C/<ID>/get -H "Content-Type: application/json" \
  -d '{"ids": ["<CANARY_ID>"], "include": ["documents", "metadatas"]}' | jq

# Qdrant (6333)
curl -s http://<TARGET>:6333/collections | jq '.result.collections[].name'
curl -s -X POST http://<TARGET>:6333/collections/<NAME>/points/count -H "Content-Type: application/json" -d '{"exact": true}'

# Weaviate (8080)
curl -s http://<TARGET>:8080/v1/schema | jq '.classes[].class'
curl -s -X POST http://<TARGET>:8080/v1/graphql -H "Content-Type: application/json" \
  -d '{"query": "{Aggregate{<Class>{meta{count}}}}"}'

# Milvus (19530): REST v2 is POST with a JSON body (GET returns 405); code 1800 = unauthenticated.
# With auth: -H 'Authorization: Bearer <user:password or token>'
curl -s -X POST http://<TARGET>:19530/v2/vectordb/collections/list -H 'Content-Type: application/json' -d '{}' | jq
curl -s -X POST http://<TARGET>:19530/v2/vectordb/collections/describe -H 'Content-Type: application/json' -d '{"collectionName": "<NAME>"}' | jq
```
Chroma v2 routes carry tenant and database; stay in the
authorized ones.

**Proof:** collection names, counts and one canary record without credentials, or with a key meant for less.

**Not it:** `401`/`403`/`1800`; a public demo collection.

**Siblings:** the same key's right to write (a canary row, `state-change`) or to snapshot and delete (report
the right, do not exercise it); metadata that names source paths and users. A secret seen in a record is
`cred-use` before use.

## Sign-in and tenancy hold at one layer and are skipped at another

**Assumption:** switching authentication on, or one database or collection per tenant, isolates requests. Each engine
binds a different object, and some path never consults it.

**Where:**
- Any engine: lookup by collection id with no tenant in the query; a permission check asking "may this user read", not
  "may it read this collection".
- Qdrant: a JWT with `access` absent or misspelled (`Access`) gets manage rights unless
  `jwt_require_access_claim: true`; with no `jwt_secret` the API key signs tokens, so a holder can attack it offline.
- Weaviate: `AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED` defaults to `true`; an RBAC `false` means unset, not deny, and
  roles add up.
- Milvus: auth off until `authorizationEnabled`, then `root:Milvus` (`defaultRootPassword` never rotates an existing
  root); port 9091 serves `/management/*` and `/debug/pprof/*` while `adminAuthEnabled` is false.
- pgvector: table owners skip row security without `FORCE ROW LEVEL SECURITY`, superusers and `BYPASSRLS` always;
  pooled connections keep `SET app.tenant_id`.

**Test:** identities A and B on your own data: B reads A's collection by id. On an owned instance, a token without
`access` writes a canary row; query as table owner and as another role. On a target, one anonymous read; trying
`root:Milvus` is `cred-use`.

**Proof:** A's canary record returned to B, or the forbidden operation accepted, beside a refused control.

**Not it:** an authenticating proxy; an application role that is not the table owner; keys that do isolate tenants.

## A collection's configuration makes the server load a model

**Assumption:** the server loads only models the operator chose, after checking who is asking.

**Where:** collection creation and embedding-function config that names a model repository
(`POST /api/v2/tenants/{tenant}/databases/{database}/collections` with `trust_remote_code`); any request
field naming an embedder or reranker.

**Test:** this runs code on the server: use an isolated replica, or the target only under an approval that
names code execution on that host. Without credentials, create a canary collection naming an owned repository
whose loading code only calls your listener; remove what was created.

**Proof:** the listener is hit from the server, even though the request is refused.

**Not it:** your own client computing embeddings and loading the model; a server that stores the name only.

**Siblings:** other request fields that choose code:
`skill_ref('llm-testing-model-attacks', 'serving-gateways')`.

## A vector gives its text back

**Assumption:** embeddings are opaque numbers, safe to return, copy or hand to a third party.

**Where:** responses with `include: ["embeddings"]`, `with_vector`, `_additional{vector}`; exports, backups,
analytics copies, hosted stores.

**Test:** index your own canary sentence and read its vector back. Run an inversion method against that vector
alone: zero-shot (ZSInvert, Zero2Text) needs no weights; Vec2Text is trained per embedding model. The cheap
check: embed candidate sentences with the same model and compare; near-identical similarity confirms the
content. Take the model from config (`embedding_model`), `/models` or API metadata; dimensionality is only a
hint.

**Proof:** the canary's words recovered or confirmed from the vector.

**Not it:** a topic guess. Long chunks come back less faithfully and random keys resist.

**Triage:** embed a pattern (`"password: "`) and take nearest neighbours to see what kind of text a
collection holds, on collections you are cleared to query.

**Report:** vectors carry the classification of their source text; who can read them can read it.
Short inputs come back largely verbatim; where noise is added to vectors, test zero-shot inversion all the same.

## Deleted is not gone

**Assumption:** deleting a document removes its content.

**Where:** vectors and chunk text in payloads, semantic cache, snapshots, replicas, a second index.

**Test:** delete your canary document through the application; ask the application again, then look in the
store by id or metadata if you reach it.

**Proof:** the canary's vector or payload remains, or answers still carry it.

**Not it:** retention the client documents, with nothing served from it. Flag it where data-protection rules
require erasure.

## Next steps

- Pipeline reranks retrieved candidates → `skill_ref('llm-testing-rag', 'reranker-manipulation')`.
- Secrets in records → route by owning service as in `references/leakage-authz.md` (Next steps).
- Writable collection an agent reads as memory → `skill_ref('llm-testing-agents', 'injection-memory')`.
- Writable collection behind answers → `references/poisoning-injection.md`.
- Direct access or inversion demonstrated → `skill_ref('llm-testing-methodology', 'reporting')`.
