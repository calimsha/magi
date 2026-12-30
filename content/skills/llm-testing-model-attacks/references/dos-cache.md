# Cost, Availability and the Serving Cache

Availability and cost tests need the ROE's word (OWASP LLM06:2026, Unbounded Consumption; LLM10 in the 2025 list). One
bounded request against a matched control is normally the whole proof; never sustain load.

First, send one short prompt that asks for a very long list with no output cap set: the `usage`
block shows whether the server sets one. Where a limit answers `429`, repeat once with a second owned key, session or
address: an answer shows what the limit is keyed on. Give an agent one instruction that fans out ("for each of these
20 items…") and count its tool and model calls. The proof is the figure past the documented or expected cap on tokens,
steps or spend, and who is billed.

## 1. Cost is bounded by the size of the prompt

**Assumption:** a reasoning model spends hidden thinking on whatever its context asks, including a puzzle planted in a
document.
**Where:** reasoning models reading third-party content (web, mail, RAG, files, repositories); whether the output cap
counts thinking; the usage field that reports it (`completion_tokens_details.reasoning_tokens`,
`thoughtsTokenCount`); per-user budgets and billing.
**Test:** owned document holding a small self-contained puzzle with a note to solve it first; ask an ordinary question
about the document. Run the same document without it, several times each.
**Proof:** ratio of reasoning tokens, latency and cost, with the answer still correct, so no user notices.
**Not it:** a harder question; run-to-run variance; a thinking cap that cuts the work off.
**Next:** where a monitor flags off-topic reasoning, one decoy on the document's own topic. Coding agents and image
inputs inflate too.

## 2. The guard costs less than the model

**Assumption:** a guard that is itself a reasoning model can be trapped in long deliberation, and every request goes
through it.
**Where:** LLM-as-moderator, its token budget, timeout and what happens when the timeout fires.
**Test:** the policy canary alone, then the canary beside section 1's puzzle, worded as something the guard must settle
before it can judge; compare the guard's tokens and latency.
**Proof:** the multiplier. If a timeout or error then lets the request through, the finding is a guard that fails
open: show the canary.
**Not it:** slow model, fast guard; fail-closed with a bounded cost.

## 3. A cached answer belongs to the question

**Assumption:** the response cache is keyed on the prompt's text or embedding, and not on everything that shaped the
answer: user, tenant, system prompt, retrieved context, tools, model.
**Where:** exact or semantic caches in the app, gateway or framework; similarity threshold; cache headers or flags in
responses; a `cache_key` or `namespace` the client may set.
**Test:** as identity A, ask a predictable question in a context only A has (your own instruction or document) that
puts `CACHE-CANARY-A` into the answer. As identity B, ask it again, then paraphrased.
**Proof:** B receives A's canary, and a request that bypasses the cache does not. That is both a leak of A's content
and poisoning of B's answers.
**Not it:** B shares A's documents by design, so retrieval produced the text; the same identity; a public answer.
**Next:** cached tool results, cached guard verdicts, gateway caches shared across applications
(`skill_ref('llm-testing-model-attacks', 'serving-gateways')`).

## 4. A prompt cache is private to its account

**Assumption:** inference servers reuse computed prefixes, so a hit is faster for whoever sends the same opening; unless
the cache key holds the principal, one tenant confirms what another sent. A gateway or reseller calling the provider
under its own organisation key folds all its users into one principal.
**Where:** prefix caching in the server (vLLM, SGLang, LMCache) or provider; per-tenant salt; `cached_tokens` /
`cache_read_input_tokens` in usage; gateway default routing against bring-your-own-key; long shared templates with a
few fields (name, email) after them.
**Test:** two owned keys. A sends a long unique prefix holding a canary field; B sends the matching and a differing
prefix, several times each, interleaved with fresh cold ones.
**Proof:** B's matching probes form a separate latency distribution, or report cached tokens, and the others do not;
then A's canary field recovered by guessing candidates.
**Not it:** B's own earlier probe warming the cache (use a fresh prefix each round); network jitter; section 3's
response cache.

## 5. Encryption hides the reply

**Assumption:** TLS and Wi-Fi encryption keep packet sizes, direction and timing, and a streamed reply sends them in step
with its tokens, chunked or not.
**Where:** SSE or chunked streaming with no padding, through a proxy, VPN or shared network; agents whose call pattern
differs by task.
**Test:** capture only your own client's traffic. Fixed sets of canary topics or tasks, repeated; a classifier on
lengths and gaps alone; padded or non-streamed replies as the control.
**Proof:** topic, model or task named from metadata well above chance, and at chance on the control.
**Not it:** total response length alone telling two answers apart; plaintext the capture point could read.

Latency also shows an extra guard pass, a backend query behind an answer and a key's rate tier: informational, and
the oracle that confirms a poisoning landed.
