---
name: code-audit-methodology
description: "Whitebox audit of a repository you can read: taint analysis, authorization mapping, agent tools and MCP servers in source, where a proof is taken. Pin the tree, model the framework so a zero means clean, triage SARIF, map enforcement points and state transitions, verify with negative controls, build the affected-version matrix, and route source findings to live testing only through scope. Language entry points and sinks: `code-audit-languages`."
cwe: [CWE-20, CWE-22, CWE-78, CWE-327, CWE-352, CWE-434, CWE-502, CWE-611, CWE-770, CWE-862, CWE-863, CWE-918, CWE-1333, CWE-1336]
---

# Code Audit Methodology — Routing Spine & Engagement Guidance

The entry point for whitebox source review, from getting the tree to shipping an advisory. Technique detail
lives in `references/`; per-language references are `skill_load('code-audit-languages')`.

## Reference index

- **Intake and census:** `intake-provenance`, `entrypoints-rpc-realtime` (gRPC, GraphQL, WebSocket), `entrypoints-async-operational` (queues, webhooks, cron, actuator, CLI), `tooling-and-reading`
- **Dependencies:** `dependency-reachability` (a CVE from the SCA pass: is it reachable here)
- **Analyser modelling and triage:** `framework-modeling`, `model-packaging-calibration`, `taint-triage`
- **Authorization and logic:** `authz-mechanism-mapping`, `authz-standing-questions`, `business-logic-invariants`
- **Tokens, sessions, crypto:** `crypto-token-validation` (first; JWT), `crypto-oauth-saml-signed-values`, `crypto-symmetric-tls`, `session-csrf-review`
- **Framework configuration:** `framework-checks` (Laravel, Symfony, Django, FastAPI), `framework-checks-rails-aspnet-node`, `next-rsc-advisory-triage` (`next` or `react-server-dom-*` in the lockfile), `next-rsc-local-proof` (one of its advisories applies: the local request pair and controls)
- **Surface audits:** `upload-pipelines`, `error-handling-logging`, `resource-exhaustion`, `concurrency-races`
- **Agent code:** `agent-frameworks-mcp` (functions registered as model tools, file helpers included: `@tool`, `[KernelFunction]`; an agent framework; an MCP server)
- **Verification and write-up:** `dynamic-verification`, `poc-bar-sweep-recording`, `patch-diff-version-matrix`, `secrets-history`, `closure-discipline`
- **Live hand-off:** `source-to-live-routing`, `framework-secrets`
- **Engagement rules:** `flagged-actions-severity`, `family-boundary`

**Family boundary** (`skill_ref('code-audit-methodology', 'family-boundary')`): getting source you were not
given is recon; exploiting a confirmed sink is the class's own `web-*` skill; a built app without source is
`mobile-methodology`; public advisories for a pinned version are `cve-research`; smart contracts, on-chain programs
and circuits (`.sol`, `foundry.toml`, `Anchor.toml`, Circom) are `web3-methodology`.

## The shared principle: an unmodelled framework yields zero, and zero is not clean

Every static analyser encodes two sets: **attacker-controlled input** (sources) and **dangerous** operations
(sinks), written for the frameworks the tool's authors modelled. Anything else leaves the taint graph
disconnected: every injection query returns zero, *byte-for-byte identical* to a genuinely clean codebase.
This is the default on any application not routing through Django/Flask/FastAPI, Spring, Express, Rails or
ASP.NET in the expected shape.

So the first question on any audit is **"does my analyser know what an entry point looks like here?"**, not
"what did it find?". Answering it is `references/framework-modeling.md`; write the answer into `map.json`
as a component fact. **A result count is meaningless until the tool has been calibrated on known
positives.**

## Blast radius and where the proof is taken

Static work (reading, local analyser runs, diffing, history mining) contacts nothing and is safe in any `mode`.

- **A live target running this code is in the engagement's scope** (your brief names it): the proof is a
  request/response pair on that target, within its gates. A finding goes to review as soon as its path is
  traced in the source, with the quoted code as evidence and the request that would prove it live; no local
  build is made to prove it again. While your brief says the scope order holds the target back, that request
  waits for the target's row (`rules/core.md` §7, `next_live`).
- **A local instance** is for what the target may not be asked (a destructive or lockout step, a race, a
  crash, resource exhaustion), for what it does not expose, or for when no live target is in scope. Building
  an application is worth it only when it is a small part or the project's own supported path runs in the pod;
  code that cannot be built (a diff, a snippet, a missing private dependency) is proved by its trace and on
  the live target.
- **With no live target in scope the local instance is the only place, and that is a hard stop.** A hosted
  demo, a SaaS tenant, a customer deployment, the vendor's own website, or any instance a third party runs is
  **out of scope** — and finding a bug in published source does not authorize testing it against someone's
  running copy. This does not relax in `auto` or `ctf` mode. An instance that is not in scope is never
  contacted, even when another one is.
- **Give a local instance throwaway data:** disclosure of a record you seeded is a PoC; the same run against
  a copy of a production database is a data-handling problem.
- **Flag before running** a disclosure, an instance that binds a port, a long analyser run or a write to the
  audited repo; score by reachability and the version matrix:
  `skill_ref('code-audit-methodology', 'flagged-actions-severity')`.

## Negative results are deliverables

State what was checked, by what method, and **the control that makes the clean decisive** (worked example: `references/taint-triage.md`, "What a zero
means"; controls: `references/dynamic-verification.md`). "We didn't find SQL injection" is not a result.
**A `clean` coverage row needs an independent review pass, exactly like a finding.**

**Capability is not reachability.** What a sink can do through one entry point does not show that another
entry point reaches it: trace each entry point to it. Before recording a pattern as not exploitable, name the
sink class that would make it exploitable and look for that sink.

**Closure states.** Every candidate ends confirmed, ruled out with a named control, or as an open proof gap;
"what does not rule a candidate out" and negative controls are in `references/closure-discipline.md`.

## Suggested audit order

1. **Intake and pin.** Tree in, exact commit, branches in scope, build environments.
   → `references/intake-provenance.md`
2. **Census and entry-point inventory.** Size the tree, separate first-party from vendored, and enumerate every
   attacker-reachable entry point with its declared auth level and principal, across every layer that
   defines them; write it into `map.json` as component entrypoints. Record every HTTP route as an entry point named
   `METHOD /path`: the live target that runs this code is then asked each of them, as nobody and as each account.
   `gate_census(repo)` counts authorization
   idioms against write sinks per entry-point file: record the project's own check names first.
   → `references/intake-provenance.md`, then the language reference of `code-audit-languages` for the stack
   (`skill_load('code-audit-languages')`); a non-HTTP census row is
   `references/entrypoints-rpc-realtime.md` or `references/entrypoints-async-operational.md`; the gate census
   is `references/authz-mechanism-mapping.md`. A dependency CVE from the SCA pass gets a per-CVE
   reachability verdict here: `references/dependency-reachability.md`
3. **Ask whether the analyser models this framework.** One stock taint query; an empty source set voids every
   zero. → `references/framework-modeling.md`
4. **Model and calibrate.** Write the sources/sinks/barriers; gate the model on a known-positive harness before
   it touches the real tree. → `references/framework-modeling.md`, then
   `references/model-packaging-calibration.md`; a model too large to write inline is a `generator` helper's job.
5. **Run and triage.** Histogram by rule, filter vendored/test, partition by structure class, then read bodies.
   → `references/taint-triage.md`
6. **Map the mechanism for the surface you are on.** A class surface follows one weakness across the tree; a
   `module-<name>` surface reads one business module end to end.
   Authorization-shaped: the enforcement-point table before hypotheses →
   `references/authz-mechanism-mapping.md` (also where a request holds a page and a service or action parameter). Workflow-, money- or state-shaped: the state-transition table and
   invariant list → `references/business-logic-invariants.md`. Standing questions, asked where they apply:
   - what principal serves an endpoint; whether a finding's precondition is really privileged; denylist drift between two paths to one primitive → `references/authz-standing-questions.md`
   - whether a protected-setting guard agrees with its writer → `references/framework-modeling.md`
   - the project's own safe idiom as the baseline for raw uses; a length check on the wire value or a derived one → `skill_ref('code-audit-languages', 'lang-c-cpp')`
   - where a token, signature or ciphertext is verified and what the code concludes from it → `references/crypto-token-validation.md`, `references/crypto-oauth-saml-signed-values.md`, `references/crypto-symmetric-tls.md`
   - session lifecycle, cookie policy and CSRF exemptions → `references/session-csrf-review.md`
   - the framework's own security configuration → `references/framework-checks.md`, `references/framework-checks-rails-aspnet-node.md`; a Next.js tree → `references/next-rsc-advisory-triage.md`, then `references/next-rsc-local-proof.md` for an advisory whose range and preconditions match
   - uploads → `references/upload-pipelines.md`; error pages, debug flags, logs → `references/error-handling-logging.md`; input bounds → `references/resource-exhaustion.md`; races and shared state → `references/concurrency-races.md`
   - agent tools, an agent framework or an MCP server: where model-chosen values reach a sink, a loader or another caller's data → `references/agent-frameworks-mcp.md`
   - a framework secret, a COM object or any finding that might also be live → `references/framework-secrets.md`, `references/source-to-live-routing.md`
7. **Verify dynamically, with a negative control.** Prove the finding where the boundary above puts the
   proof, and prove the legitimate path does not already return the same thing.
   → `references/dynamic-verification.md` (a local instance), `references/source-to-live-routing.md` (a live one)
8. **Sweep the callers.** A confirmed finding is a claim about one call site until every caller of the
   vulnerable helper and every other writer of the same state is enumerated: one design gap manifesting N
   times, or N independent bugs. → `references/poc-bar-sweep-recording.md`
9. **Establish the version matrix.** One row per in-scope branch, verified at runtime (the audited commit
   alone when the brief names no other); work a regression or silent patch from the diff, then sweep for
   variants and an incomplete fix. → `references/patch-diff-version-matrix.md`
10. **Sweep for secrets** in the tree and its history, if in scope. → `references/secrets-history.md`
11. **Write it up** — provenance block, source trace plus runnable PoC per finding, version matrix, negative
    results; the reporter's rules of engagement carry the deliverable's shape, and the disclosure gate applies before anything is sent.
    Fix sites and quoted hops are checked when recorded: `references/poc-bar-sweep-recording.md`, "Recording it".

Tooling (provisioned analysers, Exegol alias traps, reading minified files): `references/tooling-and-reading.md`.
Workers do not install tools; hand a missing one back with its exact prerequisite and mark the coverage lost.
