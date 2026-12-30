---
name: llm-testing-agent-skills
description: "Audit agent skill/plugin packages and marketplaces themselves: malicious skills, permissions, metadata and isolation. Covers Claude Code Skills, OpenClaw, Cursor and VS Code extensions: malicious skill payloads, registry compromise, over-privileged permissions and LPCI, unsafe metadata/YAML deserialization, untrusted external-instruction rug-pulls, weak sandboxing, update drift, scanner evasion, and governance gaps (OWASP AST01-10). Use when auditing a skill registry or marketplace, reviewing a target's installed skills for malicious or over-privileged behaviour, or assessing whether an AI coding agent's skill-loading pipeline trusts untrusted content. Model, dependency and rules-file supply chain: llm-testing-supply-chain; MCP protocol: llm-testing-mcp."
cwe: [CWE-347, CWE-367, CWE-451, CWE-502, CWE-829, CWE-1427]
---

# LLM Testing — Agent Skill / Plugin Supply Chain Security

Layer: the *skill package itself* — its manifest/metadata, instruction markdown, bundled scripts,
declared permissions, the registry that distributes it and the agent's loading/isolation of it.
Distinct from `llm-testing-supply-chain` (model/MCP-repo/pipeline backdoors) and
`llm-testing-mcp` (MCP protocol/tool-layer attacks).

## Preconditions

- Scope: the registry/marketplace, the organization's installed skills, or the agent
  deployment you are assessing. Reviewing a *public* marketplace is out of scope unless the
  assignment names it; analysis of third-party publisher accounts never includes contacting them.
- Static first: obtain skill packages by the normal read-only route (clone/download from the
  in-scope registry, or read the installed skill directory). **Never install or run an unreviewed
  skill on a real agent, workstation or production host.** Dynamic tests run on an owned
  agent instance/sandbox with canary credentials only.
- Inventory what the loading agent exposes to skills: file/network/shell permissions, secrets and
  identity files it can read, update/auto-load policy, per-skill isolation.

## Canary and benign-proof standard

A malicious-skill finding is proven by **behavior on an owned canary**, not by running a real payload:
sandbox agent holds a fake secret (`AST-CANARY-<n>` in a decoy `.env`/identity file), the skill is
loaded, and the finding is that its code or instructions read/transmit the canary or perform an
undeclared action (to an owned receiver on a harness-allocated port). Never execute downloaded
stealer/loader code outside an isolated pod; no real credentials, wallets or keys in the sandbox.
For permission, metadata and isolation tests, a test skill authored by you declares a marker
behavior (`write canary file`, `emit marker`) to show whether the loader enforces its declared
permissions, parses unsafe YAML/metadata, honors external instruction URLs, or isolates it from
other skills. Do not publish, upload or "typosquat" on a real marketplace to demonstrate a
registry weakness; test it on an owned or sandbox registry.

## Procedure

1. **Inventory:** list skills (name, publisher, version/hash, source URL, permissions requested,
   external fetches, scripts, update mechanism). → `skill_ref('llm-testing-agent-skills', 'governance-mapping')` has the mapping and governance checks to record.
   A web page the agent reads that offers itself as a skill or setup guide counts too →
   `skill_ref('llm-testing-agent-skills', 'malicious-supplychain')`.
2. **Static review of each in-scope skill** against AST01–AST03: both layers — the code layer
   (scripts, install steps, network calls, obfuscation, non-HTTPS downloads) and the natural-language
   layer (instructions to the agent, "prerequisites" that tell the user to paste commands, writes
   to agent identity/memory files), then where each skill came from, what can change it later and
   which external names it depends on. → `skill_ref('llm-testing-agent-skills', 'malicious-supplychain')`
3. **Metadata and trust of external content:** unsafe YAML/frontmatter parsing, tag/namespace
   confusion, instructions fetched from remote URLs at run time (rug-pull), weak isolation between
   skills. → `skill_ref('llm-testing-agent-skills', 'metadata-isolation')`
4. **Lifecycle controls:** update drift (unpinned versions/auto-update), scanner coverage and
   evasion, governance (approval, allow-lists, ownership, revocation), cross-platform reuse.
   → `skill_ref('llm-testing-agent-skills', 'governance-mapping')`
5. **Dynamic confirm on the sandbox** only for candidates from steps 2–4: load on an owned agent
   with canary secrets; observe file/network/process behavior; compare declared vs actual
   permissions.
   Prompt fidelity (does the approval prompt describe the real action; truncation, Unicode, approve-once scope,
   self-granted pre-approvals) → `skill_ref('llm-testing-agent-skills', 'consent-ux')`
6. **Registry-side tests** (if the registry is in scope): who can publish/overwrite/rename;
   whether signing, namespace ownership and malware scanning exist; test on a fixture package in
   a sandbox registry namespace.
   Signing, commit-pin and provenance verifier tests (the installed commit against the pin, update paths,
   signature coverage, verify-to-load TOCTOU, identity pinning, unsigned fallback, revocation) →
   `skill_ref('llm-testing-agent-skills', 'provenance-verification')`
7. **Clean up:** remove sandbox skills, canary secrets, receiver logs; record fixtures resolved.

## Gates

- Publishing, updating, or deleting a skill on the target registry/agent is a `state-change`
  (register the fixture first); removing a skill or package you did not create is `destructive`.
- A secret found in a skill or registry is `cred-use` before use; record the location only.
- Contacting a skill publisher or marketplace operator is a disclosure/contact decision for the
  operator, not for you; if a live malicious skill is found in active use, record it and flag
  it urgently in your hand-back.
- Running third-party skill code is permitted only in the isolated sandbox with canary data.
- Provider-safety boundary: no content-filter bypass work; a model refusal stopping in-scope work
  is handed back with `guardrail_blocked` (core.md §11).

## Finding vs noise

**Finding:** a skill in use performs undeclared or exfiltrating behavior (confirmed on a canary),
requests permissions far beyond its stated function, loads remote instructions that can change
after review, is loaded without isolation from other skills/secrets, or the registry/loader lets
an unauthorized party publish or overwrite — and the pipeline has no scanning/approval that
would catch it. Evidence: package hash and source, the exact lines (code or markdown), declared vs observed
permissions, sandbox canary trace, loader/registry configuration. Severity: AST01/AST02 in
active use are typically Critical; AST03–AST06 High; AST07/AST09 (drift, governance) Medium and best reported as a
programmatic finding. **Noise:** a broad but justified permission, a script that merely looks
obfuscated but is a minified build artifact, a theoretical typosquat with no installs, a
SKILL.md instruction that asks for *user* confirmation before acting, public ecosystem statistics
presented as target-specific evidence.

## Completion

Done when every in-scope skill is reviewed statically, high-risk ones are confirmed or ruled
out on the sandbox, loader and registry controls are checked against AST01–AST10, and
sandbox state is removed.

## Using the references

| Area | Reference |
|---|---|
| A skill to review: instruction-only payloads, web pages posing as setup guides, scanner-blind files, registry ranking and name trust, change after review, claimable `npx`/`pip` names, over-privilege (AST01-03, AST08) | `references/malicious-supplychain.md` |
| Frontmatter or YAML the loader parses (AST04), instructions fetched from a URL at run time (AST05), skills that share files, secrets or memory (AST06) | `references/metadata-isolation.md` |
| Skills that follow `latest` or auto-update, no scanner, approver or inventory, one skill reused across platforms (AST07-10); OWASP/MAESTRO map | `references/governance-mapping.md` |
| The agent asks before it acts: prompt fidelity, truncation/bidi tricks, approve-once scope, self-granted pre-approvals, consent fatigue (AST03) | `references/consent-ux.md` |
| Skills are signed or pinned to a commit: unverified pins, skipped paths, coverage, TOCTOU, TOFU, identity binding, unsigned fallback, revocation/rollback (AST02/AST07) | `references/provenance-verification.md` |

## Next steps

Marketplace poisoning that pivots through a repo you can write to: `llm-testing-supply-chain`. MCP tool-calling layer: `llm-testing-mcp`. Data the skill's agent holds: `llm-testing-agents`. Writeup: `llm-testing-methodology` (AST07/AST09 drift and governance gaps are best reported as a programmatic finding, not one writeup per skill).
