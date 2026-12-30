---
name: web-error-handling
description: "Test web error paths and stack traces for information disclosure, framework clues, blind-injection oracles and control bypasses. OWASP WSTG Error Handling testing (WSTG-ERRH-01) — provoking and analyzing web server and application error messages/stack traces to map internal APIs, services, filesystem paths, and framework versions; framework-specific stack-trace triage (Java/PHP/.NET/Python/Node/Ruby tells and what each leaks); error-based oracles for blind injection and authentication; identifying error paths that bypass business logic controls; and evidence/severity framing for information-disclosure findings. Use as a lightweight pass alongside other testing to see what any triggered error reveals."
cwe: [CWE-203, CWE-209]
---

# Web Error Handling — Improper Error Handling

Confirm scope before running anything active: the fuzzing below sends deliberately malformed input at every field, a `noise` item at bulk rates that can crash a fragile handler (gate note under Method).

## Objective

Error output (stack traces, timeouts, input-mismatch messages, memory dumps) leaks internal architecture. Improper error handling lets an attacker learn which internal APIs/services are in use and how they integrate, fingerprint framework/application versions, recover filesystem paths, trigger DoS (unhandled exception → deadlock/panic), or bypass a control whose logic covers only the happy path.

## Using the references

| Area | Reference |
|---|---|
| No error seen yet: web-server and application surfaces, fuzzing procedure, telling services apart by their error format | `references/surfaces-fuzzing.md` |
| A stack trace or debug page in hand: what each framework's lines tell (Java/PHP/.NET/Python/Node/Ruby), what to record | `references/stack-triage.md` |
| Two inputs give two different errors, codes or times: blind-injection and auth-state oracles; an exception that skips a check | `references/oracles.md` |

## Method

1. **Baseline first** — capture the normal response shape (status, body structure, timing) for one known-good request per endpoint class; every finding is a *diff* against it. Record it in `/workspace/recon/<scope-item>-baseline.md`.
2. **Web-server pass** (`references/surfaces-fuzzing.md`) — 404s, directory behavior, RFC-breaking requests: cheap, fast, done once.
3. **Application pass** (`references/surfaces-fuzzing.md`) — type-appropriate fuzzing per input point, looking for stack traces, disguised errors, and per-service fingerprint differences.
4. **Triage what leaked** (`references/stack-triage.md`) — identify framework + version from the trace's shape; record paths, class names, and internal hosts as map facts (`record_map`).
5. **Weaponize the oracle if one exists** (`references/oracles.md`) — a distinguishable error response upgrades *blind* SQLi/command/file-disclosure testing to a confirmed oracle: feed it to `web-injection-sqli`/`web-injection-other`.
6. **Stop when the diffs repeat** — once two endpoints of the same class return the same generic error envelope with no distinguishing detail, error handling is centralized: record a negative result (a control working) and stop fuzzing that class.

## Evidence and severity

One sectioned evidence file per finding class: `/workspace/evidence/<scope-item>-errh.md` with the exact request, the verbatim error output (or its diff against baseline), and what was inferred. Cite the evidence file; never paste a full trace into a finding body. Severity by what the leak enables: framework+exact version → CVE matching (`cve-research`), typically Low alone, Medium when a matching exploit path exists; internal path/backend topology → Low; a working error oracle on an injection point → the injection finding's severity.

## Gate note — availability risk

Forcing an unhandled exception is an availability probe: a 500 that kills a worker, a timeout that wedges a lock, or a parse bomb that spikes memory are `state-change`-adjacent, and bulk error-fuzzing is loud. Raise a `noise` gate before high-rate fuzz passes on fragile-looking handlers (endpoints already erroring under normal use), never fuzz an endpoint whose crash would take down a shared service without sign-off, and prefer a single targeted trigger over a sweep once one stack trace is in hand.

## Next steps

Anything an error reveals (a framework name/version, an internal path, a backend service identity) feeds straight into `web-recon`-style fingerprinting and whichever injection skill matches the parser that choked (`web-injection-sqli`, `web-injection-other` — with the oracle from `references/oracles.md` if one was confirmed). `web-methodology` covers the overall WSTG framework and report structure.

- An odd character answered "invalid" or by an upstream service's error → `skill_ref('web-injection-other', 'parser-injection')`.
- A recovered framework and exact version → a handler gives the `cve` helper (`cve-research`) that product/version and the evidence file; any other role hands the `component=<fw>@<ver>` fact back to its handler.
- An interactive debug page, or a trace showing the framework's debug mode on: Laravel Ignition/Whoops, Symfony profiler and Spring Actuator → `skill_ref('web-config', 'framework-debug-php-java')`; Werkzeug console and Django `DEBUG` page → `skill_ref('web-config', 'framework-debug-python-ndays')`. Those hold the version prerequisites, read-only probes and secret-to-RCE/forgery chains; record the exposure here and do not execute anything from the page.
