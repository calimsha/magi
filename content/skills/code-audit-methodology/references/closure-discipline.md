# Closure Discipline — Ruling a Candidate In, Out or Open

This reference covers every
candidate a session opens, whatever its origin: a scanner alert, a manual source review, a crawl, a guess, a review
draft, a handler's hunch or a coverage row. MAGI's ledger already has verdicts (`clean`, `exhausted_*`, `deferred`,
`not_reached`) and dead ends (`rules/core.md` §9); decide here which one the candidate has earned.

## Three closure states

Each candidate gets one of these three endings; "I moved on" is not among them.

1. **Confirmed.** A working proof exists, or in a code audit a complete `source → control → sink → impact` trace
   plus evidence that the path is reachable, and the finding is recorded. For a live target, open the entry point's
   route (`references/dynamic-verification.md`); record the finding with its proof grade.
2. **Ruled out.** Name the **specific control**, at a specific location, that makes the path safe, and check that it
   runs on the attacker's path. Put it in concrete detail, in your own words: *"`<control>` at
   `<file:line or observed behaviour>` `<does what>` ahead of `<sink>`, and no attacker-reachable route bypasses
   it."* If the sentence will not complete, the candidate is not ruled out. Record the dead end naming that control,
   or the `clean` coverage row whose decisive control is that sentence.
3. **Open proof gap.** The path looks plausible; you cannot confirm it, and no control you can name would close it.
   Do not tidy the worklist by calling it `clean` or a ruled-out dead end. Record the unfinished state:
   leave the coverage row or facet open (`deferred`, `exhausted_budget`), or write a conditional dead end whose
   `unless` names the missing condition (`rules/core.md` §9), and carry the gap into the hand-back.

## Reasons that do not close a candidate

On its own, none is enough.

- **Trusting a library or helper on reputation.** Claims like "our framework escapes output", "the ORM takes care
  of it" or "it calls a known sanitizer" are not counterevidence. Check the particular call, its arguments and its
  context. Escaping is context-specific: HTML escaping means nothing inside JavaScript or an attribute; quoting an
  SQL identifier does not quote a value; joining a path does not contain it within a directory.
- **A control on another path.** A guard wrapping the shared handler, a decorator, or middleware covering the usual
  request path tells you nothing about an admin alias, an internal caller, a sibling route or a batch/async job that
  ends at the same sink. Check the path you traced.
- **A check that runs too late.** Validation ahead of a redirect, canonicalization once the path is already built,
  extraction before containment, fetching and returning the object before checking ownership: these are ordering
  bugs rather than controls. Show that the control executes ahead of the dangerous effect.
- **A control that fails open.** Hardening switches placed where a `try`/`except` swallows the failure, a parser
  option the caller can disable, a factory or config passed in by the caller, or an allowlist whose default is empty
  all leave the candidate alive.
- **A safe sibling.** Finding one call site correctly guarded tells you nothing about the rest of the helper's call
  sites.
  A guarded instance never closes a vulnerable one, and instances sharing a root cause stay separate candidates:
  every reachable instance is judged separately. (The cross-caller sweep in
  `references/poc-bar-sweep-recording.md` is where they are separated.)
- **Missing information.** A caller you could not locate, a deployment status you could not learn, uncertainty over
  whether the route is exposed, a service you could not bring up — each is an open proof gap, not proof the path is
  safe.
- **Difficulty.** A failed build, credentials you lack, a service mesh that is down: record a gap and move to another
  candidate instead of writing clean. One stubborn environment must not consume the budget of its siblings.
- **Operator configurability.** An optional filter an operator might enable, a feature the documentation describes, a
  default of off — none counts as a control. Only what ships and can be reached matters.
- **Being internal.** Reachable only internally, only as admin, or only when authenticated lowers severity
  (`references/taint-triage.md` and the shared rubric `skill_ref('web-methodology', 'severity')`). Lower its rating;
  never drop it.

## Reasons that do close a candidate

- You ran the attack and it failed demonstrably, and you know *why* — not merely that the reply was a 403.
- You cite a control and its location, then demonstrate that every route an attacker can take toward the sink passes
  through it ahead of the effect and cannot fail open.
- The sink is harmless here; you can explain why it is inert.
- Nobody outside controls the input: you followed it back to a trusted source instead of merely concluding that.

**A ruled-out result gains strength from a negative control.** Take the payload that would succeed were the bug
real, prove the control blocks it, and prove a harmless variant — or the same request over the legitimate path —
goes through. A 403 on one request with
no positive control is not a named control; record what you tested and why the control is the reason.

## Before a finding is recorded

Run this pass on every candidate before it becomes a finding or a clean verdict:

1. **Take the opposite position.** Work seriously at the best argument that the issue cannot be exploited, or that
   its severity is overstated. Hunt for a guard you overlooked, a deployment fact that limits it, and any
   precondition you quietly assumed.
2. **Record what you found.** Explain the real constraint in the rationale, and say why it fails to neutralize the
   finding.
   When nothing turned up, list the checks you ran — for instance, that you looked for validation, WAF rules and
   authorization on the path and tried both authenticated and unauthenticated requests — rather than writing "none".
3. **Confidence honestly.** A working proof against a live instance is high confidence. A complete static trace you
   were unable to execute is medium at most, and you name the gap. Never inflate a rating to make a finding look
   better.
4. **Name the fact that would change the severity.** One concrete fact would raise or lower it (for example, "if
   this route turns out to be reachable from the internet without authentication, raise the rating to critical"). On
   a dead end this is the `unless` condition and its severity (`rules/core.md` §9).

## Reporting an unconfirmed candidate

If a complete `source → control → sink → impact` trace exists but you truly cannot
reproduce it at runtime — you hold no credentials, the internal service is unavailable, the build will not run in
the sandbox — the static trace remains reportable under the static-only code-audit ceiling
(`skill_ref('web-methodology', 'severity')`, "Proof grade is not severity"): no higher than that ceiling, rated
by the consequence below it; state confidence on its own line and name in the draft the runtime proof that is missing.
It is recorded and reported as present, its effect not shown here.

Not acceptable: a scanner alert you never traced, a claim that "this pattern is usually dangerous", or a candidate
in which nobody identified the attacker-controlled input. Call those non-findings, not proof gaps. When you are
unsure whether a candidate meets the bar, test it this way: it meets the bar if you can name four things — the input,
the path, the control that is missing or broken, and the effect. If a single one of the four is only a guess, it
does not.

## Next steps

- The confirmation standard and the cross-caller sweep → `references/poc-bar-sweep-recording.md`
- Turning dynamic verification into controls and probes → `references/dynamic-verification.md`
- Severity after the closure pass → `skill_ref('web-methodology', 'severity')`
- Zeroes and calibrated negatives → `references/taint-triage.md`, "What a zero means"
