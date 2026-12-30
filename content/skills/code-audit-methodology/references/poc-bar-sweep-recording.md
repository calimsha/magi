
# Code Audit PoC Bar — Cross-Caller Sweep, the PoC Standard, and Recording a Finding

Scope/ROE and severity caveats: see `code-audit-methodology`.

The second half of dynamic verification, entered once a proof has confirmed a finding with its
controls. It is taken where the spine puts it; a local instance is seeded with throwaway data.

## Scope

- The cross-caller sweep — from one confirmed call site to the root cause
- The PoC bar, and what a PoC is allowed to assume
- Recording a finding: fix site, quoted hops, and what the recorder checks against the tree

## The cross-caller sweep

A confirmed PoC proves one call site. It does not tell you whether you found *a bug* or
*the shape of this component's bugs*, and those are written up differently.

Run the sweep
**after the PoC confirms, before the version matrix**, since the sweep changes which call sites
you verify per branch.

Sweep both directions — for a sink, every caller that reaches it; for a state mutation,
every other writer of the same field. Grep the *field or function name across the tree*,
not the class, because the second writer is habitually in another module:

```bash
rg -n --no-heading 'run_query\(|_fetch_url\(|\.update_balance\(' /workspace/<name> \
  -g '!**/test*/**' -g '!**/vendor/**' -g '!**/node_modules/**'
```

Split the hits three ways, because each gets a different sentence in the report:

- **Same attacker-reachable value** — same bug, more entry points.
- **A constant** — not affected. Say so; it is a negative result.
- **A different guard** — that guard is what makes the other callers' impact statement
  true, so read it before quoting impact.

The count decides the write-up. *Five call sites, one missing check* is one root-cause
finding with five entry points, not five findings — `web-methodology` makes the same call
black-box. *Five call sites, five different guards* is a different finding: no centralized
control, and the widest guard is the real policy. A control duplicated across core, server,
client or plugin packages counts as one guard per copy — record each copy's own source and
control line, because fixing one copy leaves the others live. While reading, keep each
instance as its own candidate until its own control is run; the report groups them by fix site.

The function the one patch lands in is
the finding's fix site (`path:function`, below), and every caller's draft names that same
fix site: that is what files the callers on one host as entry points of one finding, and the
same flaw on another host as its instance.

## The PoC bar

A verified finding has all of:

1. **A source trace** — the `file:line` chain from the entry point to the sink, each hop
   quoted, so a reader can follow it without the analyser. Quote each hop as a fenced
   block whose first line is a comment holding only its `path:lines`, and below it those
   lines as the file has them (below).
2. **A runnable script** against the instance the proof is taken on, that a reader can execute; a
   request/response pair on the in-scope live target meets this, with no local build beside it. Hand-
   rolled HTTP/JSON-RPC probes are usually the right instrument, but check first whether an
   installed tool already does it (a semgrep rule instead of a hand-written AST walk, a
   `curl` instead of a Python client).
3. **The negative control**, shown returning the *other* answer.
4. **The positive control**, showing the probe works.
5. **The auth level it ran at**, stated and demonstrated — cookie-less, portal user,
   internal user — because that is the impact.
6. **The branches it was verified on**, per `references/patch-diff-version-matrix.md`.
7. **Its fidelity**, the draft's `## Fidelity` section: which of three levels the run reached, named first, then
   what was substituted. `real path`: the attacker's input reached the sink through the shipped entry path and its
   real credential or flow. `stand-in`: some part of that path was replaced (a `custom_auth` hook that injects the
   attacker, a stubbed identity provider, a cache-seeded key, a patched config); name each replaced part and why
   the real one was not available. `unit call`: the vulnerable function was called directly. A draft with no run
   writes `none`.

**Memory safety: a crash is the trigger, not the PoC.** A sanitizer report proves the bug
is there; the PoC states the primitive, and the primitive is what the rating reads:

- **What the attacker controls** — the overflow's length and bytes, the index or pointer,
  the freed object's reuse. Show it with a patterned input (a cyclic pattern, not `A`s)
  and the sanitizer's faulting address or the overwritten bytes derived from it.
- **How far it reaches and what it lands on** — the adjacent object, heap metadata, a saved
  return address, a function pointer, a length field: read from the layout, not guessed.
- **The consequence class on the build you have** — an out-of-bounds read of what (an
  information disclosure), a controlled write (what-where or linear), or a bounded crash
  (a denial of service) — and the mitigations in the way (ASLR, the stack protector,
  FORTIFY, RELRO, the allocator's checks), each named and, where the instance allows,
  tested rather than assumed.

Stop at the crash only when you say what stopped you there (a canary the overflow cannot
pass, a length the attacker cannot choose) and that is then the finding's impact. A
controlled write or a controlled jump goes to the PoC: the input that lands it, run
against the instance, its output in `evidence/` with the finding.

Short of that the finding stands unverified; say in the draft what is missing.

## Recording it

The PoC script goes in the container's `evidence/` with the finding draft that cites it.
Throwaway probes, connectivity checks and one-offs go in `/workspace/tmp/` — not
`evidence/`. The finding draft carries the provenance block, the trace, the script, and
both controls' output verbatim.

`record_finding` reads the repository before it records the finding, and refuses one whose
statements about the code the files do not bear out:

- **The fix site** is the one function the patch lands in: its file by the path in the
  repository and the function's name, `inc/_db.inc:connectCompany` or
  `app/auth.py:AuthProxy.check_key`. That file must define it (a `def`, `function`, `Sub`,
  method or class of that name); a file that only calls it does not. Name the shared helper,
  not the page that calls it, never a line number or a call with its arguments, and leave
  `fix_site` out when the patch lands in no function (page-level code, a setting).
- **A quoted hop** opens with its citation as a comment of the file's language, then the
  cited lines exactly as `sed -n '118,120p' inc/_profil.inc` prints them (re-indenting and
  dropped blank lines are fine; an elision, a paraphrase or an added comment is not):

  ```asp
  ' inc/_profil.inc:118-120
  Sub SaveProfil(id)
      Set rs = Conn.Execute("UPDATE profil SET nom='" & Request("nom") & "' WHERE id=" & id)
  End Sub
  ```

  A block whose first line is not such a citation (a command and its output, a request) is
  not compared. A refusal names the fix site or the block and the line that parts from the
  file: read the file again, correct the draft, and record it again.

## Fix verification

An unverified fix is worse than shipping no fix at all: this covers any remediation the report sends (a patch at
the fix site, a suggested diff, a hardening step). Weigh a fix by this order; an earlier property outranks every later one, so a clean, smaller patch that still
leaves the boundary open fails. "Minimal" has one meaning here: the least repository-native edit that satisfies the
gates below.

Write the **security invariant** down in a single sentence ("every tenant is limited to its own records"; "the
extracted path stays inside the destination directory"). Take from the code itself — not assumptions — the behaviour legitimate callers rely on, the
public API surface and its error semantics, and prefer the repository's existing validator over a new one.

Work through these gates in sequence. Failing any one means the patch does not ship: rework it or hold it back.

1. **Applicable as written.** Inspect the final diff: it contains only the fix, the quoted code and the fix site
   still match the file exactly, and the most local syntax/import/type check succeeds.
2. **Closes the hole.** Execute the original PoC again with the patch applied. Where execution is impossible,
   re-trace `source → control → sink` through the *patched* source and name the step that now fails and what makes it fail.
   Saying "the fix adds validation" proves nothing; what counts is that `../` is rejected before it can reach
   `open()`, which is the path's only sink.
3. **Review for bypasses.** Read the diff and the finding again without borrowing the reasoning that produced the
   patch. Walk each changed branch back from the callers that invoke it directly, inspect equivalent sinks and
   sibling call sites of the helper, and attempt at least one other input class: alternate encoding, another
   content type, null bytes, a nested or doubled payload, unicode homoglyphs, or a different HTTP verb. A check that
   only stops the payload you tried leaves the boundary open.
4. **Nothing legitimate broke.** Put the legitimate request back through that same boundary and check that the APIs
   and error semantics remain as before, and that the compatibility constraints you noted earlier still hold. If
   the patch breaks legitimate
   functionality, revert it — when it goes, the vulnerability comes back.
5. **Checks in the repository.** First run tests targeted at the changed lines, then tests for the owning package,
   then the formatter, linter and type checker that apply, using the repository's own commands. Where you can,
   confirm the check fails if the security change is removed; a test that passes either way proves nothing.

**A fix is disqualified when:** it blocks your particular payload while leaving the input class open. It sanitizes
in the wrong place — once the value has been used, or inside a helper that sibling callers skip. It depends on the
caller choosing a flag or on an operator changing a setting. It fails open: an error inside the check is swallowed
by a `try`/`except` or reported as allowed. It loosens authentication, authorization, tenant isolation, validation,
sandboxing or logging so that another test passes. It quietly accepts unsafe state, cuts it short or reinterprets
it. Or it folds in refactors unrelated to the fix.

**When to withhold.** If a gate cannot be cleared, state that instead of guessing: describe the remediation in
prose, identify which gate failed and why — an unsuccessful command, a service that would not start, a choice about
the product or public API that only a human can make. Hold the fix back when solving it fully requires an
unresolved compatibility choice, cross-subsystem work you cannot validate, or when the vulnerable path was never
established as real in this checkout; an adjacent weakness must not be patched instead. For each
gate write the command and its result; where you reasoned instead of running it, flag that explicitly as a gap.

## Next steps

- Which branches it affects, verified per branch → `references/patch-diff-version-matrix.md`
- The controls, oracles and probe targets that make the finding stand before the PoC bar → `references/dynamic-verification.md`
- The hypothesis died and the negative is decisive → write it up; see `code-audit-methodology` on negative results
- The same shape appears at other call sites → the sweep above, then `references/patch-diff-version-matrix.md` for the other axis
- A verified finding that might also be true of a running system → `references/source-to-live-routing.md`
- Exploitation detail for the confirmed class → `web-authz`, `web-injection-sqli`, `web-injection-ssti`, `web-xss` and the rest of the `web-*` family
