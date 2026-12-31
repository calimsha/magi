
# Code Audit Patch Diff & Version Matrix — n-days, Silent Fixes, and Which Branches Are Affected

Scope/ROE and severity caveats: see `code-audit-methodology`.

Diffing is local. An unverified affected-version matrix is a defect in the finding.

## Scope

- Reading a security-relevant diff, and finding the ones that were not announced
- Master-as-oracle: using the development branch to find what release branches lack
- Why counting guard calls fails, and diffing guard bodies works
- The noise shape that dominates cross-branch comparison, and its pre-filter
- Building the affected-version matrix, verified per branch at runtime
- From one fix to its variants and to an incomplete fix
- Differential comparison: two branches, two parsers, two dependency versions
- Reviewing a candidate patch

## Two directions of travel

**Forward (n-day).** A fix exists; you want the bug it fixed, and the versions still
carrying it. The fix commit is the specification.

**Backward (silent patch / master-as-oracle).** The development branch has a check the release branches lack:
either an unannounced security fix or, far more often, a new feature arriving with its own guard.

## Finding the interesting commits

```bash
cd /workspace/<name>
git log --oneline origin/<old>..origin/<new> -- <path/of/interest>
# Commits that touch an enforcement primitive at all:
git log -p --all -S'check_access' --pickaxe-regex -- '*.py' | head -200
# Security-shaped subjects, though a silent fix is precisely one that isn't worded this way:
git log --oneline --grep='(security|CVE|unauth|bypass|disclosure|injection|escalat)' -iE
```

Read the fix, not the message: you want the *precondition that made the old code wrong*, which is your PoC's
setup.

## Master-as-oracle, and how it goes wrong

Enumerate the access-control guards on the development branch and on a release branch and investigate what
differs. Do not **count** guard calls per file or method.

A weakened guard has the *same call count* as a strong one. Compare:

```python
if 'name' in filename_field or record._has_field_access(field, 'read'):   # weakened
if record.has_field_access(field, 'read'):                               # strong
```

**Diff the guard bodies, not the guard counts.** Extract the enclosing method from both
branches and compare them textually:

```bash
# For each candidate site: pull the same method from both branches and diff it.
bash -c 'git show "origin/${1}:${2}" > /workspace/tmp/a.txt' _ "$OLD" "$FILE"
bash -c 'git show "origin/${1}:${2}" > /workspace/tmp/b.txt' _ "$NEW" "$FILE"
diff -u /workspace/tmp/a.txt /workspace/tmp/b.txt | grep -nE '^[-+].*(access|permission|auth|check|allow|sudo|su\b)'
```

A disjunction added to a condition, an `and` relaxed to an `or`, a check moved inside a
branch that does not always run, a check applied to the wrong object — these are the
findings.

False-positive sources: a `_`-prefix rename of the guard, a local variable sharing the guard's name, a
docstring code block quoting the guard, and a helper merely *named* like a check that only wraps a
group lookup. See the catalogue in `references/taint-triage.md`.

## Patch guards to bug classes

The added guard is the most direct statement of what the old code got wrong. Read it against the
advisory text and the surrounding input path; a mismatch means you are in the wrong function or hunk.

| Added or tightened check in the patch | Bug class the old code had |
|---|---|
| Overflow guard (`if (a + b < a)`, checked-add, `Integer.addExact`, length arithmetic checked before allocation) | integer overflow |
| Lock, mutex, transaction/row lock (`SELECT ... FOR UPDATE`, unique constraint), serialisation around shared state | race condition (TOCTOU, double free) |
| Bounds check before a copy or index (`idx < len`, `len <= buf_size`, `size` read against allocation) | memory corruption (read/write out of bounds) |
| Zeroing or initialisation of a struct/buffer (`memset`, `RtlZeroMemory`, `calloc` replacing bare allocation) | uninitialised memory / information leak |
| Reference-count decrement/check, `free` moved or pointer NULLed after release | use-after-free / reference-count bug |
| User-pointer or copy check (`ProbeForRead`/`ProbeForWrite`, `access_ok`, `copy_from_user` length checked) | unvalidated user-mode pointer |
| Permission, ACL or capability check (`SeAccessCheck`, role, ownership or tenant predicate) | missing permission check |
| IOCTL code, route, command or parser case tightened or removed | fewer exposed paths — still study the route the older build served |

Two cautions when the guard is the only thing you see. **The patch may shrink the attack surface
rather than fix the original flaw**: the earlier bug may still be reachable by another path, so
use the fix as a starting point, then sweep for variants. **A mitigation is not a fix**: CFG/XFG dispatch
guards, stack cookies and compiler hardening are instrumentation, not a root-cause change; the
vulnerable operation remains. When diffing binaries, keep both builds on one toolchain —
compiler-version churn is noise.

## The dominant noise shape, and its pre-filter

Across a cross-branch comparison, expect most candidates to resolve to one
shape: **the development branch adds a new feature together with its own guard.** The
release branch has neither the privileged path nor the guard — and is frequently the
*more* restrictive branch, because it never grew the capability at all.

The inversion: master adds a `.sudo()` call *and* a compensating
access check, while the release branch's ordinary non-privileged query path already
enforces both model ACL and record rules. Master is the weaker branch there. "Master
has a guard the release lacks" is not, on its own, evidence of anything.

A three-line pre-filter discards most of it before any body is read:

- **(a)** `git ls-tree origin/<release> -- <path>` is empty → the file is new; there is
  no missing guard, there is no code.
- **(b)** `git grep -n '<enclosing method>' origin/<release>` is empty → the method is
  new; same conclusion one level down.
- **(c)** the guard shares a hunk with an added `.sudo()` / privilege escalation → the
  guard is compensating for the capability introduced alongside it.

Apply it first, record what it dropped, and only then read bodies.

## The affected-version matrix

The deliverable. One row per in-scope branch (the rules of engagement or a standing order name them; a scope of one audited
commit is a one-row matrix, its cell the PoC run where the spine puts it), and **each cell
verified at runtime on that branch** — not inferred from reading the diff. The diff work
above applies when more than one branch is in scope.

| Branch | Affected | Evidence |
|---|---|---|
| 2.4 | No | `git show origin/2.4:<file>` fetches without privilege; runtime probe on the 2.4 instance returns 404 |
| 2.5 | No | same shape as 2.4; runtime probe returns 404 |
| 3.0 | **Yes** | `origin/3.0` fetches under privilege; runtime probe leaks the restricted field |
| 3.1 | **Yes** | refactored into a new hook by `<sha>`; runtime probe leaks |
| main | **Yes** | runtime probe leaks |

Two traps that both produce a wrong matrix from correct reading:

- **A method-local rebind is not the code path.** A privileged call inside a helper never on the route you
  care about looks identical in a grep. Trace the actual call chain from the entry point on *that* branch.
- **Reading is not verifying.**

Stand up an instance per branch (`references/intake-provenance.md` and
`references/dynamic-verification.md`), run the same PoC with the same controls against
each, and fill the cells from what happened rather than from what the diff implied.

## Prior art, before you write it up

```bash
git log --all --oneline -- <path> | head -30      # was it already fixed, quietly?
git log --all -S'<the guard you think is missing>' --oneline
```

Plus the project's advisories and CVE list for the component. Three outcomes: it is a
known CVE (report as an n-day exposure of unpatched branches, not as a new bug); it was
silently fixed on a branch you did not check (adjust the matrix, and the silent fix is
itself worth mentioning); or there is nothing, which is what makes it a finding.

## Variant analysis: from one fix to its siblings

A fix names the precondition that was missing. After reading the diff, work it forward:

1. **State the invariant the fix restores** in one sentence ("the path is resolved and contained before it is
   opened"; "the signature covers the element the application reads").
2. **Derive the pattern**: the sink or primitive, the guard that was added, and the shapes that defeat an
   identical-looking guard (another encoding, case, normalization order, a second parameter, a second code
   path, a different caller).
3. **Sweep the tree** for the sink *without* the guard: an `rg` over the sink, then a semgrep rule written from
   the diff (`pattern` the sink, `pattern-not` the guarded form), run over sibling components and repositories
   in scope.
4. **Calibrate on the pair.** The pre-fix file is the known positive and the post-fix file the negative:

   ```bash
   git show "$FIX^:$FILE" > /workspace/tmp/pre.ext;  git show "$FIX:$FILE" > /workspace/tmp/post.ext
   semgrep --config /workspace/tmp/variant.yml /workspace/tmp/pre.ext /workspace/tmp/post.ext   # hit on pre, none on post
   ```

   A rule that fails the pair is wrong before it reaches the tree (`references/model-packaging-calibration.md`, the
   calibration harness).
5. **Look for the incomplete-fix shapes**: the fix applied to one caller but not its siblings (the cross-caller
   sweep in `references/poc-bar-sweep-recording.md`); a blocklist extended where an allowlist was needed; the fix
   in one layer (a gateway, one framework adapter, the client) and not the other; the reported encoding fixed
   and its variants not; the check running **before** the normalization or decoding it depends on; the fix on
   the development branch and not backported (the matrix above); a fix that changed the error text and made a
   new oracle; the check extended to one selector of the request and not the next
   (`references/authz-mechanism-mapping.md` § A second selector names another handler).
6. **Record each variant** with its caller-side evidence. One root cause with N entry points is one finding;
   N different guards is a different finding (`references/dynamic-verification.md`).

Do not close a row at "the first fixed version".

## Differential comparison

Compare two things that should agree on the same input and examine every disagreement.

- **Two branches or versions.** The matrix above: the same PoC, the same controls, each cell from what happened.
- **Two components that parse the same bytes**: a verifier and the code that later reads the data; a proxy
  and the application; a validator and the store. When they disagree, the downstream consumer trusts the one
  the attacker shaped. A signature checked through one XML parser and the assertion read through another is
  this shape (ruby-saml CVE-2025-25291/25292, GHSA-4vc4-m8qh-g8jm, GHSA-754f-8gm6-c4r2). Procedure: locate both parse sites;
  wrap each as `bytes -> verdict/fields`; run the project's fixtures plus boundary mutations (duplicate keys or
  attributes, comments inside tokens, namespaces, alternate encodings, case, trailing whitespace, NUL, overlong
  forms) through both; list the disagreements. Each is a hypothesis about what the consumer then trusts; settle
  it with the control, where the spine puts the proof. For native parsers, the same harness as differential fuzzing
  (`skill_ref('code-audit-languages', 'lang-c-cpp')`).
- **Two versions of a dependency.** Vendored copies: `git diff <tagA> <tagB> -- <vendored path>`. Lockfile
  movement: `git diff -U0 <old> <new> -- package-lock.json composer.lock Gemfile.lock go.sum | rg '^[+-].*(version|resolved|"name")'`.
  `npm diff --diff=<pkg>@<a> --diff=<pkg>@<b>` compares published tarballs when the pod can reach the
  registry (often it cannot: ask the operator or diff the vendored tree). The question is whether a changed
  dependency version moves a sink, a default or a guard the first-party code relies on.

Output: a table of disagreements, each with the minimal input, which side the specification supports, and what
the downstream consumer does with each answer.

## Reviewing a candidate patch

Applied to the vendor's fix, a fix you propose, or a fix you are told is in: the review is a set of
checkable questions, answered against the **patched** tree.

- Does it restore the invariant at the place that owns it, or suppress the symptom at one caller? Rerun the
  cross-caller sweep against the patched tree.
- Does it fail closed, and does its failure leak (a new error string, a new timing difference)?
- Edge inputs: empty, maximum, repeated, Unicode and case variants, an encoding applied twice.
- A new check-then-act window (`references/concurrency-races.md`).
- A test that fails before the fix and passes after: the pre-fix file as the positive control.
- Backport equivalence: apply the same change to each branch in the matrix and rerun the matrix PoC there.

The deliverable is an accept or change-request note carrying the variant inputs that **still** pass.

## Next steps

- Standing up the per-branch instances → `references/intake-provenance.md`
- Running the PoC on each branch with its controls → `references/dynamic-verification.md`
- The candidate set is noisy and needs filtering → `references/taint-triage.md`
- Modelling the guard so the analyser finds its siblings → `references/framework-modeling.md`
- The advisories and CVE list for a pinned component version (the outcome above) → the handler's `cve` helper (`skill="cve-research"`) with the exact version; other roles hand it back
- A fixed advisory chain on a framework you can read → `references/next-rsc-advisory-triage.md` (a worked incomplete-fix chain)
- Fuzzing parsers and differential fuzzing → `skill_ref('code-audit-languages', 'lang-c-cpp')`
