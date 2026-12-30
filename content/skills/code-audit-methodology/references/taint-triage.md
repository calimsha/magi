
# Code Audit Triage — Turning a Large Result Set into a Shortlist

Scope/ROE and severity caveats: see `code-audit-methodology`.

Nothing here is valid until the model has been through the calibration harness in
`references/model-packaging-calibration.md`.

## Scope

- The result histogram, and reading it before reading any body
- Verifying the vendored/test filter actually removes something
- Partitioning by structure class to rank
- Partitioning the second-order pass by who can write the field
- Cheap pre-filters that kill the dominant noise shape before body-reading
- The false-positive shape catalogue
- Sanitizer-to-slot compatibility, and the defenses that do not fit the slot
- Reviewing a source finding adversarially: the false-positive rules and production viability
- What a zero means, and when it is reportable

## Start with a histogram, not a finding

Produce a per-rule count first, as the triage's first artifact.

```bash
jq -r '.runs[].results[].ruleId' /workspace/recon/<name>.sarif \
  | sort | uniq -c | sort -rn
# Declared rules, including the ones that fired zero times — the zeros matter as much:
jq -r '.runs[].tool.driver.rules[].id' /workspace/recon/<name>.sarif | sort
```

Write it down as a table, with the zero rows included:

| rule | results |
|---|---|
| `py/framework/domain-injection` | 148 |
| `py/framework/markup-xss` | 3 |
| `py/framework/sql-injection` | **0** |
| `py/framework/code-injection` | **0** |
| `py/framework/safe-eval-injection` | **0** |
| `py/framework/path-injection` | **0** |

The zeros are candidate decisive negatives, provided the calibration harness proved those rules can fire.
The one big number is one *class* that needs partitioning, not 148 findings.

## Verify the exclusion filter actually excludes

Check that the exclusion filter matched:

```bash
jq -r '.runs[].results[].locations[].physicalLocation.artifactLocation.uri' \
  /workspace/recon/<name>.sarif \
  | grep -cE 'static/lib/|_vendor/|/vendor/|node_modules/|/tests?/|test_'
```

If that is zero, say so and say *why* (e.g. the model's sources are route decorators and routes only exist
under `controllers/`, so nothing could be in `tests/`).

## Partition before you read

Split one big rule's results by **how much control the attacker actually has**, so the query ranks rather
than you reading bodies.

The general shape: for any sink taking a structured argument, distinguish

- **full-structure control** — the attacker supplies the whole object, and can choose
  its fields, operators, and shape; and
- **value-in-a-literal control** — the developer wrote the structure at the call site
  and the attacker only fills a slot.

The split applies beyond ORMs (a
filter object, query document, policy blob, template context, serialized DSL): "controls a leaf" versus
"controls the tree" is a hardening note versus a finding.

Rank the survivors by two more axes before reading:

- **Declared auth level of the entry point.** Unauthenticated first. If the model
  exposes the auth level (it should — see `references/framework-modeling.md`), this is
  a sort, not an investigation.
- **Path length.** A one-hop path from a route parameter straight into the sink is
  usually real. A fourteen-hop path through five modules is usually the analyser
  finding a way to be technically right.

## Partitioning the second-order pass

The stored-data source set is dominated not by weak attacker control but by data the
*server* wrote. Structure class tells you nothing there. Partition by **who can write the field**:

- **Route-reachable write** — a handler assigns it from request data. The real candidates,
  and the only third worth reading first.
- **Admin-or-privileged write** — writable only by an already-trusted principal. A finding
  in a multi-tenant product (a tenant admin poisoning a field a platform job renders),
  nothing in a single-tenant one. Decide which you have before ranking these.
- **Server-only write** — a timestamp, a computed total, an app-set enum. Not a candidate,
  and the bulk of the set.

Enumerate writers **by field name across the whole tree**, not by reading the read site or
inspecting the model class — the second writer is habitually in another module (an
importer, a migration, a consumer, an admin form):

```bash
rg -n --no-heading "['\"]?note['\"]?\s*[:=]" /workspace/<name> \
  -g '!**/test*/**' -g '!**/vendor/**' -g '!**/node_modules/**'
```

One writer, server-side, is a decisive drop; six writers across four modules is where the
reading budget goes. Record the per-field writer count with the triage artifact.

## Cheap pre-filters, applied before any body is read

Find the dominant noise shape within the first twenty results, express it as a two-or-three-line mechanical
filter, and apply it to everything before reading bodies.

The reliable ones:

- **Is the file even in the branch you care about?** `git ls-tree origin/<branch> -- <path>`
  empty means the result is about a file that does not exist there.
- **Is the enclosing function present in the branch you care about?**
  `git grep -n '<method name>' origin/<branch>` empty means the same thing one level down.
- **Does the flagged construct share a hunk with something that explains it?** A guard
  added in the same commit as the privileged call it guards is not a weakened guard —
  it is a new feature arriving with its own protection.

Write the filter down in the triage note, including what it dropped: a silent truncation reads as full coverage.

## The false-positive shape catalogue

**Name-similarity false positives.** A helper *named* like a security control but doing something else (a
`check_access`-sounding function that only wraps a group lookup); a local variable sharing the guard's name; a
private `_`-prefixed rename that makes a name-based search disagree across branches.

**Docstring and comment matches.** A code block inside a docstring is indistinguishable
from code to a text search, and analyser suppression comments frequently quote the very
pattern being suppressed.

**Sanitized-on-write fields.** A value reaching an HTML sink but sanitized when stored is not XSS: the taint
tracker sees the flow, the sanitization happened in a lifecycle stage the query does not model. A field type
that sanitizes on assignment yields a small, false template-XSS result set.

The mismatch runs both directions: sanitized **on render only** makes the second-order pass the place the real
bug lives (the export job, PDF generator and admin notification template read the raw value), and a model
sourced only from request objects reports the same flow either way. Read the *field definition and the store
path*, not the sink; if the answer is "escaped at render", run the second-order pass.

**Framework-guaranteed shapes.** A value the framework constrains before it arrives (a route converter that
only matches digits, an enum-validated selection field): real and load-bearing, just not where the query looked.

**Test and fixture code.** Filter it and *say* you
filtered it — but do not drop a finding on the directory name alone: a fixture under
`/test`, `/mock` or `/experimental` that is compiled into, or reachable from, the shipped build is
production code. Trace where it is loaded and used before deciding.

**Reachable only from an unreachable caller.** The trace is correct and every hop is
real, but the entry point is dead code, an unregistered module, or behind a feature flag
that is off by default. Check registration, not just definition.

## Sanitizer-to-slot compatibility

A sanitizer is not accepted because it exists on the path; it is accepted because it fits the slot
the input lands in at the sink. Label the slot before calling a flow safe:

| Sink | Slot labels | Defense that fits | Mismatch that leaves it open |
|---|---|---|---|
| SQL | value, `LIKE` pattern, numeric, enum/identifier | bind/placeholder for value, `LIKE` and numeric; allowlist for enum and identifier | concatenation, regex escaping, a bind applied to an identifier |
| Command | single argument, part of a command string | argument array with no shell (`shell=False`; not for a Windows `.bat`/`.cmd`) or per-argument quoting (`shlex.quote`) | string concatenation, character blacklist, `shell=True` |
| File / path | path component, included file | allowlisted path, or canonicalise then check the boundary | concatenation, `../` blacklist, no protocol or prefix check |
| Template | expression | sandboxed context with autoescape and no user data in expressions | concatenation, weak sandbox |
| Deserialize | object | trusted source, or a safe format with an HMAC/signature check | untrusted input into pickle, `unserialize`, native object notation |

Rules that decide the call:

- **A bind protects value, `LIKE` and numeric slots only.** It does not protect an identifier or an
  enum; those need an allowlist. The same distinction runs through commands and paths: array args
  or per-argument quoting for commands, canonicalise-and-bound for paths.
- **A concatenation after the sanitizer voids it on that path.** Note every concatenation or format
  operation involving the tainted value, including those after the defense; treat the sanitizer as
  absent for that path and quote the later line.
- **Encoder and sink context must match; a mismatch is itself the finding.** Escaping for one context
  leaves the others exposed — URL-encoding around a value going into SQL, an HTML encoder applied to a
  URL, ordinary string escaping on an identifier. Label slots the same way across REST, GraphQL and
  background jobs so the mismatch shows on every entry path.
- **A blacklist of `&`, `|` and `;` is not command-injection defense**, and a WAF rule that blocks a
  payload is not proof the code is safe — the WAF is an external control, not a control in the
  audited path. Both belong in the false-positive shape catalogue above when a finding cites them as safety.

## Reviewing a source finding adversarially

Assume every candidate is a false positive until the code says otherwise, and ignore the finder's
prose. The recurring reasons a source finding is false:

- **Hypothetical caller misuse.** A function that behaves safely for its contract is not a finding
  because some future caller could pass it bad arguments; a first-party caller that actually misuses
  it is the candidate.
- **Hygiene and defence-in-depth.** Missing HTTP security headers, hardcoded mock databases and
  local-only test helpers are not findings on their own. Repository infrastructure configuration
  **is** in scope: nginx directives, `trust proxy`, header forwarding, TLS termination and CORS
  policy that make a normally trusted value attacker-controlled are a deployed vulnerability, not an
  operational note.
- **Strict reproducibility, without dismissing automatable races.** A finding needs a direct,
  unambiguous trigger within the code's logic. A timing or race bug whose per-attempt chance is low
  is not dismissed when an attacker can automate and retry it (`references/concurrency-races.md`).
- **Safe-library pedantry.** Standard safe use of a vetted library is not a finding for lacking
  extreme paranoia; if the library call is safe, the finding must name what reaches it unsafely.
- **Do not stretch a working mitigation.** When a mitigation blocks the flaw class it was written
  for, do not invent an adjacent flaw class against it; and do not hallucinate holes in an active
  mitigation (trailing-path validation, safe parser flags) — read it and assert that it works.
- **Resource exhaustion.** Missing recursion, size or cycle limits are a finding only when a
  reachable attacker input reaches the unbounded path with a concrete effect
  (`references/resource-exhaustion.md`).
- **Intrinsically broken code stays valid uncalled.** A security primitive that uses a broken
  algorithm (MD5/SHA-1), hardcodes a secret, or contains a direct injection path in its own logic is
  a candidate even when no internal caller exists, because its callers may be outside the tree;
  an application helper with no caller is still dead code (above).
- **Code coherence.** Every path, symbol and line number must exist in the tree as written; a
  reference that does not check out is dropped, not carried. A finding cites only the exact
  `file:line` of the flawed block itself; a caller that handles the value correctly, a helper or a test is not the site.
- **Padding by design.** An out-of-bounds access in an optimised vector routine that is shown to lie
  entirely inside a documented trailing safety-padding allocation is not a finding.
- **Cite the ingress of attacker-controlled data.** For a data-flow finding, name the `file:line`
  where untrusted data enters or where an untrusted writer populates the field; data that provably
  originates only from the server's own static config or host-plane state is not attacker-controlled.

**Production viability.** Before promoting a candidate, state which of these holds:
`VIABLE` (triggerable in the shipped build), `CONDITIONAL` (only under a named non-default
configuration, flag or optional component), `SAMPLE_OR_TEST` (example, test or fuzz harness), or
`NON_VIABLE` (compiled out, debug-only, or blocked by a non-configurable production control such as
OS permissions or a read-only filesystem). **A missing file is never `NON_VIABLE`** — the code was
not read, not shown dead; leave it unclassified and read it.

**Every parameter at the outbound call.** Audit the call's other arguments, not only the traced
input. A validated tenant, user or account scope parameter which is dropped, substituted, defaulted, or swapped for a wildcard (`~`, `*`, -1, `all`) somewhere between validation and the outbound call is an
authorization-bypass candidate. And a candidate becomes a finding only when all three hold: the
code runs in production, tainted input gets to the sink, and the attacker gains
a capability they lacked. Names and comments saying "by design", "sanitized downstream" or
"internal only" satisfy none of the three — read the code.

## What a zero means

A zero from an **uncalibrated** query is not a result. Report nothing from it; go back to
`references/framework-modeling.md`.

A zero from a **calibrated** query is a real result and worth writing up — but write it
up with its scope attached. "Zero" alone is not a claim anyone can check. What makes it
decisive is the enumeration behind it:

> 1,737 query-construction sites enumerated, 70 using string interpolation, 52
> non-test sites hand-traced to non-attacker-controlled data; the stock
> `py/sql-injection` query corroborates with 0; a 1,545-route sweep found no path from
> any route to an interpolated query.

That names the population, the method, the corroborating independent check, and what would have shown up had
it been dirty.

**Say which source set produced the zero.** A calibrated zero from a *first-order-only* source set is a clean
for "attacker input reaches this sink within one request", not for stored XSS, second-order SQL injection or
any sink whose only caller is a background job. Run the second-order pass and report both numbers, or scope
the negative to first-order flows. A clean row gets an independent review pass like a finding
(`code-audit-methodology`, negative results).

**A zero is not a closure without its control.** A candidate that ends "not exploitable" names the control that
makes it safe, at its location, on every attacker path; a candidate you could not settle is an open proof gap, not
a zero. The closure states, the list of what does not rule a candidate out, and negative controls are in
`references/closure-discipline.md`.

## Recording the triage

One artifact per analyser run, carrying the provenance block from
`references/intake-provenance.md` plus:

- the per-rule histogram, zeros included
- the exclusion filter and how many results it actually removed
- the structure-class partition counts
- the pre-filters applied and what each dropped
- the survivors, one line each, with the disposition: promoted to a hypothesis,
  false positive with the shape named, or deferred with a reason

The survivors go to `references/dynamic-verification.md`. A survivor becomes a finding once
you have traced its path by hand (what a finding cites: `roles/reviewer.md` "Code audit").

## Next steps

- Proving a survivor, and the controls that make the proof stand → `references/dynamic-verification.md`
- The result set is small because the framework is unmodelled → `references/framework-modeling.md`
- The survivor is an authorization bypass and needs its mechanism mapped → `references/authz-mechanism-mapping.md`
- Comparing result sets across branches → `references/patch-diff-version-matrix.md`
