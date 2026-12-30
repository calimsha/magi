
# Code Audit Dynamic Verification — Standing It Up, Controls, Oracles, Probe Targets

Scope/ROE and severity caveats: see `code-audit-methodology`.

The reference for a **local instance**, when one is used; where a proof is taken is the spine's
boundary ("Blast radius and where the proof is taken"). Seed the local instance with throwaway data.

## Scope

- Standing the application up, per branch
- The negative control
- The positive control
- Oracle selection — how the wrong question manufactures a false negative
- Probe-target selection — how the wrong subject manufactures a false negative
- Isolation testing is not verification
- Once a finding survives its controls: the cross-caller sweep, the PoC bar and recording → `references/poc-bar-sweep-recording.md`

## Stand it up, per branch

Use the project's own supported path — its docker-compose, its dev-server command, its
install docs.

Give every in-scope branch its own instance, on its own port, from the worktree and build
environment set up in `references/intake-provenance.md`; the affected-version matrix needs them all.

Seed deterministic, throwaway data with known ids and known values — a record you
control that should be invisible to an unauthenticated caller is the cleanest possible
oracle. Record which id is which (which seeded record is the deliberately-public one).

## The negative control

The claim in a finding is never "I got data". It is "I got data **that this caller
should not have been able to get**":

> Issue the same read via the ordinary, access-checked API as the same account. If it
> returns the data, the "bypass" returned nothing the caller was not already entitled
> to — discard it.

Apply it to every claim, including the obvious ones: one without is unfinished.

The general form, beyond ORMs: if you think you have an authorization bypass, ask the
same question through the front door. If you think you have an information leak, check
whether the information is already public. If you think you have an injection, check
whether the same input reaches the same place through a path that is supposed to accept
it.

## The positive control

Run alongside the negative control, and it answers a different question: **is my probe
even working?** A probe that returns nothing because the endpoint moved, the session
expired, or a typo'd parameter name silently defaulted looks exactly like a probe that
returns nothing because the vulnerability is not there.

So for every negative result, prove the instrument by making it produce a positive on a
case you *know* is exploitable — a record you deliberately made public, a field you know
is unrestricted, an input you know is unfiltered. "The probe returned nothing, and the
same probe returns data on the known-good case" is a result. "The probe returned
nothing" is not.

## Oracle selection: the wrong question manufactures a false negative

Example: to test whether a restricted field is readable, you first check whether it *exists* using
the framework's field-introspection API, which **filters out group-restricted fields for a caller
lacking the group**. "Absent" there meant "restricted", the very thing under test.

**Do not use a discovery API as an existence oracle.**
Attempt the real operation and discriminate on the *error class*:

- an authorization error → the thing exists and you were refused. That is a signal.
- a "no such field/route/object" error → it genuinely is not there.
- success → it exists and you were allowed.

Any oracle that collapses "refused" and "absent" into one
answer will lie to you in the direction of a clean.

Check every oracle for this shape before trusting a negative: does the API I am asking
apply the very policy I am testing? Auto-complete endpoints, schema introspection,
search suggestions, error-message differences and listing endpoints all commonly do.

## Probe-target selection: the wrong subject manufactures a false negative

You choose *which record* to probe by a criterion that correlates
with the code path you are trying to avoid.

Concretely: you pick target ids by "the API returned this one and I can fetch it". But
that selection method only ever surfaces records reachable through the **authenticated,
non-privileged** path — which is precisely the path that is correctly enforced. You
probe it, get BLOCKED, and report the field as protected. Meanwhile a different record,
reachable through the **public, privileged** path, leaks the same field.

Two rules:

- **Probe the unauthenticated door from a cookie-less session.** Not "log out" — a fresh
  client with no session at all, so no middleware upgrades you back.
- **Choose probe targets by which code path they exercise**, not by which ones you can
  already see. Enumerate the conditions that select the privileged path (published,
  shared, tokenised, flagged) and construct one record per condition.

## Isolation testing is not verification

Testing a gadget in a small standalone script, with the framework's imports stubbed,
proves what your stub does. It does not prove what the application does.

A sandbox-escape finding can pass a static trace plus an isolated repro and still die inside the
real application, because the framework replaces the abused method **process-wide**, in a
monkeypatch applied at import.

So: run the PoC in the application, through the application's own entry point, in the
process the application actually starts. If your repro imports the module directly, it
is a lead, not a proof. And when something is defended by a mechanism this
non-local, that is itself worth reporting — as a defence-in-depth success, in the
negative-results section.

## Next steps

- Which branches it affects, verified per branch → `references/patch-diff-version-matrix.md`
- The hypothesis died and the negative is decisive → write it up; see `code-audit-methodology` on negative results
- The same shape appears at other call sites → the cross-caller sweep in `references/poc-bar-sweep-recording.md`, then `references/patch-diff-version-matrix.md` for the other axis
- A finding that survived its controls and needs the PoC standard, its fix-site citation and its record → `references/poc-bar-sweep-recording.md`
- The mechanism the PoC bypasses needs describing precisely → `references/authz-mechanism-mapping.md`
- Proof recipes with their controls for a token verifier, a CSRF exemption, an upload stage, a verbose error, a race or a resource bound → `references/crypto-token-validation.md`, `references/crypto-oauth-saml-signed-values.md`, `references/crypto-symmetric-tls.md`, `references/session-csrf-review.md`, `references/upload-pipelines.md`, `references/error-handling-logging.md`, `references/resource-exhaustion.md`, `references/concurrency-races.md`
- A verified finding that might also be true of a running system, or a runtime that cannot be stood up here (classic ASP, an iOS app) → `references/source-to-live-routing.md`, `skill_ref('code-audit-languages', 'mobile-native-source')`
- Exploitation detail for the confirmed class → `web-authz`, `web-injection-sqli`, `web-injection-ssti`, `web-xss` and the rest of the `web-*` family
