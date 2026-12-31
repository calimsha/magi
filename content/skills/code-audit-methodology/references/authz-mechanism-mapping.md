
# Code Audit Access-Control Mapping — The Enforcement-Point Table

Scope/ROE and severity caveats: see `code-audit-methodology`.

## Scope

- Why authorization findings need a mechanism map before hypotheses
- Building the enforcement-point table: what enforces, and what skips it
- The gate census: authorization idioms against write sinks per entry-point file, by business module
- The external-caller operator/verb inventory
- The privileged-context (`sudo`/`su`/service-account) audit
- Reading the pipeline in order, because ordering is a bypass
- Shared request/context fields across components, and the representation each side checks
- A request that names two handlers: the check asks about one, the other acts
- Candidate discipline and the family sweeps the gate census does not cover
- Turning the map into ranked hypotheses
- The questions asked once the table exists (who a reached handler runs as, whether a finding's precondition is privileged, denylist drift, gates that always pass) → `references/authz-standing-questions.md`

## Why a map first

Injection has a sink; authorization does not (`search`, `read`, `render` and `send_file` are the same calls
whether or not the caller was allowed). The question is "**where is the decision made, and what makes it
not happen**". Read the framework's enforcement pipeline once, write down every decision point, then ask
which of them the entry point crosses. Each candidate bypass is then a claim about a specific table row.

## The table

Read the framework's read/write path from the outside in and record, for each check:
where it is, what it enforces, and **when it is skipped**.

| # | Where (`file:line`) | Enforces | Skipped when |
|---|---|---|---|
| A | the query entry point: `check = not (privileged or bypass_flag)` | object-level ACL + row rules on the queried object | caller is in a privileged context, or passes the bypass flag |
| B | filter compilation, before emitting a field | per-field restriction | the field never reaches compilation (see the ordering note below) |
| C | field rendering, on the way to the backend | per-field restriction | privileged context |
| D | the field-access predicate itself: `if not field.restriction or privileged: return True` | — | **a privileged context disables all field-level restriction** |
| E | relation traversal: passes the bypass flag into the related object's query | ACL on the *related* object | an internal-only operator, or a field flagged to bypass access on traversal |

Rules for building it that matter:

- **Cite `file:line` for every row**; every later finding will quote one.
- **The "skipped when" column is the finding surface.** Rows A–E above contain one bypass class each. Write it
  even where the answer is "never": a check with no bypass makes a neighbouring finding's impact true.
- **Distinguish the object each check protects.** A check on the model you query is not a check on the model
  you traverse *into* (row E).
- **Note whether a check is on read, on write, or both.** A field that cannot be read directly can sometimes
  be inferred through a server-side filter.

## The gate census

`gate_census(repo="<the audited repository>")` counts where the checks are, so the reading
starts where they are missing. It answers one line per entry-point file: the path, the
business module (the one route prefix the file declares, else its directory), that
module's audit surface, the number of authorization idioms and the number of write
sinks. Files that write with no idiom come first, then files with fewer idioms than
writes.

- **What it counts.** The stack's own idioms, the ones the stack's `code-audit-languages` reference
  names under Authorization (a decorator, an attribute, a filter, a guard, a session test), and
  the write sinks: `INSERT`/`UPDATE`/`DELETE`, the ORM's save and delete calls, a file
  written or removed, a session value assigned. It counts text. A check in a comment
  counts, and so does one that always passes ("Gates that always pass" in `references/authz-standing-questions.md`).
- **The project's own checks.** An in-house check function, a session flag or a role
  constant is in no table. Read the shared include, the base controller or the middleware
  first, then record each name:
  `record_map(components=[{"component": "<path>", "facts": ["authz-idiom=<name>"]}])`. Every later census
  counts it. A census that reports no idiom in any file is this case, never an
  application without access control, and it lists no file as writing without one.
- **Reading step.** Call it once for the tree, then with `path="<directory>"` for the
  module you are on. Read every file it lists as writing with no idiom, then those whose
  idiom count is below their write count. For each, find where the check is enforced
  (the file, an include, a filter, the router) and write that row into the table with
  its `file:line`.
- **Control.** A count ranks the reading and settles nothing: a file with an idiom may
  still be open, and a file without one may be guarded upstream. The guarded sibling is
  the negative control, as for any gate.
- **On a `module-<name>` surface.** The brief lists a facet `unauthorised write: <path>`
  for each file the census counted writing with no idiom. Close each one with
  `record_attempt`: `achieved`, the finding drafted, when an unauthorised caller reaches
  the write; `structural`, its note naming the `file:line` of the check that stops it.

## The operator inventory

Once you know where the checks are, enumerate what an **external caller may actually supply**: frameworks
keep an internal set of operators or verbs that the public parser refuses.

```
Accepted from a caller : comparison (= != < > <= >=), set membership, pattern match,
                         hierarchy traversal, sub-query / "matches any related"
Internal only          : the unchecked variants of the traversal and sub-query operators
```

Read the registration site, not the documentation. Two questions decide whether each operator is interesting:
1. **Does it traverse into another object?** Traversal operators carry you past a row rule confined to the
   starting object, and their access-checked and unchecked variants are often one character apart (a
   trailing `!`, a different casing, an internal alias).
2. **Is it evaluated before or after the check?** See ordering, below.

The same inventory exists for non-ORM surfaces: which template directives a
user-supplied template may use, which JSON-patch operations an API accepts, which
comparison operators a rules engine exposes, which fields a mass-assignment binder will
bind. The structured-patch family and its path transforms are enumerated under "Candidate discipline and family sweeps" below.

## The privileged-context audit

Every framework has a way to run as "the system": `sudo()`, `su`, `unscoped`, `withoutAuthorization`, a
service account, an admin client. Each use is a deliberate hole; ask **is the privileged context entered
before or after the caller's input selects what is returned?**

```bash
rg -n '\.sudo\(\)|with_user\(SUPERUSER|unscoped|without_?[Aa]uthorization|admin_client' \
   /workspace/<name> -g '!**/tests/**' | wc -l
```

Narrow the (usually large) count to uses reachable from an unauthenticated or low-privilege entry point
using the inventory from `references/intake-provenance.md`, then read those. The dangerous shape is:

```
privileged_record = fetch(model, id).privileged()     # ← privilege entered here
value = getattr(privileged_record, caller_supplied_field_name)   # ← caller chooses what
```

Privilege taken for one safe thing (serve a published image, render a public page) lets a caller-controlled
selector ride along: the *record* is fetched under privilege while the *field name* comes from the query
string, so an unauthenticated caller reads arbitrary fields off records never meant to be public.

Also check the inverse: an override that grants privilege **unconditionally** where the
base implementation grants it conditionally. Enumerate every override of the hook, not
just the one you found:

```bash
rg -n 'def _can_return_content|def <the hook>' /workspace/<name>
```

One base definition and ten overrides is eleven policies; the widest one matters.

## Ordering is a bypass

Enforcement pipelines run in phases, and a check in a late phase does not protect
something consumed in an early one. Write the phase order into the map:

```
external input → parse/construct → BASIC optimisation → DYNAMIC_VALUES → FULL → to_sql → field check
```

If a traversal operator is expanded at FULL but the field check happens at `to_sql`, anything resolved
*before* `to_sql` was never field-checked.

The same shape appears outside ORMs: a WAF that normalizes after routing, a template engine resolving
includes before its sandbox, authorization middleware running after a cache lookup.

## Shared fields across components

When one component makes a security decision and another reads the same value differently, they
usually meet over a shared request or context field. Build that graph before judging either side:

1. Name each shared field and every writer and reader of it — middleware, proxy, framework hook,
   plugin, worker.
2. Sort each reader and writer into lifecycle order: parse first, then route, authenticate, rewrite,
   authorize, dispatch, and render.
3. Flag fields whose semantic type transforms on the way (URL/path, MIME type/handler, alias/package
   name, external/internal route), noting where the change occurs.
4. Follow separately each flow — normal, retry, error, subrequest, internal redirect; re-entry
   through one of them often bypasses the check the ordinary path executed.
5. Compare the representation the security check inspected with the representation the final sink
   consumes. Each difference is a hypothesis about which side the attacker shaped
   (`references/crypto-oauth-saml-signed-values.md`, the validated-vs-consumed check).

## A second selector names another handler

**Assumption:** the page or route the framework resolved is the code that acts, so the check asks for that page's
rights. A second value in the same request (a service, action, component or event parameter) can name a handler of
another page, which runs behind the page that was checked.

**Signal:** a dispatch parameter beside the path or page name: Tapestry's `service`, whose value holds page names
between slashes, or any `action=`, `method=`, `event=` the framework itself reads. In source: a check that reads the
rights of the active page only (`event.getPage()`, `this.getPageAccessRights()`), or returns early for a public or an
error page before it asks for a login.

**Reading step.** List every value of a request that chooses code, who reads each, and which of them the check reads. A
value that the dispatcher reads and the check does not is a row, and so is each early return.

**Test,** where the spine puts the proof. Choose a protected action whose effect you can read back and undo, on an object
or setting of your own; on a live target it is a `state-change` gate, registered with `record_cleanup` first.

1. As the administrator, capture the action's request, and note the state it changes.
2. Control: the same request with no session. It is refused, and the state stands.
3. The same request with no session, its page or path set to a public page, the selector still naming the protected
   handler, with any token that page hands to an anonymous visitor.
4. As the administrator, read the state.

**Proof:** the state changed by step 3 and not by step 2. The answer to step 3 is no oracle: it may be the public page,
with nothing in it of the handler that ran.

**Not it:**
- The public page with a `200`, or the protected page's name echoed in it, with the state unchanged.
- No effect because the action had nothing to do (an "add" of a key that exists): look at the state before, and repeat
  with one the action must change, before you write a negative.
- A handler that is reached and refuses by a check of its own; a stale token or an expired session, which refuses
  everyone; a selector that picks a fragment of the page that was checked.

**After a fix:** the check has to ask about every name the value holds. Try each other row of the reading step, since a
patch for one selector leaves the next: `references/patch-diff-version-matrix.md`.

**Siblings:** a filter that compares the path as text and a router that drops `;x` first, or a header that replaces the
path: `skill_ref('web-authz', 'access-control')` § Authorization enforced only in a framework or proxy layer.

## Candidate discipline and family sweeps

- **A single root cause does not collapse the candidate list during reading.** Six call sites to one
  shared helper make six candidates; whenever an instance is reachable, give it a separate source,
  its own nearest control, and a line of its own so the reader can repair each independently.
  Grouping by fix site happens later in the report (`references/poc-bar-sweep-recording.md`, "The
  cross-caller sweep"). A shared route is likewise not a shared bug: differing sinks, broken controls
  or impacts on one endpoint each deserve their own candidate.
- **Show the shared helper and its wrapper side by side.** Reachability is established by the
  wrapper, while the repair belongs in the helper. Every location gets a label: entry point, root
  control, sink, or concrete implementation.
- **A safe sibling clears itself only.** A guarded call beside a vulnerable one proves the author
  knew the idiom, not that the vulnerable one is safe.
- **Duplicated controls are separate candidates.** The same resolver, allowlist, class filter or
  guard copied into core, server, client, plugin and import packages is one candidate per copy:
  fixing one leaves the rest live. The same goes for a concrete strategy, handler or converter
  subclass: read its specialized helper, not only the top-level `handle`/`apply`/`perform`
  override. Branches handling type resolution, default values, copy/move, fallback, wildcards and
  append can each narrow or bypass what the shared validator enforces.

When one instance is found, sweep the family before closing the row. Each item below is a place the
gate census does not count:

| Family | What stays candidate-visible |
|---|---|
| Archive extraction and import/restore | For each operation, examine the member name, how it is joined to the destination, the containment check, and the call that writes. Once the write has occurred, neither a later copy phase nor a manifest or UUID gate repairs it; replacing configuration, another tenant's directory or a shared import subtree still counts as file impact (`references/upload-pipelines.md`). |
| Outbound requests | Enumerate every destination subject to attacker control across URL importers, preview fetchers, webhook clients, download helpers and redirect-following clients, and pair each with the gate that allows, denies or redirects it. Fetching being the feature's purpose is no reason to omit it, nor is an operator-set or default-empty filter, nor a restriction that applies only before the request. |
| Command and action runners | Cover each execution mode and every argument type an attacker controls; count as distinct controls the type map, the denylist of unsafe types, template substitution, shell wrapping, any direct-exec branch and argument intake from the API. A frontend widget controls nothing. |
| Query syntax and selectors (SQL, NoSQL, LDAP, XPath) | Suppress none of these merely because the endpoint is public-facing already, because the statement inserts rather than reads, or because some business check downstream appears to cap the effect; keep that downstream check as counterevidence. |
| Structured patch/edit APIs | Each operation the request chooses — deletion, insertion, replacement, relocation, copying, testing — plus transforms of paths by operation, handling of array appends and wildcard selection that reach a shared evaluator or binder. |
| Authentication state machines | Any line reusing or installing a token, credential, principal, issuer or protocol state once a transition has happened (from pre-auth to authenticated, a TLS upgrade, a redirect, consuming an assertion, an IdP hand-off); if it lacks rebind or reauthentication, the wrong identity becomes authenticated (`references/session-csrf-review.md`). |
| SSO, SAML and federation | Treat validators of responses and assertions apart from generic claims authorizers; include assertion selection, indexing into lists, DOM access, cloning, signed-object lookup, checks that cover subject confirmation, issuer, ACS URL, destination, audience and recipient, plus the validated-vs-consumed check (`references/crypto-oauth-saml-signed-values.md`). |
| Realms and authenticators | Kerberos, LDAP, PAM, OAuth/OIDC, SAML and custom realms, including credentials installed and bind/rebind during TLS-upgraded or multi-step binds. |
| Self-service update routes | Check the guard comparing the submitted object against the stored one; if security-sensitive scalar fields and collection aliases go unchecked, an account holder can alter their own identity, group memberships, roles, tenancy or recovery properties. |
| Protocol utility code | `Version`, `versionCompare`, `Capability`, `Feature` and negotiation comparators — protocol-heavy trees with quiet REST routes still hide downgrade and confusion defects in these comparators. |
| Public webhook, status and callback endpoints | List them in their own right, apart from any credential bug nearby, wherever they can read protected objects, launch jobs or change protected state. |

**Stored values from beyond the repo.** Values a framework or library stores for a client, tenant,
application, IdP, exception or imported configuration become attacker-controlled once later rendered,
parsed, evaluated or consulted in an authorization decision, provided a plausible runtime path exists
from some boundary; the writer being outside this repository is not a suppression. Suppress only
with evidence that normal deployments treat the value as trusted. A deprecated, opt-in or
"dangerous" API is a precondition to record, not a reason to drop a shipped candidate.

## From map to hypotheses

Each hypothesis should name a row and a mechanism, not an intuition:

- "Row D says a privileged context disables field-level restriction; `<route>` enters one
  at `<file:line>` and takes the field name from the caller — so restricted fields are
  readable unauthenticated."
- "Row E says the access-checked traversal operator is the safe one, but the parser also
  accepts `<operator>`, which is expanded in a later phase and does not carry the check —
  so a row rule confined to the caller's own records is escapable by traversing."

Rank them by the auth level of the reachable entry point, then take each to
`references/dynamic-verification.md`. Expect several to die; "structurally excluded by four independent
invariants" is a decisive negative, worth writing up as one.

## Recording it

The mechanism map is a recon artifact in `recon/` with the provenance block on top, reused by every later
hypothesis on that surface; put its path in the component's notes:

```
record_map(components=[{"component": "<path>", "note": "ORM access-control mechanism map: recon/<name>-mechanism-map.md"}])
```

## Next steps

- Proving or killing a hypothesis, with the negative control that makes it stand → `references/dynamic-verification.md`
- Modelling the traversal/filter sink so the analyser finds more of them → `references/framework-modeling.md`
- Which branches the mechanism differs on → `references/patch-diff-version-matrix.md`
- Who a reached handler runs as, whether a precondition is really privileged, denylist drift, gates that always pass → `references/authz-standing-questions.md`
- Exploiting a confirmed authorization bypass → `web-authz`, and `web-api` for BOLA/BFLA shapes
