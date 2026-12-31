
# Code Audit Access-Control Standing Questions — Principal, Privileged Preconditions, Denylist Drift, Gates That Always Pass

Scope/ROE and severity caveats: see `code-audit-methodology`.

Asked of a finding once the enforcement-point table of `references/authz-mechanism-mapping.md` exists.

## Scope

- Who a reached handler runs as
- Whether a finding's precondition is really privileged
- Denylists that differ between two routes to one primitive
- Gates that always pass

## What principal serves this endpoint

Who the handler runs as once reached. Add a *principal* column to the entry-point inventory
(`references/intake-provenance.md`): the identity each handler's code executes under (the caller, a service
account, the database owner, a privileged system user), read from where it is registered or dispatched, not
from its name. An endpoint declared `public` with a privileged principal is the shape to chase.

- **Reading step.** Per row, find where the request is handed to the code that acts
  (the dispatcher, the connection or session the handler uses, the user the process or
  procedure switches to) and write that identity beside the declared auth.
- **Control.** Call the endpoint unauthenticated and as a low-privilege caller, where the
  spine puts the proof, and read which identity the effect carries (the owner column, the audit
  record, the file's uid); the same call under a legitimate caller is the negative control.

## Is this precondition really privileged

A finding's precondition (a flag, feature switch, role, setting) is a barrier only if the attacker cannot
set it; "requires X enabled" is a claim about who can enable X.

- **Reading step.** Trace the precondition to every writer of it: the admin UI, the API,
  the config file, an import, a default, a migration, a second path that stores the same
  value under another name. For each writer, record the entry point that reaches it and
  its declared auth (the operator inventory in `references/authz-mechanism-mapping.md`). Include every *admission path to the setter*
  — the checks in front of it and the routes that skip them.
- **Control.** Set the precondition through the weakest writer you found, as the weakest
  caller that reaches it, where the spine puts the proof; then run the finding's trigger. The
  precondition holds for that caller, or the writer's own check stops it — either is a
  result to record.

## Denylist drift

Two admission paths to one primitive (two routes to the same write, two parsers feeding one sink, an old
and a new API) are rarely guarded by the same list; where one filters by denylist, the other's list is the gap.

- **Reading step.** Name the primitive (a setting write, a command, a file operation).
  List every path that reaches it. Put each path's admission rule side by side — the
  denied names, their case and canonical form, the order of the check against the
  normalisation — and mark every value one path refuses and another accepts.
- **Control.** Send each marked value through the refusing and the accepting path, where the
  spine puts the proof: the refusing path's refusal is the negative control; the accepting
  path's effect is the finding.

## Gates that always pass

A check can exist, be called everywhere, and decide nothing. Write each into the table's "skipped when"
column as "never enforces":

- a stub: the check function's body is `return true` (or `Check = True`), or only logs;
- a condition replaced by a constant: `If True Then`, `if (1 == 1)`, `if (!false)`;
- a check commented out while the guarded block stays, so the block now runs for everyone;
- a placeholder right identifier: the call names a right that nothing ever defines, grants
  or tests, so it never fails (or always fails open on lookup of an unknown name);
- a minimum nobody sets: `score >= minimum` with `minimum` still zero, so the score that means revoked passes too. In
  a contract: `skill_ref('web3-methodology', 'evm-access-upgrade')` § A trust score compared with a minimum nobody set.

- **Reading step.** Read the idiom's definition before counting its call sites: a call
  count proves the check is invoked, not that it refuses. Then compare a guarded sibling page
  (same feature, same verb) with the unguarded or stub-guarded one and diff them: the lines
  one has and the other lacks are the gate.
- **Control.** The guarded sibling is the negative control: call it as the caller the gate
  should refuse and record the refusal, then call the stub-guarded page as the same caller and
  record the effect. A gate that "always passes" is proved by that pair, not by reading it.
- **Counting.** The defective definition (or the missing line) is one root cause; the call
  sites that rely on it are its entry points. Record one finding, never one per site: list the
  sites in its draft, or give each site a draft naming the same fix site, which files it as an
  entry point. Re-check each site's own extra conditions before listing it.

## Next steps

- The enforcement-point table, the gate census and the operator inventory these questions read from → `references/authz-mechanism-mapping.md`
- Proving or killing a finding, with the negative control that makes it stand → `references/dynamic-verification.md`
- Exploiting a confirmed authorization bypass → `web-authz`, and `web-api` for BOLA/BFLA shapes
