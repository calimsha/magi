# Impact-First Prioritisation

Scope: ordering what to test by what the program pays for. The program's text comes first
(`references/program-scope.md`); the technique for a class is its own `web-*` skill.

## Four inputs

1. **The impact class the surface can reach**: another tenant's data, account takeover, code execution, money
   or value, a secret that works, reach into internal services.
2. **The attacker position it needs**: an anonymous request, any registered user, a given role, an
   administrator, or a victim who must act. Each step along that list lowers the payout.
3. **The asset tier** (`references/program-scope.md`): the same flaw pays more on a critical asset, and a
   severity cap clips it.
4. **The cost to prove**: a proof in minutes on a test account beats a hypothesis that needs a week of setup.

Hunt first what scores high on the first three and low on the fourth. A hunt whose best case is a class the
program excludes (`references/ineligible-classes.md`) goes last, unless it is a link of a chain.

## What a surface tends to carry

| Surface | Highest impact it usually carries | Skill |
|---|---|---|
| Multi-tenant API with object identifiers | Another tenant's data read or written (BOLA, IDOR) | `web-api`, `web-authz` |
| Login, registration, reset, SSO and OAuth flows | Account takeover | `web-auth`, `web-session`, `web-authz` |
| File upload, import by URL, webhooks, document and image processors | Code execution; SSRF into internal services and cloud metadata | `web-business-logic`, `web-injection-ssrf` |
| Payment, credit, coupon and quota flows | Money or value | `web-business-logic` |
| Admin and internal panels, role management | Privilege escalation | `web-authz` |
| Search, filter and report parameters that reach a database | Data read or written (SQL injection) | `web-injection-sqli` |
| Fields rendered to other users (profile, comment, ticket, support console) | Stored XSS on an authenticated origin: actions as the victim | `web-xss`, `web-client-side` |
| Old API versions, forgotten hosts and debug endpoints under a covered wildcard | Missing authorization, weaker controls | `web-recon`, `web-api`, `web-config` |

## Chains

A class the program does not pay alone is often the missing link of one it does: self-XSS with a login CSRF; an
open redirect that leaks an OAuth code; an SSRF that reaches the metadata service; a permissive CORS policy over
an authenticated data endpoint; a subdomain open to takeover inside a cookie's or an OAuth client's trust.
Record each link when you meet it (`record_chainlink`); the planner chains over the ledger. A demonstrated chain
is reported as the finding it ends in (`references/ineligible-classes.md`).

## The proof

- Two test accounts, attacker and victim, and data you planted: the proof is the attacker reading or changing
  the victim's planted object, never a real user's.
- One record, one request chain, one canary value: stop when the impact is shown; never read the table or loop an
  enumeration.
- The evidence is the artifact behind the claim, in `evidence/`: the request and response pair, the result on
  screen, the canary read back. A secret it contains stays a reference.
- A state-changing step is a `state-change` gate and a destructive one a `destructive` gate
  (`rules/core.md` §2): design the proof to need neither where it can, a planted object over a real one, a read
  over a delete.
- A credential or token the proof recovers is evidence of exposure; using it is a `cred-use` gate.

## Depth versus breadth

- The first confirmed high-impact finding gets a complete minimal reproduction before anything else is hunted.
- Further instances of the same root cause extend that draft's affected list; they are not new drafts
  (`references/duplicate-avoidance.md`).
- A class tried several materially different ways with nothing is a dead end with its invariant, not an
  invitation to another variant (`rules/core.md` §9).

## Next steps

- The class's technique → its `web-*` skill, through the index in `web-methodology`
- A finding confirmed → write the draft as `bugbounty-methodology` describes, then the reviewer takes it
- The finding resembles a known issue → `references/duplicate-avoidance.md`
