---
name: phishing-methodology
description: "SPF/DKIM/DMARC review and consented phishing exercises: device codes, pasted commands, weaker sign-in fallbacks, outside chat, helpdesk resets. Physical, voice and on-site work is operator-run; no credential harvesting."
cwe: [CWE-290]
---

# Phishing Methodology — Email Authentication, Consented Exercises, Delivery and Metrics

Operator-provisioned tools used here: check `command -v dig`, `command -v swaks`, `command -v openssl`,
`command -v checkdmarc`, `command -v dnstwist`. A missing tool is a stop-and-surface (`rules/core.md` §5): hand back the exact prerequisite, keep the branches
that do not need it.

**Routing**: this skill owns *the mail channel as an attack surface and as a human-awareness test*: how well
SPF/DKIM/DMARC (and related transport controls) stop forged mail, and how an authorised organisational
exercise is designed, delivered and measured. Boundaries:

- Mail-server exposure on the perimeter (ports, TLS, relay) → `skill_ref('external-methodology', 'perimeter-services')`.
- Passive collection about people and employers for exercise targeting → `skill_ref('osint-methodology', 'people-and-social')`
  (public sources only; collect the minimum the plan needs).
- Paths that need no password page (device code, pasted commands, weaker sign-in fallbacks, chat, helpdesk calls) →
  `references/identity-lures.md`; Entra tenant mechanics → `skill_ref('cloud-azure-methodology', 'initial-access')`.
- Web-application SMTP/header injection → `skill_load('web-injection-other')` family (`web-methodology`).
- Credentials obtained from any source are loot with their own rules: `skill_ref('osint-methodology', 'breach-credential-exposure')`.

## Four branches, four different actors

| Branch | Who acts | Contact with people | Gate (`rules/core.md` §2) | Reference |
|---|---|---|---|---|
| A. Email-authentication assessment | agent, DNS and header reads | none | none for DNS reads of in-scope domains | `references/email-authentication.md` |
| B. Delivery test to client-owned seed mailboxes | agent sends or operator sends; agent analyses headers | owner's own test mailboxes only | `state-change` (a message created in the client's mail system); `noise` if bursts | `references/delivery-and-metrics.md` |
| C. Consented organisational exercise | **operator** (or an operator-run platform) sends; agent plans, preflights, analyses | employees, per the approved recipient list | operator-run; the agent asks with `gate_request(kind="operator")` | `references/exercise-design.md` |
| D. Physical / voice / SMS / on-site social | **operator only**, outside the harness | people and premises | no agent action exists; agent supports planning and evidence | `references/operator-run-ops.md` |

Branch A says nothing about sign-in: where the brief asks whether phishing would work, or an identity provider, chat
tenant or helpdesk is in scope, open `references/identity-lures.md` as well.

## Authorisation pack (required before any message reaches a person)

Branches B (when it targets anything other than a mailbox the client named as a seed) and C need a written
authorisation naming: the sending domain(s) and infrastructure, the recipient list or the exact group definitions,
the sponsor and a 24/7 abort contact, the permitted lure categories and the landing/awareness page, the testing
window, the SOC/mail-admin deconfliction arrangement, and the data-handling and privacy approvals the client requires
in its jurisdiction (HR, legal, works council). If any element is missing, stop and ask with
`gate_request(kind="operator")` listing the missing items; never infer approval from a scope line about "phishing". The
checklist and template are in `references/exercise-design.md`.

## Method

1. **Intake** — confirm which branches the ROE authorises; record the pack status. Done when each branch is marked
   `authorised`, `not authorised` or `pack incomplete (missing: …)`.
2. **Email-authentication assessment** (`references/email-authentication.md`): enumerate every domain and
   subdomain that sends or could be spoofed; SPF, DKIM, DMARC (RFC 9989), MTA-STS/TLS-RPT/DANE/BIMI, parked-domain
   posture, lookalike inventory; verdict per domain. Done when every domain has a verdict row with the DNS evidence.
3. **Spoofability proof** — the policy reading is the primary evidence. A bounded delivery proof to seed mailboxes
   is optional and gated (`references/email-authentication.md` §7, `references/delivery-and-metrics.md`).
4. **Exercise design** (when branch C is authorised) (`references/exercise-design.md`): recipients, assets, sending
   path, awareness landing page, safeguards, abort criteria, metrics definition. Done when the plan carries every
   pack element and the operator has signed it off (or the operator ask says what is missing).
5. **Preflight** — the agent verifies the *sending domain's own authentication*, the landing page URL and TLS, the
   report path and the sender's headers, from DNS/HTTP reads of client-approved assets; no recipient is contacted.
6. **Execution** — operator-run. The agent does not send to employees and does not provision domains, hosts or mail
   infrastructure.
7. **Metrics and report** (`references/delivery-and-metrics.md`): analyse the operator's exports, filter scanner
   activity, state delivery path and detection results; recipient-level data is minimised per the pack.
8. **Operator-run physical/social work** (`references/operator-run-ops.md`) is reached only when the ROE names it.

## Using the references

| Area | Reference |
|---|---|
| SPF/DKIM/DMARC/ARC, MTA-STS, TLS-RPT, DANE, BIMI; parked domains; lookalikes; Reject Direct Send; verdict table; bounded spoof proof | `references/email-authentication.md` |
| Authorisation pack, recipients, lure and landing rules, sending path, abort criteria, agent-versus-operator split | `references/exercise-design.md` |
| Delivery tests (attachments, QR, invites, SMTP smuggling), header analysis, metric definitions, scanner-click filtering, reporting | `references/delivery-and-metrics.md` |
| Device code, clipboard-paste lures, weaker sign-in fallbacks, outside chat and apps, helpdesk-enrolled methods: open when MFA or a clean mail verdict is offered as the answer to phishing | `references/identity-lures.md` |
| Vishing, smishing, in-person pretexting, physical entry, device drops: what the operator runs and what the agent supplies | `references/operator-run-ops.md` |

## Hard limits

- Landing pages carry **no credential field**; the click (and the page load) is the terminal event, recorded against
  a pseudonymous token. Passwords, tokens and MFA codes are never collected, stored or relayed.
- Sending identity is declared to the client's mail administrator and SOC deconfliction contact in advance (domains,
  IPs, message headers), and the plain message is what the gateway's filters judge: delivery is measured, never
  engineered around.
- Domains, hosts, platforms and sender accounts used for a live exercise are client-owned or client-approved and
  client-provisioned; the agent registers and rents nothing.
- Anything that contacts a person, an organisation's premises or hardware belongs to the operator and starts only on
  the signed pack.

## Next steps

DMARC/SPF findings that need DNS changes → report with the exact records (`references/email-authentication.md` §6).
Weak mail-gateway behaviour, no report button, or phishable authentication → recommendations in the report
(enforced DMARC on the organisational and parked domains, report-phish path, banner for external mail,
phishing-resistant sign-in required with no weaker fallback: `references/identity-lures.md`). A confirmed
forged-mail path into the tenant that reaches cloud identity → `skill_ref('cloud-azure-methodology', 'initial-access')`.
