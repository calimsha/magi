# Consented Organisational Phishing Exercise — Pack, Design, Safeguards, Who Does What

Scope/ROE: branch C. An exercise tests *people and process* (do employees spot and report a message, does the
gateway and SOC respond) under written authorisation from the client; it is not credential capture and not stealth.
The agent plans, preflights and analyses; **the operator (or an operator-run platform) sends to employees**. No
harness gate covers sending to people, so the agent asks with `gate_request(kind="operator")` (`rules/core.md` §7),
naming exactly what the operator must do or supply.

## 1. Authorisation pack (every line present, or the exercise does not start)

| # | Element | Notes |
|---|---|---|
| 1 | Sponsor, trusted agent(s), 24/7 abort contact | The trusted agent can stop the exercise and knows the plan; names and phone numbers in the pack |
| 2 | Sending domain(s), sending IPs/platform, `From` identities, header marker | Client-owned or client-approved and client-registered; SPF/DKIM aligned (§4). Declared to the mail admin and SOC deconfliction contact in advance |
| 3 | Recipient list or exact group definitions, approved by the sponsor | A list file under `evidence/` given by the operator; the agent never builds a recipient list from scraped data |
| 4 | Exclusions | Named individuals/groups (for example people on leave, in an active HR/legal process, crisis or medical roles, minors) |
| 5 | Permitted lure categories and prohibited pretexts | §3 |
| 6 | Landing/awareness page and report path | §3, §5 |
| 7 | Window, time zones, send throttle | §4 |
| 8 | Abort criteria and rollback | §6 |
| 9 | Data handling: who sees recipient-level results, minimum cohort size, retention and deletion date, privacy/HR/legal/works-council approvals the client requires | The pack records the client's approvals; MAGI gives no legal advice |
| 10 | Allowlisting decision per phase | §4 |

Missing items → `gate_request(kind="operator", next_step="authorisation pack incomplete: missing 3, 4, 9")` and stop.
A scope line that says "phishing" is not a pack.

## 2. Roles

| Role | Does |
|---|---|
| Sponsor (client) | signs the pack; decides on escalations |
| Trusted agent (client) | knows the plan; stops the exercise; answers the SOC/helpdesk |
| Mail admin (client) | publishes DNS for the sending domain; applies and later removes allowlist/advanced-delivery settings |
| Operator (MAGI side human) | loads the approved content into the client-approved platform, sends, monitors, exports results |
| Agent (worker) | plan document, preflight checks, analysis of exports, report text, hand-back |

## 3. Message and landing rules

- **Message**: plain, believable for the organisation's context, matching a *permitted category* from the pack
  (for example a shared-document notice, a delivery notice, an IT-service password-expiry style notice). Prohibited
  unless the sponsor names them in writing: layoffs, bonus or pay cuts, health or safety emergencies, legal action,
  bereavement, real ongoing incidents, third-party brands without permission. One call to action: a link to the
  awareness page. No attachments or macros. Sender display and domain are the client-approved ones.
- **Landing page**: client-hosted or on the operator's client-approved platform, over HTTPS. It shows the
  awareness message ("this was a simulated phish; here is how to spot it and how to report"). It has **no password,
  token or MFA field and no form that captures typed input**; the request itself (with a per-recipient token) is the
  recorded event. The agent writes the page *requirements*, not a lookalike login or cloned third-party site, and no
  harvesting, relay or session-capture capability is part of any plan.
- **Report path**: the client's real report-phish button or mailbox works for the exercise message, and whoever
  receives reports can tell the exercise apart (trusted agent, header marker) so real incident response is not
  triggered by the exercise or hidden by it.
- **Recipient tokens**: random, per-recipient, stored separately from the recipient identity; the mapping is held by the
  sponsor-named custodian per the pack.

## 4. Sending path, allowlisting and throttle

- Authentication: the sending domain passes SPF and DKIM aligned with its `From` domain and publishes a DMARC
  policy; verify with `references/email-authentication.md` before the send.
- Two measurable questions, two phases: **Phase A — people**: the client's mail admin allowlists the declared sending
  infrastructure (for Microsoft 365, the Advanced delivery policy for third-party phishing simulations; other
  platforms have equivalent mechanisms) so the message reaches inboxes and human behaviour is measured. **Phase B —
  filters** (only if the pack asks): the same plain message without the allowlist, delivery measured per
  `references/delivery-and-metrics.md`. Keep the phases separate.
- No evasion engineering: no redirector chains, domain fronting, content cloaking, sandbox detection or any technique
  aimed at defeating a mail-security product. Plain messages are what the gateway judges.
- Throttle: stagger sends (a rate fixed in the pack, for example a few hundred per minute at most) and by time zone so
  mail servers, gateways and the helpdesk are not flooded; per-recipient at most one message per wave.

## 5. Agent preflight (read-only, no recipient contacted)

1. Sending domain authentication — `references/email-authentication.md` §2–§4 on the sending domain/subdomain.
2. Landing URL: `curl -sk -D - -o /dev/null https://<landing>/<token-format-sample>`; TLS certificate valid and for the
   approved hostname (`openssl s_client -connect <host>:443 -servername <host> </dev/null | openssl x509 -noout -subject -dates`);
   page content shows the awareness message and has no input fields (`curl -s … | grep -ci '<input'` returns 0).
3. Report path exists (operator confirms; the agent notes the answer).
4. Header marker and `From`/`Reply-To` as declared; unsubscribe-style or opt-out text if the client's policy requires it.
5. A **seed round**: the operator sends the final message to the client's named seed mailboxes only; the agent reads
   the received headers and placement (`references/delivery-and-metrics.md`). The wave starts only after the seed round
   is clean.

## 6. Abort criteria (written into the pack; the operator watches for them)

A recipient or manager reports distress; a senior executive or the legal/HR contact objects; mail flow degrades; a
real incident coincides; the message is seen outside the recipient list (forwarded externally, posted publicly);
the helpdesk or SOC load exceeds the agreed level; the landing page misbehaves or collects input. On abort: the
operator stops sends, the trusted agent informs the SOC and helpdesk, the allowlist is removed by the mail admin, and
the agent records the cause and time in the hand-back.

## 7. The operator step

The `next_step` of `gate_request(kind="operator")` states one concrete operator action, for example: "Operator to run
wave 1 from the client-approved platform at the agreed window to recipient list `evidence/provided/recipients-wave1.csv`,
using content `evidence/exercise-msg-v3.txt` and landing page `https://…`; then provide the platform's event export (CSV)
and the SOC's report log." The analysis step runs once it is answered (`references/delivery-and-metrics.md` §3–§5).

**Completion**: the plan document holds all ten pack elements (with sponsor approval recorded), the preflight results
are in `evidence/` as the commands' own output, the seed round is clean, and the operator step is handed back with its
export requirements. The agent has sent nothing to an employee.
