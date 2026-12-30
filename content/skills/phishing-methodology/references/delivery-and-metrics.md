# Delivery Tests, Header Analysis and Exercise Metrics

Scope/ROE: Sending is the operator's unless
the ROE gives the agent a gated send to the client's own seed mailboxes (`state-change`, `rules/core.md` §2).
Recipient-level data is personal data: minimise it, keep it in evidence files, apply the pack's cohort and retention
rules (`rules/core.md` §8).

## 1. Seed-mailbox delivery tests

Seeds are mailboxes the client names (internal users, an external-forwarded copy, mailboxes with different clients and
policies). Message variants, each plain text, labelled `[TEST]`, with the header `X-Exercise-Test`:
(a) no link, (b) link to the approved awareness page, (c) the exact exercise message (seed round before a wave).

| Observation | Where | Meaning |
|---|---|---|
| SMTP result | sending log: `250 …` accept, `4xx` deferral, `5xx` reject text (for example `550 5.7.1`, `550 5.7.68 TenantInboundAttribution`) | gateway verdict at the edge |
| Placement | inbox / junk / quarantine / missing | filter verdict after acceptance |
| External-sender tag, banner, link rewriting | message body/headers | controls the recipient will see |
| Time to delivery | `Received` timestamps | sandbox detonation or greylisting delay |

A message that disappears without a bounce is quarantined or dropped: ask the mail admin for the message trace and
record it; never retry in a loop.

### What the filter does not read (seeds only, when the ROE names it)

**Assumption:** the gateway judges what reaches the reader. A script-bearing attachment assembles a file in the
browser;
a QR code cannot be rewritten and is opened on a phone outside the fleet, though some gateways
read it
in the body, so test the PDF as well; a calendar invite may sit on the calendar before anyone accepts it, by the
calendar's own setting. Variants, each inert, never part of a wave:

- `.html`, `.svg` and `.xhtml` whose script builds a text-file download from a `Blob`; a password-protected ZIP
  holding a text file, its password in the body;
- a QR code to the awareness page, as an image and inside a PDF;
- an invitation from an owned outside account with that link.

**Proof:** delivered unchanged, the script runs when opened, the QR link is untouched, the event appears unasked. **Not it:** delivery
of a file the endpoint then refuses to open.

### A second message inside the first (SMTP smuggling)

**Assumption:** SPF and DMARC judge every message that arrives. Two servers can disagree on where a message ends:
when the sending one passes `<LF>.<LF>` on as text and the receiving one reads it as end of data, what follows is a
new `MAIL FROM` arriving from an authorised address, so it passes for any domain that authorises that sender.
**Signal:** an MTA or gateway lenient with bare line feeds. **Test** (`state-change`, the client's inbound server,
a seed): one DATA holding that sequence, then a second `MAIL FROM` (an owned address), `RCPT TO`, `DATA`, sent
with line-ending fix-up off (`swaks --no-data-fixup --data @msg.eml`: the option also stops swaks adding the
closing dot, so the file ends with its own `<CR><LF>.<CR><LF>`); repeat with `<LF>.<CR><LF>`. **Proof:** two
messages in the mailbox from one submission. The sending half is separate: whether the client's relay forwards the
sequence to a server you own. **Not it:** command-looking text inside one delivered body; a `5xx` for the bare
line feed.

## 2. Reading headers (evidence files, `.eml` exported by the owner)

```bash
grep -inE '^(authentication-results|received-spf|dkim-signature|arc-authentication-results|x-ms-exchange-organization-scl|x-forefront-antispam-report|x-microsoft-antispam|return-path|from|message-id):' message.eml
```

Parse `Authentication-Results` (RFC 8601): `spf=pass smtp.mailfrom=…`, `dkim=pass header.d=…`,
`dmarc=pass header.from=… (p=…)`, then compare the authenticated domains with `header.from`: that is the alignment
check (`references/email-authentication.md` §4). `ARC-*` headers (RFC 8617) show a forwarder's earlier verdicts. The
`Received` chain shows the path and the first external hop (sending IP versus the declared sending IPs). Record
Microsoft's anti-spam headers (spam confidence level, filter verdict); they explain placement.

## 3. Metric definitions (state them in the report)

| Metric | Definition | Caveat |
|---|---|---|
| Sent / Delivered | messages the platform handed over / accepted by the gateway (`250`) | delivered ≠ inboxed |
| Inboxed | message present in the recipient's inbox (seed evidence or mail trace) | unobservable at scale without the client's trace |
| Opened | image/pixel load | unreliable: privacy proxies and gateways preload images; report as low confidence |
| **Human click** | a landing-page request from a browser-like user agent after the scanner filter below, one per recipient token | the primary behavioural metric |
| Click rate | unique human clickers ÷ delivered | state the denominator |
| Reported | recipients who used the report path (button/mailbox) | count reports of the exercise message only |
| Report rate | reporters ÷ delivered | the metric that signals a healthy culture |
| Time to first report | message delivery → first report | SOC detection speed |
| Detection | SOC identified/blocked the exercise (time and how) | tests process, not people |

No credential-entry metric exists: the landing page has no input field (`references/exercise-design.md` §3). A
click shows a person followed a link; it does not show what they would have typed, and the report must not claim it.

## 4. Filtering scanner activity before counting clicks

Mail security products pre-fetch links. Remove, and count separately as "security scanner hits":

- requests within a few seconds of delivery (typical sandbox/pre-click timing) or all within one second of each other
  across several links of the same message;
- source addresses in the ranges of the client's own gateway, known security-vendor ranges and cloud scan farms (ask
  the mail admin for the gateway's ranges);
- user agents that are not browsers (HTTP libraries, `HEAD` requests, headless fetchers) and requests that never load
  the page's assets or the awareness page's follow-up beacon;
- repeated clicks from one token: count the token once.

When the platform cannot separate them, report the click rate as an upper bound and say why.

## 5. Analysis workflow from the operator's exports

1. Read the exports as supplied (CSV/JSON from the operator's platform; read a copy under `tmp/`), keep the raw file
   under `evidence/`.
2. Join events on the token, drop non-human clicks per §4, compute §3 metrics per wave and per cohort.
3. Report **cohort-level** results; individual-level data goes only to the people the pack names. Suppress any cohort
   smaller than the pack's minimum size.
4. Timeline: send window, first click, first report, SOC action, abort/stop events. Put the SOC's side in beside the
   user side.
5. Observations for the client, written as controls: DMARC enforcement on organisational and parked domains,
   external-sender banner, report button prominence and response loop, link-protection behaviour, security-awareness
   follow-up for those who clicked (constructive, not punitive), phishing-resistant sign-in required with no weaker
   fallback and unused code and chat paths closed (`references/identity-lures.md`).
6. Repeat waves: compare like with like (same difficulty category and population); a single click-rate delta between
   different lures is not a trend.

## 6. Reporting rules

- State what the exercise measured and what it did not (no credential capture; opens unreliable; allowlisted phase
  measures people, not filters).
- The report names no individual; client-facing documents hold none of the ledger's internal ids
  (`rules/core.md` §3).
- Evidence: seed-message headers, preflight outputs, the export hash, the abort log if any.

## 7. Cleanup

The mail admin removes allowlist/advanced-delivery entries and any exercise mail from mailboxes; the operator
decommissions the platform's campaign data on the retention date; recipient-level exports in `evidence/` carry a
deletion date in the hand-back. The agent records each as a loose end (`record_cleanup`) until the owner confirms.

**Completion**: seed delivery results documented per variant and receiver; every metric in the report has its
definition and denominator; scanner filtering is described; cohort suppression applied; the cleanup items are listed
with owners.
