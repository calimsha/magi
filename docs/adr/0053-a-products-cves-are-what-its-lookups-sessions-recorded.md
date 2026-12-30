---
status: accepted
---

# A product's CVEs are what its lookups' sessions recorded, kept in a table by session

The coordinator has a product looked up once for all the hosts that run it (ADR-0045). The helper records the
vulnerabilities it finds as facts on one host. Other hosts need them too, but a fact on the map says neither which
product it belongs to nor which session recorded it.

## Decision

A projection (ADR-0034) keeps each CVE fact that a worker recorded on a host, together with the session that recorded
it. It names no product. Which sessions looked a product up is told by the helpers' returns, and a reader joins the
two.

From this come four answers.

- **What to copy.** The coordinator records the CVEs with exploit code on the other hosts that run the product and
  whose rows still take work.
- **Who tries first.** One host tries each of them, and the others check it only after a proof there. A host whose own
  session recorded the CVE tries it in any case.
- **What to reopen.** A host that had closed without going beyond a try of the CVE is worked again when such a proof
  concerns it, unless the operator set it aside.
- **What was not tested.** The debrief and the report name the hosts nobody tried.

These answers are worked out when asked and stored nowhere. No rule on what may be recorded reads the table.

## Considered options

- The facts read off the map: a copy and a host's own record would look alike, and a correction made on one host would
  travel to all.
- The facts kept a second time in the ledger's state: every write would carry them.
- The log read at each pass: a frequent path does not walk the log.
- A table by product: the product is not known when the fact is recorded.
- A table by session, joined when read: chosen.

## Consequences

A fact a handler later records about a CVE changes its own host alone. Only a try that proves the CVE reaches the
others.

A product whose lookup found nothing has nothing to copy or try.

`docs/architecture/roles.md` tells the lookup.
