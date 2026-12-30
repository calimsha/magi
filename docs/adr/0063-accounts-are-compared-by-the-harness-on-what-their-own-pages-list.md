---
status: accepted
---

# Accounts are compared by the harness on what their own pages list

An application that shows one customer's invoice to another answers every request as it should, so no probe of an input
reports it. Two accounts show it: the request one of them was given, sent as the other. A session that does this by hand
writes the same script on every target.

## Decision

**A request belongs to an account when its pages alone gave it.** The listing of that account holds it as a link or a form,
or as what its pages asked in a browser, and no other account's listing and not nobody's holds it. No id is guessed and no request is changed.

**A handler starts the comparison as an account**, after its listing. It takes, of every other account in use, the
session its newest listing of the host was made with, and compares each with the account it runs as, both ways. Each own
request goes to its owner twice, to the other account and to nobody, with `GET` alone at every level of the scan policy.
Of the requests that differ in one id the first and the last go, since a proof needs an instance and not every record.

**The reply is judged by its pieces.** Cut at each tag, line end and comma, the pieces that both of the owner's readings hold
and its "not found" page lacks are the record. A clock differs between two readings, and the frame of a page stands in the
"not found" page, so neither counts. Who gets every piece got the record.

**What stands below a refusal is asked too.** A function of a role no account has is in no account's own pages. A request some
listing names whole, below a path that answered an account 401 or 403, goes to that account and to nobody. Where the account
gets a page and nobody does not, the table says so.

**The session that answers the account's step records the lead.** The table says who got what. Whether a role reads another's
record by design is in the brief and not in the table.

**No reply is kept.** The replies pass through a pipe to the comparison, and no file holds one at any time.

## Considered options

- Judge the two accounts' probe tables, with no new request: they hold a status and a length, and a record can be as long as
  the page that refuses it.
- A column in the probe's table: the probe runs as one account and keeps no reply, and the comparison holds two side by side.
- The harness starts the run once a session is recorded: nobody could forget it, but nobody would hold an exclusive account
  while it runs or renew a dead session.
- The harness records the leads: none would be missed, but each page every account may read would cost a lead's row and
  session.
- Compare lengths: a page that greets its reader by name differs in length and holds the same record.

## Consequences

An id that no page links or asks for is not compared, and nor is a change.

A page every account may read that one crawl missed reads as the owner's record, and costs the session a line to read. A
record shown in part is not judged and is left to the session.

Where a list is refused and the reader's own part of it is not, a script that names that part makes one false line.

Two exclusive accounts are compared only by a row that holds both.

`docs/architecture/scope.md` tells what the comparison sends.
