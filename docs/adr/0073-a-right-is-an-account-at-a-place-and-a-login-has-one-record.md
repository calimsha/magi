---
status: accepted
---

# A right is an account at a place, and a login has one record

A run decides from who holds what: which steps a host's checklist opens, which row goes first, what the planner and a new
session are told. What it knows comes from three sides. A tool prints the answer to a login, the harness checks the accounts it
was given, and a session logs in where no tool of the harness reads along, to a web application, a cloud's API or a database.

## Decision

**A right is an account at a place with a strength.** The account is a name and a realm, and a token that names no account
stands for itself. The place is a host, or one service of it, so the administrator of an application holds nothing of the
system it runs on. The strength is one of three: it logs in, it runs commands, it administers. Each credential and service the
account got in by is a way to the right, which is as strong as the strongest way that stands.

**What came of a login has one record, whoever says it.** `login.seen` is marked with who does: a tool, its database, the
login check or a session, which says it with `record_outcome`. A credential's record says what the credential is and an
attempt's what was tried, and neither says where anybody got in. A tool's answer stands as it was read. Where a session claims
more, both are shown.

**One module answers.** `state/access.py` ties the names when it is asked, since the map may learn later that an address and a
name are one host. The checklists, the owed checks, the ranking, the briefs and the pages ask it and keep no reading of their own.

**Only a session ends a right by a refusal.** A refusal a tool printed puts it in doubt: an account can be locked, a service
can be slow, and the line itself is the target's text. A denied credential and a rejected finding end what rests on them.

**A step names the right it is for.** The checklists have one word, `account`, with a strength and a place. Accounts that only
log in share the step of their credential, and one that runs commands has its own. An answered step stays when its right goes.

## Considered options

- A second kind of event for a session's word: each reader would need a rule to merge the two, and the login check needs the
  wider record anyway.
- Where a credential works kept on the credential, and the account a success gave on the attempt: each writer says a part, no
  reader has the whole, and neither place can say that a login was refused.
- Strength and place added to the pairs of account and host, with every reader left to join them to the rest: that every reader
  joins them in its own way is what makes them disagree.
- The end of a right written into the projection by the approval and the review: the projection would read operations, which the
  admission of an observation may not, and a refusal by address would miss a way shown by name.
- A step for each account: a password that works for thirty of them would ask the same question thirty times and take a fifth of
  the steps a row may hold.
- A tool's refusal that ends the right: a line the target prints could then take away work the run is entitled to.
- Rights recorded in the older way read as rights: two readings of one fact would stay in every reader for as long as an old
  ledger is opened. Such a ledger shows them as unknown until they are said again.
