---
status: accepted
---

# A condition of a dead end says what it waits for

A session that gives up on a route may say what would open it again: an account of the shop, a port behind a filter, a host
outside the scope, a signing key, the client's word. That sentence is for a person. Nothing can compare it with a record, so it
does not show whether the run holds the thing already, or whether the question is the client's.

## Decision

**A condition is a sentence and an entry.** The entry names one of four kinds with the fields of that kind. A `right` is an
access the run can use: on a host or in a realm, by one account or by any, to log in, to run commands or to administer, on the
system or at a service of it. A `port` is an open port of the target, by its number and its protocol. The `scope` is waited for
by the name of a host it does not hold. Everything else is a `judgement`. What an entry leaves out may be anything, and what it
says is compared: a right at a named service is met at that service alone.

**Whoever closes the route says the kind.** A condition without an entry is refused, from a session and from the planner. Only
who worked the route knows whether a credential has to get in, which is a right, or only to be known, which is a judgement.

**What the run holds is no condition.** `state/waits.py` reads an entry against the ledger, a right through `state/access.py`, a
port in the map and a host in the scope's entries and rules, each under every name the ledger ties. A condition it finds met is
refused with what meets it, since the route is open. A right that a session alone claims counts, and so does one in doubt, as
both keep the steps of a checklist open.

**A judgement says whose it is, where that is known.** It is the client's, or it takes a deeper test, or the host has to answer
again. One that says nothing is nobody's, and only a judgement marked as the client's is put to him. A condition for which the
ledger holds no entry is such a judgement of nobody's.

**The coordinator meets what an entry can be read for.** Each pass asks the conditions that something moved since the pass before
can have met, and records what shows it: the host as the ledger names it there and, for a right, the record of the login. The
closed row of that dead end reopens in the same pass, once. A name tied later, a credential approved again and an exclusion
taken back meet a condition as a new login does. The account stays out of the meeting, since the login's record names it.

**A record named by hand meets a condition of any kind.** A session on the host, the planner or the operator names it. A
judgement is met no other way. An entry can be wrong, and a route that somebody sees to be open must not stay closed over it.

## Considered options

- The kind read from the words of the sentence: a misreading would close a route or ask the client a question that is not his, and
  nobody would see why.
- The kind asked of the scout of a picked host alone, in a word of its own: every other condition would stay a sentence, and a
  host the scope does not hold would be a word that nothing reads.
- A record of its own shape for each kind: weaker models fill a choice between four shapes badly. One flat record held to a table
  of fields says in its refusal which field is wrong.
- A range as the host of an entry: a range is no host, and it is not clear how much of it would have to come into scope.
- A host that refuses us as a wait for the scope: the scout records its dead end before the host is closed, so the host is still
  in scope then and the condition would be refused.
- The check made where the ledger admits the record: a right rests on approvals and the scope on the operator's rules, and the
  admission of knowledge reads neither. The two writers ask before they write.
- Conditions with no entry read as the client's: an engagement would ask him whether a key was disclosed.
- Every condition left to whoever notices the record that meets it: an account that one host gives away is seen by sessions that do
  not know which other host waits for it, and that host's row stays closed.
- A right, a port and a scope met by the coordinator alone: an entry that names the wrong host would keep its route closed for good.
- Every condition asked at every pass: each would read the logins of the run anew. What moved says which conditions it can
  concern, by the reading that the scan of the checklists starts from.
- A dead end closed again once what met it goes: a session has to look before the ledger can say that the route is shut, and what
  it finds is a dead end of its own.
