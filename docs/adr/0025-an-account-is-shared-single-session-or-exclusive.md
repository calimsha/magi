---
status: accepted
---

# An account is shared, single-session or exclusive

The client gives a few test accounts, and many rows need them at once. On some applications a second login throws the
first one out. On others a test changes the account itself. If each account belonged to one row at a time, most rows
would wait for an account that several could have used.

## Decision

**An account has one of three states.** On a *shared* account each row logs in for itself. On a *single-session*
account a second login breaks the first, so one row at a time holds the login turn, records the session, and the
others use that session. An *exclusive* account belongs to one row at a time, with every session made from it.

**Where the state comes from.** An entry in `engagement.yaml` may name it. Otherwise a lab's and the operator's own
accounts are shared, and a client's or a program's are single-session. An account becomes exclusive by its entry or
through the `account-exclusive` gate, which a handler opens when sharing breaks its test. An account a worker creates
belongs to the row that created it, until that row gives it to the others.

**The login turn is a lease.** A handler takes it with `lease_account`, and it is given back once the login is
recorded or the handler's session ends. A row that waits for a gate keeps it for a bounded time. A row that finds
another at the login waits, and nobody is asked.

**An account made exclusive starts afresh.** Its old sessions are retired, and no row gets it until the rows that
could still be using it have ended their sessions and jobs.

**Rows are kept apart by the fixture rule, not by accounts.** A row changes the objects it created or what a gate
approved (ADR-0022). A test that changes the account itself, such as its password, runs on an account of the row's own
or on an exclusive one.

A host the workers log in through and do not test, such as an identity provider, is declared `scope.login_only`.
Commands reach it, and it is never a target.

## Considered options

- Exclusive by default: rows queue for an account whose login alone had to be guarded.
- A test at the run's start whether two logins get along: it costs logins against a lockout and describes one moment.
- One account per row that changes something: the fixture rule already says which objects a row may change, and the
  operator rejected a second limit.
- One wait for accounts and sessions together: a free login turn would end the wait for an exclusive account.
- Waiting for the handler sessions alone before an exclusive account is given: a job started earlier would go on using
  it.
- Waiting for terminal sessions too: they never end by themselves.
- A login-only host as one more allowed host: nothing would tell the planner and the reviewer that it is no target.

## Consequences

MAGI sees no login. That a row uses the recorded session, and does not log it out, are rules the worker is given and
no check enforces. A terminal session that stays logged in to an account made exclusive is a known limit.

An account whose record names no state counts as exclusive.

`docs/architecture/ledger.md` tells the accounts and their leases.
