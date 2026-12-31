---
status: accepted
---

# A login is counted before it is sent, and nobody logs in to a reserved account

A client says how often one of his accounts may be tried, or his directory locks an account after a few wrong passwords.
Several sessions, tools and scans log in at the same time, and a refused login is read only once it was sent, if the tool
printed it at all. A client also names accounts that nobody may touch. A rule in a prompt holds neither.

## Decision

**A limit comes from three places and from nowhere else.** `roe.logins`, which the brief or the operator sets, holds on every
owner's target. The lockout policy that the run recorded of a realm holds on a client's and a program's. The target owner's
`account_logins` holds for the check for default logins alone. Where two hold, the stricter does. Where none holds nothing is
counted, asked or refused.

**A login is a record before it is sent.** A command that passed every check writes how many logins it sends to each account of
a realm, and the admission of that event counts again and refuses it past the limit. This write is the one place where two
commands meet, so there is no lock and no second check beside it. What was written stays, whatever came of the command.

**The count is one for each account of a realm**, over every service, host and tool. It takes the tries that were written down
and the refused logins that none of them explains. A login that does not tell its realm, or gives one that the ledger does not
know, counts in each it may be of. A repeated password counts again. A recorded credential that opened the account in the realm is
no try until it is refused there.

**What cannot be counted waits like what would pass the limit**, at one `noise` gate that names the accounts, their realm and an
end. The harness asks nobody about its own logins and leaves out those that have no room.

**A reserved account is refused and never asked about.** No command and no pipeline logs in to one, by any name its realm has. A
realm that the ledger does not know may be a directory's under another name, so there the account's name is enough, but for an
account that a host the ledger knows keeps itself. While any is reserved, a login that does not tell its account is refused, but for
a form that gives a password and names no account. Nor does a command change one that it names: a new password, a group, a lock and
a deletion are refused by the same names, where the row of the tool marks the word that names the account (ADR-0050). This holds at every owner's target and in every mode, also against an approval given before.

**How a tool logs in stands in its row** (ADR-0050), and a program is read by the fields and calls that take a password.

## Considered options

- A count of refused logins alone: what is on its way takes the account past the limit, and most tools print no line that the
  harness reads.
- A lock or a turn for each account: a session that ends while it holds one stops the others, and a spray would hold hundreds.
- A default number of tries for every target: it would stop harmless work on one and save no account on another.
- A password that a list repeats counted once: the account gets it as often as the list says.
- A worker names the endpoints that are logins, so that each `POST` to one is told: the name would be his word, and too many
  forms are none.
- The logins of tools in a table of their own: an option would have to be added in two places.
- The names of the default logins read before the count: they stand in the pod's templates, which only a program in the pod
  reads. The most that one name may get counts for every account of the host instead.
- A try given back when its command failed: nothing tells whether it was sent.
- A form with a password and no account refused while one is reserved: a sign-in in two steps sends one each time, and whose it is
  only a record of what each session sent before would tell.
- An approval that lifts a reservation: the word is the client's, and the operator who has a new one takes the account off the
  list.
- An entry whose realm the ledger does not know held by its name everywhere: one reserved account of a host that the run never meets
  would refuse every login as `admin`, on each web application too.
- An account of a change looked for in every word of a command: a name as short as `admin` stands in paths, groups and passwords.

## Consequences

The count is as good as the reading, and a form that it does not know passes, as does a change that names its account in no marked
word (`docs/security.md` KL-37). A harmless login waits too where the text does not tell its account or how often it is sent.
