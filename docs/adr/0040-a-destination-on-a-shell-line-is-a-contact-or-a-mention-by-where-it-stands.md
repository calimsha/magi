---
status: accepted
---

# A destination on a shell line is a contact or a mention by where it stands

Many things on a command line look like a host and are none a command contacts: `user.name`, a version number, an
address inside a message, a comment. If the check refused each, ordinary work would stop, and an operator who denies
the gate of such a misreading would shut out a name for good.

## Decision

Where a destination stands decides how it is treated. There are three tiers.

| Tier | Where it stands | What happens |
|---|---|---|
| contact | where a program takes a destination | it is decided against the scope, with a gate where the rules ask for one |
| mention | elsewhere in what a program reads: a message, a request's body, a URL's path or query | an undeclared host and a link-local address are noted and pass. An excluded host and one the scope order holds back are refused |
| aside | in text nothing reads: a comment, what `echo` prints to the screen | nothing is refused |

The position is told by the row of the command (ADR-0050), and without one by the shape of the word. A word that is a
host as a whole stays a contact in a command nobody described. What `echo` prints becomes a contact when it is handed
to a command that may act on it, such as a shell. A filter like `grep` is none.

A program's source has contacts and mentions as well: a comment, a sentence in a string, what
stands past the host of a request's address and the value of its header are mentions. A script has
no text aside, since whoever runs it may read what it prints. A line typed into a session is read both as shell and as
source, and the stricter reading wins. A configuration file, a target list and a line typed on the display have no
mentions: each destination in them is decided as a contact. For a target list that happens when a command is given the
list, and its writing is only noted.

## Considered options

- Every destination refused wherever it stands, with an exemption for each proven case: each doubt ends in a refusal.
- Only the hosts that a described tool takes: a plain command of an unknown tool to a foreign host would pass.
- A mention never refused, an excluded host included: an exclusion is the operator's own word, and keeping it costs
  little.
- A mention of a link-local address refused, since only the operator declares one: a check of the scope is about where
  the pod connects, and a target made to fetch its metadata service is the test of a cloud host that tells most.
- The name in a `Host` header a contact, since it chooses whose site answers at a shared address: it refused the test of
  an internal name at a target's own address, and the gateway reads the name where an address is shared (ADR-0065).
- A program's values followed to where they go, so that a list of payloads in a literal passes: an engine of its own for
  each language, where a file the program reads does as well.
- No mentions on a line that changes what a command means, such as one that sets `PATH`: it refused ordinary lines and
  caught only tricks (ADR-0004).
- Comments in source read as contacts because a program may read its own text: also a trick.

## Consequences

A worker's mistake can pass as a mention: a host inside a sentence that some program then takes apart, or one inside a
value that the target acts on. An undeclared host passed as a mention is named in a note on the call. One in a comment
is noted only when a URL names it.

`docs/architecture/scope.md` tells the positions.
