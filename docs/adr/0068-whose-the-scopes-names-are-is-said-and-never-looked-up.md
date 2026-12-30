---
status: accepted
---

# Whose the scope's names are is said, and never looked up

The scans of the outside learn from others: the web archives, Microsoft, the passive sources, a search engine, public code
and public resolvers are told each name they are asked about. The names of an inside network, `dc01.corp.example` for one,
describe the client to whoever hears them, and what was told cannot be taken back. A scope lists both kinds in the same
words.

## Decision

**The engagement says whether its scope's names are public or internal**, by `scope.names`. Unset, they are internal where
`scope.in` holds a private network or address, and public otherwise. A name under a suffix that no public name has, such as
`.local`, is internal whatever the setting says.

**One reading decides it, of the scope alone.** Which scans fit a row, which resolvers a command names and whether a start is
refused all ask it. Nothing waits for an answer from the network.

**Each pipeline's file says whom it contacts.** One that asks a third party is not started on internal names, by the harness
or by a scout. Every other one runs, and looks names up at the pod's own resolvers alone. Behind a gateway that carries a VPN
the gateway is that resolver, and which server it asks for a name is ADR-0071's.

**A tool of the pod asks the pod's own resolvers unless its command names others.** The tools that carry a list of public
ones have a settings file in the pod's home that names the pod's in its place, so a scout's check and a line a session types
follow the rule as a pipeline does. A scan on public names names the public ones.

## Considered options

- Look each name up, and take one that a public resolver knows for public: the question is itself the leak, and a zone with a
  wildcard record answers for every name.
- Look it up at the pod's own resolver and read its address: without the client's DNS that resolver passes the question on, and
  a split zone answers with a private address for a name the world knows.
- Read it from the name's form: `.local` tells, `srv12.example.com` does not.
- Decide by the kind of work: a pentest may be of either side, and of both at once.
- A setting an entry of the scope: a combined test could name each side. It asks the operator for a word on every line of a long
  list, and a line he forgets goes out.
- Name the pod's resolvers by an option of each command: a line that leaves it out, as a session's does, asks the public ones.
- A list of the pipelines in code: a new file would be told outside until somebody remembered the list.

## Consequences

A combined test keeps its public names in until the operator says they are public: the run tells him so on the row, with the
scans it left out. Set to `public`, every listed name goes out but those no public name ends as. An internal test that lists
names alone, with no private network, counts as public until he says otherwise.

`docs/security.md` S7 states the property and its limits.
