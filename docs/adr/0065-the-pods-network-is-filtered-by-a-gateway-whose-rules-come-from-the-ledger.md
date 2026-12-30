---
status: accepted
---

# The pod's network is filtered by a gateway whose rules come from the ledger

The scope check reads what a command names. A destination that a program computes, a redirect it follows or a script
that ignores its arguments is in no command, and the pod reaches it like any other. This record supersedes ADR-0004: its
check stays as it is, and a network control now stands beneath it.

## Decision

An engagement may put a gateway between its pod and the network, a container of its own that is the pod's only way
out. What the gateway opens is computed from the ledger by the scope check itself, so there is no second statement of
the scope. Names are resolved through the gateway, which thereby knows which address a name in scope stands on; whose
server it asks for a name is ADR-0071's. An address that serves several parties is open on the web ports alone, and there
the name of each connection is read.

The setting has two modes that differ by the verdict alone. `record` lets everything through and lists what it would
refuse; `enforce` refuses it. What has no way is another matter: with a VPN set, both refuse a private address that no
tunnel leads to, since the way left would be the operator's own network. No owner's default sets either: an engagement
asks for one. A pod that is to be held by its gateway and does not stand behind it runs no command.

The check decides first and says why, before anything runs. It keeps what only it knows: which session asks, and so
the scope order and the hosts a role alone may reach. The gateway catches what the check did not see, and what it
refuses is told to the session as the gateway's refusal, so that nobody reads it as the target's.

## Considered options

- The check alone (ADR-0004): it misses every destination that no command names, and nobody learns that one was
  reached.
- A list of the scope's addresses in a firewall: names move between addresses, and shared addresses serve other
  parties as well. The gateway follows the answers of the pod's own resolver and reads names where an address is shared.
- Rules by session: the network sees a pod and not a session, and a pod for each session would lose the work they
  share.
- Every encrypted connection opened and read: a client that checks its server's certificate or gives one of its own
  stops working. TLS is opened where a forbidden path has to be read, or everywhere when the operator asks for it.
- A gateway in the pod itself: the pod is the worker's, who is root there.
- A private address sent by whatever way the routes give, or refused under `enforce` alone: while the VPN is down, a machine
  of the operator's network with the same address is tested as the client's, and nothing shows it.
- The gateway beneath the check, asked for by the engagement: chosen.

## Consequences

A host that a tool needs and no list names is refused too: a passive source, a package mirror. Such a refusal is
visible, in the session's result, on the pipeline's run and in the gateway's report, and one setting admits the host
within seconds. The lists are filled from what a recorded run reached.

With a VPN set, a run reaches no target on the operator's own local network.

The gateway holds a tunnel inside an admitted connection no more than the check does, and it reads what targets send.
`docs/security.md` states what it holds (S6) and where that stops.

The harness is still built against mistakes (ADR-0026). The gateway makes a computed destination a refused one; it does
not make the pod a prison.

`docs/architecture/scope.md` tells how the rules are written and what a refusal leaves, `docs/architecture/pods.md` how
a pod is put behind its gateway.
