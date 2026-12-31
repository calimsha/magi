---
status: accepted
---

# The desktop of a pod behind a gateway is reached through it, from the host alone

The web's Desktop link opens the pod's noVNC on a port that the pod publishes on the host's loopback. A pod behind a gateway
publishes nothing, and a client's new engagement starts behind one. `pod.ports` does not carry the desktop: what it names is open
on every address of the host and from the VPN's tunnel, so the client's network would see the operator's screen.

## Decision

**The gateway forwards one port to noVNC, by a rule of its own.** Docker binds the port on 127.0.0.1. The rule names the outer
interface and the host's address on it, and a second one refuses every other way to noVNC's port, in both modes.

**The port follows from the pod's inner network.** Every pod behind a gateway has a /29 of its own in one range, and the range has as
many as there are ports between 16384 and 32767.

**The gateway is told by its container's options, not by its rules file.** The port is a matter of the host and not of the scope. A
gateway refuses a file with a field it does not know, so with a new one every gateway that runs would stay on its old rules once magi-core is updated.

**noVNC listens on the inner address alone.** The pod's environment names it from the creation on, and the desktop is started once
more after the pod was moved.

## Considered options

- magi-web carries the desktop, as it does a terminal. No port is published, and the sign-in stands before it. But noVNC's page and
  scripts come from the pod, and served by magi-web they would run with the operator's session: a pod taken over would hold the web.
  Without them the client needs a noVNC of its own and the server a second bridge, for a stream that is no terminal.
- A port of `pod.ports` for the desktop: open to the tunnel and on every address of the host.
- The port the wrapper picks: it is known only once the pod is made, and the gateway stands before. The gateway would be made twice.
- noVNC on every address of the pod: it needs no second start, and a tunnel that a worker opens in the pod leads to it.

## Consequences

Any user and program of the operator's machine reaches the port, as they do that of a pod without a gateway, and so does a pod on
`network: host`. noVNC's own sign-in, with the account the wrapper made, is what stands before the screen there.

A pod that exists has no link until it is made again.
