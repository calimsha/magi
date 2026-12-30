---
status: accepted
---

# The harness is built against mistakes

MAGI runs model workers against someone else's systems from a container on the operator's machine. Each of its checks
could be made stricter for ever. Whoever changes one must know whom it is meant to stop, or every trick anyone can
think of becomes a bug.

## Decision

The checks on the work are built against mistakes. The services on the operator's machine are built against an
attacker as well. Five actors are told apart.

**A worker that makes a mistake** is the first one every check is built against. It aims a scan one digit off, cleans
up by a pattern, claims more than its output shows or quotes a password in a text.

**A worker misled by what it read**, on a target's page or in a README, is met as the same actor when it takes an
ordinary bad action. Being misled gives it nothing: a worker decides no gate and records nothing as the operator.

**A worker that sets out to defeat the harness from inside its pod** is an actor no component is built against. It can
hide a destination in an encoding, race a check or replace a program the harness calls. The pod is its own. What still
holds is that it records only through typed tools, as itself, or through what the harness reads of its jobs, and that
it decides no gate. Only the choice of the model stands against it today, and, where the engagement asks for one, a
gateway that refuses what the pod sends outside the scope (ADR-0065).

**The operator** can make mistakes too, and the harness catches some: a decision that names the wrong gate, an unsafe
value in `engagement.yaml`, a rebuild that would end a live run. It does not stand between him and an act he means,
with few exceptions: a pod setting that would reach the host is always refused.

**An attacker outside the stack** is another user or a foreign process on the operator's machine, a page in his
browser, a container that reaches the stack, a compromised pod or runner, or hostile input such as a crafted archive.
The sign-in, the tokens, the proxies' allowlists and the parsers are held to that standard.

## The rule for findings

A flaw in a check is ranked by the actor it belongs to. A form of ordinary work that gets past a check is fixed, and
so is an ordinary line that is wrongly refused. A form only a deliberate worker would produce is recorded as a limit
and not closed, even where the check happens to refuse it. A mistake that takes the shape of a trick is still a
mistake. A path open to an outside attacker is fixed or stated as a limit of its service, and is never excused as a
worker's trick.

## Considered options

- One record per component, each with its actors: moving a line would mean editing several documents.
- Hardening against a worker that subverts its own pod: each check would need a defence the pod cannot undo. That is
  the option ADR-0004 rejects for the scope check.
- The outside attacker judged like a worker's mistake: guards such as the throttle on failed sign-ins stop no mistake,
  and a later change could remove them as useless.

## Consequences

No text may present a check as a defence against a worker that means to defeat it.

`docs/security.md` holds the properties, in groups by what they guard, and the known limits.
