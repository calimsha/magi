---
status: accepted
---

# Creating what its author cannot remove waits for the operator

Some objects a handler creates stay on the target: a filed form, a sent message, an account only the application's
administrator can delete. `roe.fixtures: own` lets a handler create its own objects without asking (ADR-0022), on the
understanding that it takes them back. These it cannot take back.

## Decision

The target owner's file says how such objects are treated. For a client and a program `unremovable` is `operator`, and
the rule below holds. For a lab and the operator's own targets it is `fixture`, and such an object is a fixture like
any other.

Where the rule holds, the worker says at the registration whether its author can remove the object, and if not, names
its type in one word. A state change on it is then judged as an ordinary `state-change` too, and the stricter ruling
wins.

The operator's decision holds for that type of object on that host until he turns it. A type he approved is treated
like any fixture, and a type he denied is refused with no new question. A decision of the policy covers its one
request.

The object is recorded as the target's to clean up, so no cleanup stage starts for it.

## Considered options

- `roe.fixtures` decides these too: it approves what the run can take back.
- A field that says who owns the object: a worker reads "owner" as who made it.
- A registration that says nothing taken as unremovable: each forgetful worker would raise a question. Taken as
  removable, it would approve in silence what the rule is there to hold.
- An approval per object: the operator would answer the same question again and again.
- The policy's decision kept for the type: one unattended answer would settle every later object of it.
- `destructive` as the kind: `roe.auto_approve` cannot name it, and the operator could not approve such creations in
  advance.
- Waiting in every mode: each unattended run that wanted such an object would end paused.
- Whether it can be removed read from the free text on its removal: the ledger decides nothing by reading prose.

## Consequences

A supervised run asks about once for each type on each host. An unattended run denies the creation of a type nobody
has approved, unless `roe.auto_approve` names `state-change`. A step that serves a high or critical lead or finding
waits instead (ADR-0039).

Whether an object can be removed, and what type it is, is the worker's word. A type named broadly covers more than the
operator pictured.
