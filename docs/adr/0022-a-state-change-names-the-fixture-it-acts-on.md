---
status: accepted
---

# A state change names the fixture it acts on

A run creates objects on a target: an account, a file, a scheduled task. Later nothing on the target tells such an
object from the client's own. A clean-up by name or by date then deletes what the run never made, and an object nobody
recorded stays behind.

## Decision

**An object is registered before it exists.** The handler records what it will create, where, and how that one object
is removed. The ledger numbers it `fx-N`. Such an object is a *fixture*, and until its removal is recorded it is a
cleanup item its row owes. What it is, where it is and how it is removed never change after the registration.

**A state change on a fixture names it.** The gate it raises is of its own kind, `state-change-own`, and only a
fixture the asking row registered and still owes can be named. The operator chooses with `roe.fixtures` how that kind
is decided. Under `off`, the default, it is decided like any other state change. Under `own` it is approved and logged
in every mode, unless the policy denies state changes. An object its author cannot remove is the exception (ADR-0059).

**A removal names what it removes.** A handler removes its own fixtures without a gate. It also undoes without one a
loose end that is no object, such as a session it holds or a setting it changed. An object recorded only after it was
made is different: the ledger cannot show that the run made it, so its removal is a `destructive` step with one gate
per item. The store takes no worker's record that such an item is resolved before an approval, and a denial is final.

**A fixture built with a finding names the finding.** An accepted finding may give an access that lets a session
create an object. The registration then names the finding, and the first one opens the finding's `capability` gate.
The first decision serves every row, and a denial is final, also one the policy gives because nobody answers. Creating
the object is still a state change of its own.

## Considered options

- Loose ends recorded after the fact only: nothing tells an object of the run from the client's.
- A list of fixtures beside the cleanup items: two rows for one object, to be kept in step.
- A gate for the removal of every loose end: the operator would approve each log-out.
- Refusing the record of an object registered too late: the debt would then be in no ledger.
- The same kind, `state-change`, for a change of a fixture: the policy decides by kind, and every reader of the kind
  would have to read a fact to tell the run's object from the client's.
- `roe.auto_approve` as the switch for the run's own objects: that list speaks for unattended runs only.
- A capability gate per row or per object: the operator would answer one question about one finding many times.
- A capability asked for apart from the registration: the asking could be left out, and the gate would not know the
  object.

## Consequences

Each object costs one record before it is made.

The harness sees a creation or a removal only where a tool's row tells it from the command (ADR-0074), and not of which object it
is. A registration made too late reads like one made in time, the step of a gate is the handler's statement, and an object built
with a finding that it does not name reads as built with the access the run was given. The rule holds what the ledger records, not
what a command did.

`docs/architecture/gates.md` tells how the policy rules on these kinds, `docs/architecture/ledger.md` how the items
are kept.
