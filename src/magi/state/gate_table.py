"""Every kind of gate, a row each (`TABLE`): the facts of it that `state/`, the target owner's file and the coordinator
go by. What its decision does is its `Kind` in `coordinator/gate_kinds.py`, joined to its row by name, and its title is
in `web/words.json`."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Literal, cast

if TYPE_CHECKING:
    from .models import GateKind, GateStatus  # state/models.py reads this module
    from .modes import GatePolicy

# The kinds that code names.
ACCESS, CAPABILITY, CHECK = "access", "capability", "check"
BULK_DELETE, DESTROY, STOP, FLOOD, PIPELINE_RUN = "bulk-delete", "destroy", "stop", "flood", "pipeline-run"
HOLD, FAULT, TARGET_BLOCK, BLOCKED, STALL = "hold", "fault", "target-block", "blocked", "stall"
SPAWN_BUDGET, ATTEMPT_CEILING, COST_CEILING = "spawn-budget", "attempt-ceiling", "cost-ceiling"
CHOICE, CRACK, REVIEW_FAMILY = "choice", "crack", "family"
RECON_COMPLETE, GOALS, PROPOSED, STANDSTILL = "inventory", "goals", "proposed-goals", "standstill"

GO_ON, SET_ASIDE = "go-on", "set-aside"       # the options of an ask that holds its row


def option_row(oid: str, label: str, effect: str, status: GateStatus, *, note: bool = False) -> dict[str, Any]:
    """An answer of a gate as `models.GateOption` holds it."""
    return {"id": oid, "label": label, "effect": effect, "status": status, **({"note": True} if note else {})}


Options = tuple[dict[str, Any], ...]


def two(yes: tuple[str, str, str], no: tuple[str, str, str]) -> Options:
    """Two answers, `yes` recording `approved` and `no` `denied`, each (id, label, effect)."""
    return option_row(*yes, "approved"), option_row(*no, "denied")


def _hold(go_on: str) -> Options:
    """The options of an ask that holds its row, `go_on` what the first does besides releasing it."""
    return two((GO_ON, "go on", f"the row is released: {go_on}"),
                (SET_ASIDE, "set aside", ("the row is set aside unworked; on a host the rows its leads have go on "
                                          "(/defer sets them aside too); a finished row's leftover stage is not "
                                          "started again")))


# What approve and deny do on a worker's own step, on a gate that a command waits for (`Row.once`), and on a pipeline's.
_STEP = two(("approve", "Allow", ("the worker is told it may take this step once, before its present stage ends; what the "
                                   "card covers for good, or until you decide otherwise, stays allowed")),
             ("deny", "Deny", ("the worker is told not to take this step and goes on without it; what the card covers for good, "
                               "or until you decide otherwise, stays refused")))
# What a yes to a change or to a deletion does beside its step: the act guard goes by it (`fixtures.approved`).
_SHOWN = "Until its present stage ends, any other {} that its commands show passes too, but for what waits for you each time"
_OFTEN = "as often as the stage needs it"
_ONCE = two(("approve", "Allow once", "the command passes once, as it was sent and at the same place; any other asks again"),
            ("deny", "Deny", ("what the card names as the command stays refused on this row for good; the same step written "
                              "another way asks again")))
_PIPELINE = two(("approve", "Allow", "it may run once, on every endpoint the card counts"),
                 ("deny", "Deny", "it never runs on this entry of the scope, whichever target asks"))
# The answers whose word says what they do. A card shows beside any other what it does.
PLAIN = frozenset({"approve", "deny", "allow", "refuse", "confirm", "stop", "install", "crack", "review", "no-review", "no-answer"})


@dataclass(frozen=True, slots=True)
class Row:
    """The facts of one kind. Those from `asks` to `account` are a gate kind's; an ask has them from the kind it is
    recorded under."""
    name: str                                 # a gate kind, or the `ask` a gate records
    under: GateKind | None = None             # an ask's: the gate kind that records it, which the gate policy decides on
    # who decides: the policy, by the owner's entry; the policy, which `roe.auto_approve` may tell to approve the kind;
    # the operator alone
    decides: Literal["policy", "roe", "operator"] = "policy"
    # what waits while it is pending: the run; what asked it (a review, a repository's stages); one step, which its
    # worker goes on without; nothing; its row, either with the rows of the host's leads or its own stage alone
    holds: Literal["run", "asker", "step", "nothing", "host", "stage"] = "run"
    finishing: bool = False                   # a run that finishes still waits for it
    # it asks about what the planner proposed: no run waits for it, its opening wakes no turn of the planner's, and the
    # planner reads the decision
    proposal: bool = False
    note_answers: bool = False                # the operator's note is told as his answer
    options: Options = ()                     # what it offers the operator, stamped on its opening (`gate_ask.options`)
    answers: Options = _STEP                  # what approve and deny do where it offers none
    asks: bool = False                        # it records several asks, each a row
    unowned: str = ""                         # why an owner's `gate_policy` may not name it
    no_contact: GatePolicy = "auto_log"       # the loosest ruling on a work that contacts nothing (`modes.Contact`)
    host: bool = False                        # it is about one destination
    subjects: Literal["", "step", "build"] = ""     # a worker's own step names what it touches; `build`: a build too
    lapses: bool = False                      # a worker's approval covers one step and lapses with the stage that asked
    uses: str = "one use"                     # how often such an approval serves its step, as a session is told it
    scout: bool = False                       # a scout opens it, by a tool of its own
    unhandled: str = ""                       # whose it is where no handler opens it, and what a handler does instead
    # how the step of an ask starts, as no other gate's does, whose approval lets the command that asked run once and whose
    # denial refuses the `statements` it records on its row for good; "": it lives as its kind does
    once: str = ""
    # the fields of its credential's account row a decision writes (`gate_ask.cred_set`)
    account: Mapping[GateStatus, tuple[str, ...]] = field(default_factory=dict)

    @property
    def policy(self) -> GateKind:
        """The gate kind it is recorded as."""
        return self.under or cast("GateKind", self.name)


_ROWS = (
    # ---------------- the gate kinds
    Row("noise", decides="roe", subjects="step", answers=two(
        ("approve", "Allow", ("the worker is told it may make this noise; what the card covers for good is not asked "
                              "again on this host")),
        ("deny", "Deny", ("the worker is told not to and goes on without it; what the card covers for good stays refused "
                          "on this host until you approve it")))),
    Row("state-change", decides="roe", no_contact="deny", subjects="build", lapses=True, uses=_OFTEN, answers=(
        option_row("approve", "Allow", (f"the worker is told it may take this step. {_SHOWN.format('change')}; what the card "
                                        "covers for good, or until you decide otherwise, stays allowed"), "approved"), _STEP[1])),
    Row("state-change-own", unowned="roe.fixtures decides it, and under off its state-change entry", lapses=True, uses=_OFTEN,
        answers=two(
            ("approve", "Allow", (f"the worker is told it may make this change. {_SHOWN.format('change')}; a test account that "
                                  "is this object may be used too")),
            ("deny", "Deny", ("the worker is told not to make this change; a test account that is this object is "
                              "refused too")))),
    Row("out-of-scope", answers=two(
        ("approve", "Allow", ("the worker is told you approved it; the scope check still refuses the "
                              "destination until the scope allows it")),
        ("deny", "Deny", "the worker is told not to and goes on without it"))),
    Row("cred-use", decides="roe", no_contact="deny", account={"approved": ("status",), "denied": ("status",)}, answers=two(
        ("approve", "Allow", ("every target may use this credential, on any host in scope, unless what it was found "
                              "through is refused")),
        ("deny", "Deny", "no target uses this credential, nor what was found through it, until you allow it"))),
    Row(CAPABILITY, decides="roe", unowned=("it is decided per finding, by the operator, by a mode that approves gates or by "
                                            "roe.auto_approve"), answers=two(
        ("approve", "Allow", "every target may make test objects with what this finding allows"),
        ("deny", "Deny", "no target makes a test object with this finding, and it is not asked again"))),
    Row("new-host", decides="roe", host=True, options=(
        option_row("target", "target", "it joins scope and is promoted: a target of its own", "approved"),
        option_row("vhost", "vhost", "it joins scope as a name of the row that owns its address; where no row "
                                     "does, it is a target once placed under admission map, and an asset of the "
                                     "inventory under admission inventory", "approved"),
        option_row("leave", "leave", "it is not placed", "denied"))),
    Row("active-interaction", no_contact="block", subjects="step", lapses=True),
    Row("disclosure", subjects="step", lapses=True),
    Row("destructive", no_contact="deny", subjects="build", lapses=True, uses=_OFTEN, answers=two(
        ("approve", "Allow", (f"the worker is told it may do this. {_SHOWN.format('deletion of one object, and any change,')}; "
                              "what the card covers for good, or until you decide otherwise, stays allowed")),
        ("deny", "Deny", ("the worker is told not to and goes on without it; what the card covers for good, or until "
                          "you decide otherwise, stays refused")))),
    # a worker's own step, or the run's, asked at intervals (`rules.CHECKPOINT_EVERY`), which alone offers options
    Row("checkpoint", subjects="step", lapses=True, options=two(
        ("carry-on", "carry on", "the checkpoint is acknowledged and the run goes on"),
        ("stop", "stop", ("the run stops as on the operator's stop, the checkpoint acknowledged so "
                          "that the next run does not open on it")))),
    Row("budget", decides="operator", asks=True,
        unhandled="the coordinator's: work within the row's budgets, and hand back what is left"),
    Row("scope", decides="roe", host=True, options=two(
        ("allow", "allow", "a standing scope rule admits the destination"),
        ("refuse", "refuse", "a standing scope rule refuses the destination"))),
    Row("operator", decides="operator", asks=True),
    Row("account", decides="roe", no_contact="deny",
        account={"approved": ("account", "status"), "denied": ("account",)},      # its approval is its use's too
        unhandled="the coordinator's: record the account you created with test_account=true and fixture=<its fx-N>",
        options=two(("use", "use", "the test account is in use: by its row, then by the others once it releases it"),
                     ("refuse", "refuse", "the test account stays out of use"))),
    Row("account-exclusive", options=two(
        ("exclusive", "exclusive", "the account is one row's at a time, with its sessions"),
        ("shared", "shared", "the account stays shared"))),
    Row("promote", decides="roe", unhandled="the planner's ask: record the assets you found with record_inventory", options=two(
        ("promote", "promote", "each asset named becomes a target of its own"),
        ("leave", "leave", "none is placed"))),
    Row("pipeline", scout=True, unhandled="the harness's own ask, or opened by a scout's pipeline_start", answers=_PIPELINE),
    # an access to the target a blocked hand-back lacks, or the run's question for accounts (`gate_ask.accounts_ask`)
    Row(ACCESS, holds="nothing", unhandled="what a hand-back's blocked_on asks: ask for what is ours with an operator gate", options=two(
        ("provided", "provided", "the row's next session is told that you say it is there"),
        ("not-provided", "not provided", ("the row's next session is told so, records what needs it as a dead end that "
                                          "waits for it, and works on without it")))),
    Row(CHECK, decides="operator", holds="step", unowned="the operator alone decides a scout's check", scout=True,
        unhandled="opened by a scout's request or run_check", options=two(
            ("run", "run it", ("the harness runs this text on these hosts, for the scout of this host and any other, "
                               "a template's with other values in its variables too; another text or host asks again")),
            ("refuse", "refuse", ("it is not sent and not asked again on these hosts, until you approve it by this "
                                  "gate's opening")))),
    # ---------------- the asks that hold their row
    Row(HOLD, "operator", "operator", "host", note_answers=True, options=_hold("it goes on from where it stood")),
    Row(TARGET_BLOCK, "operator", "operator", "host", note_answers=True,        # what blocked a scout no handler started
        options=_hold("its scout runs again, told that you dealt with what blocked it")),
    Row(ATTEMPT_CEILING, "budget", holds="host", note_answers=True,
        options=_hold("it gets more attempts and runs its queued stage")),
    Row(SPAWN_BUDGET, "budget", "operator", "host", note_answers=True,
        options=_hold("it gets another spawn budget and runs its queued stage")),
    Row(STALL, "operator", "operator", "stage", note_answers=True,
        options=_hold("the queued stage runs, or the planner's stage on the row, told your note as its direction")),
    Row(FAULT, "operator", "operator", "stage", note_answers=True,
        options=_hold("its stage is tried again from the head of its chain, its retries counted anew")),
    # every family of the handler chain refused the work
    Row(BLOCKED, "operator", "operator", "stage", note_answers=True,
        options=_hold("you vouch for the work, its refusal blocks end and its stage is retried from the head of the "
                      "handler chain with your note")),
    # ---------------- the asks of the run
    Row("intake", "operator", "operator", options=two(
        ("go-on", "go on", "the run goes on as things are"), ("stop", "stop", "the run stops"))),
    Row("preflight", "operator", "operator", options=two(
        ("go-on", "go on", "the run goes on as things are"), ("stop", "stop", "the run stops"))),
    Row(GOALS, "operator", "operator", options=two(
        ("confirm", "confirm", ("runs /goal confirm on each goal the ask names that still waits for it: "
                                "they are in force and the run goes on to its seed")),
        ("stop", "stop", "the run stops; the next run asks again"))),
    Row(PROPOSED, "operator", "operator", "nothing", proposal=True, options=(
        option_row("confirm", "confirm", ("runs /goal confirm on each goal the ask names that still waits for it: they are "
                                          "in force and the run goes on until they are met"), "approved"),
        option_row("turn-down", "turn down", "each goal the ask names that still waits is withdrawn for your reason, which the "
                                             "planner reads", "denied", note=True))),
    Row(COST_CEILING, "budget", "operator", options=two(
        ("grant", "grant", "the ceiling rises by the amount offered and the run goes on"),
        ("stop", "stop", "the run stops"))),
    Row("decompose", "operator", "operator", holds="nothing", note_answers=True, options=two(
        ("queue", "queue", "the hosts beyond the cap are queued as targets of their own"),
        ("leave", "leave", "they stay unqueued"))),
    Row(RECON_COMPLETE, "operator", "operator", finishing=True, options=two(     # "Recon complete"
        ("close-out", "close out", ("the run closes out, the rest untested, what was promoted tested first; a goal "
                                    "shown with the records that answer it is declared met; with nothing left "
                                    "to test and another not met it runs /finish: that one stays as it stands")),
        ("keep-open", "keep open", "the run tests what was promoted and asks again at its end"))),
    Row(STANDSTILL, "operator", "operator", options=(        # two approve, so only `/answer` picks one of them
        option_row("finish", "finish", "runs /finish with your note: the run closes out with the goals as they stand",
                   "approved"),
        option_row("go-on", "go on", ("the ask closes and the run goes on: offered once you changed what holds it since the "
                                      "ask (reopened a row, answered a row's ask, added or reopened a goal, steered a row, "
                                      "ruled on a facet)"), "approved"),
        option_row("stop", "stop", ("runs /stop on the live run, which ends stopped; with none live the ask closes as the next "
                                    "run starts, and that run asks again if nothing changed"), "denied"))),
    # ---------------- the other asks
    Row(CHOICE, "operator", "operator", "nothing", note_answers=True),     # a blocked hand-back's, which brings its options
    Row("question", "operator", "operator", note_answers=True, options=(
        option_row("answer", "answer", "your text is the answer the asker is told", "approved", note=True),
        option_row("no-answer", "no answer", "the asker is told no answer exists and nothing is asked again", "denied"))),
    Row("tool", "operator", holds="asker", options=two(
        ("install", "install", "the host agent installs what is asked into the running pod"),
        ("refuse", "refuse", "nothing is installed"))),
    Row(CRACK, "operator", "operator", note_answers=True, options=two(
        ("crack", "crack", "the row may crack that exact target"),
        ("refuse", "refuse", "cracking the target is barred until you approve it by this gate's opening"))),
    Row(REVIEW_FAMILY, "operator", "operator", "asker", options=two(
        ("review", "review in the family", "a reviewer of the author's family reviews it"),
        ("no-review", "no review", "what the gate's step names for a denial"))),
    # the delete guard's, then the act guard's on a target whose owner's file names them (`asks`)
    Row(BULK_DELETE, "destructive", "operator", "step", answers=_ONCE, once="bulk delete: "),
    Row(DESTROY, "destructive", "operator", "step", answers=_ONCE, once="destroy: "),
    Row(STOP, "state-change", "operator", "step", answers=_ONCE, once="stop: "),
    Row(FLOOD, "noise", "operator", "step", answers=_ONCE, once="flood: "),
    Row(PIPELINE_RUN, "pipeline", "operator", "step", answers=_PIPELINE),     # a run on one seed; its approval covers one
)
TABLE: Mapping[str, Row] = MappingProxyType({r.name: r for r in _ROWS})
ONCE: Mapping[str, str] = MappingProxyType({r.name: r.once for r in _ROWS if r.once})


def of(g: Mapping[str, Any]) -> Row:
    """The row of gate `g`, a gate row or its opening event; its gate kind's where no row is its ask's."""
    return TABLE.get(str(g.get("ask"))) or TABLE[str(g.get("gate_kind") or g["kind"])]


def kinds(fact: Callable[[Row], object]) -> tuple[GateKind, ...]:
    """The gate kinds whose row `fact` holds of, in the table's order."""
    return tuple(r.policy for r in _ROWS if r.under is None and fact(r))
