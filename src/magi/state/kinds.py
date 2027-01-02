"""Every event kind's class, its writers and its tags: the one table of the ledger's kinds.

- **term**: what the engagement is allowed and asked to do: its scope, settings, goals and orders.
- **fact**: what its writer observed, judged or produced, true whatever the run does next.
- **claim**: a record about operational state (a lease, a booking, a fixture) that needs no pass to admit it.
- **request**: an ask or a decision addressed to the run; what a pass decides changes only once one admits it.
- **control**: the run's own decision. Its one writer is the coordinator's pass, under its grant
  (`EventStore.grant`); others ask for control by a request. A new control kind needs the operator's word.

docs/architecture/ledger.md ("Who records what") tells how writers and layers are enforced.
`tests/ledger_pins/control_writers.txt` pins the files that build a control event."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from functools import cache

TERM, FACT, CLAIM, REQUEST, CONTROL = "term", "fact", "claim", "request", "control"
TERMS, KNOWLEDGE, OPERATIONS = "terms", "knowledge", "operations"
# each class's layer, the layers in their order: a layer reads those before it
LAYERS: dict[str, str] = {TERM: TERMS, FACT: KNOWLEDGE, CLAIM: OPERATIONS, REQUEST: OPERATIONS, CONTROL: OPERATIONS}
ORDER: tuple[str, ...] = (TERMS, KNOWLEDGE, OPERATIONS)
COORDINATOR, OPERATOR, PLANNER, WORKER = "coordinator", "operator", "planner", "worker"
# The tags, which readers name instead of a list of kinds. First, what an ingest yields, never a finding, a
# credential or a gate: it comes by the thousand, so a view that needs none leaves it out of its read.
OBSERVATION = "observation"
INTEL = "intel"               # what the other rows of a host are told of (`state/intel.py`)
# what a resumed session that begins a stage is told others recorded since its last turn: on its row, and of the goals
# and the rank, which name no row
SINCE_ROW, SINCE_GOAL = "since-row", "since-goal"
GAINED = "gained"             # what a row gained since the planner last read it (`views.planner.reading`)


@dataclass(frozen=True)
class Kind:
    """One event kind. `writers` are the only actors that may record it, as `fold.registry.writer` names them:
    any `worker:<id>` is `worker`, and all but the operator, the planner and the workers are `coordinator`."""
    name: str
    cls: str
    writers: frozenset[str]
    tags: frozenset[str] = frozenset()

    @property
    def layer(self) -> str:
        """The layer of the kind's class: its fold writes only sections of it, its hooks read it and those
        before it."""
        return LAYERS[self.cls]


def _k(name: str, cls: str, *writers: str, tags: Iterable[str] = ()) -> Kind:
    return Kind(name, cls, frozenset(writers), frozenset(tags))


_C, _O, _P, _W = COORDINATOR, OPERATOR, PLANNER, WORKER

TABLE: tuple[Kind, ...] = (
    # control: who runs, what is next, what is held, decided, closed or delivered
    _k("coverage.seed", CONTROL, _C),
    _k("coverage.set", CONTROL, _C, _O, tags=(SINCE_ROW,)),
    _k("coverage.close", CONTROL, _C, _O),     # the operator's: `/close`'s request, on a row ruled out whole
    _k("coverage.carry", CONTROL, _C),
    _k("coverage.decompose", CONTROL, _C),
    _k("coverage.tracks", CONTROL, _C, _P, _O),
    _k("coverage.scouted", CONTROL, _C),
    _k("coverage.review", CONTROL, _C, tags=(SINCE_ROW,)),
    _k("coverage.revisit", CONTROL, _C),     # the pass's reopen of a done row (`models.RevisitReason`)
    _k("stage.set", CONTROL, _C),
    _k("target.memory", CONTROL, _C),
    _k("handler.spawn", CONTROL, _C, tags=(GAINED,)),
    _k("handler.return", CONTROL, _C, tags=(GAINED,)),
    _k("helper.return", CONTROL, _C, tags=(SINCE_ROW,)),
    _k("hop", CONTROL, _C),
    _k("gate.decide", CONTROL, _C, _O),
    _k("gate.close", CONTROL, _C, _O),
    _k("checkpoint", CONTROL, _C),
    _k("guardrail.add", CONTROL, _C),
    _k("guardrail.release", CONTROL, _C),
    _k("account.release", CONTROL, _C),
    _k("listener.release", CONTROL, _C),
    _k("support.end", CONTROL, _C, _O),     # the operator's: `/cancel su-N`
    _k("receipt", CONTROL, _C),
    _k("notice", CONTROL, _C),
    _k("run.end", CONTROL, _C),
    _k("run.stop", CONTROL, _C, _O),
    _k("run.idle", CONTROL, _C),
    _k("facet.stall", CONTROL, _C),
    _k("facet.open", CONTROL, _C, tags=(SINCE_ROW, GAINED)),
    _k("facet.withdraw", CONTROL, _C, tags=(SINCE_ROW,)),
    _k("planner.turn", CONTROL, _C),
    # requests: asks and decisions addressed to the run
    _k("request", REQUEST, _O, _P),
    _k("handler.ask", REQUEST, _W),
    _k("gate.open", REQUEST, _C, _O, _P, _W, tags=(GAINED,)),    # the operator's: his /approve or /deny --opening
    _k("steer", REQUEST, _C, _O, _P),
    _k("coverage.stage", REQUEST, _O, _P, tags=(SINCE_ROW, GAINED)),
    _k("coverage.queue", REQUEST, _P),
    _k("handler.end", REQUEST, _O, _P),
    _k("finish", REQUEST, _O),
    _k("finish.withdraw", REQUEST, _O),
    _k("lead.pick", REQUEST, _O, tags=(SINCE_ROW,)),     # opens the lead's row, which `recon` lets no other event do
    _k("facet.rule", REQUEST, _O, _P, tags=(SINCE_ROW, GAINED)),
    _k("facet.rank", REQUEST, _O, _P, tags=(SINCE_GOAL,)),
    _k("cleanup.waive", REQUEST, _O),
    _k("scope.rule", REQUEST, _C, _O),
    _k("scope.rule_remove", REQUEST, _O),
    _k("goal.met", REQUEST, _O, _P, tags=(SINCE_GOAL,)),
    _k("goal.withdraw", REQUEST, _P),     # the planner's withdrawal of a goal, asked of the pass
    _k("goal.records", REQUEST, _P),      # the records it names for each goal, which the operator is asked on
    # claims: records about operational state, admitted by their hooks in the write
    _k("gate.use", CLAIM, _C, _W),
    _k("account.lease", CLAIM, _C, _W),
    _k("account.set", CLAIM, _C, _O, _W),      # a worker's: `common`, `renewed` only
    _k("listener.alloc", CLAIM, _C, _W),
    _k("support.set", CLAIM, _C),
    _k("helper.spawn", CLAIM, _C, _W),         # a handler's booking for its own row; the coordinator's of a research
    _k("fixture.add", CLAIM, _W, tags=(INTEL,)),
    _k("cleanup.add", CLAIM, _W, tags=(INTEL,)),
    _k("cleanup.set", CLAIM, _C, _W),
    _k("session.read", CLAIM, _C, _W),         # a worker's: the terms its session's calls decide by only
    # facts: what a writer observed, judged or produced. The coordinator records the tools' observations through the
    # pipeline driver's ingest (ADR-0036)
    _k("map.upsert_host", FACT, _C, _W, tags=(OBSERVATION, INTEL)),
    _k("map.upsert_component", FACT, _C, _W, tags=(OBSERVATION, INTEL)),
    _k("inventory.upsert", FACT, _C, _W, tags=(OBSERVATION,)),
    _k("directory.upsert", FACT, _C, _W, tags=(OBSERVATION,)),
    _k("shares.upsert", FACT, _C, _W, tags=(OBSERVATION,)),
    _k("artifact.recorded", FACT, _C, _W),
    _k("endpoints.read", FACT, _C, _W),
    _k("pipeline.run", FACT, _C, _W),
    _k("attempt", FACT, _W, tags=(GAINED,)),
    _k("facet.answer", FACT, _W, tags=(SINCE_ROW, GAINED)),
    _k("facet.waive", FACT, _W, tags=(SINCE_ROW, GAINED)),
    _k("deadend.add", FACT, _W, tags=(GAINED,)),
    _k("chainlink", FACT, _W),
    _k("cred.use", FACT, _W),
    _k("login.try", FACT, _C, _W),     # logins counted before they are sent, which its own admission holds to a limit
    _k("login.seen", FACT, _C, _W, tags=(OBSERVATION, INTEL, GAINED)),
    _k("finding.report", FACT, _W),
    _k("report.summary", FACT, _W),
    _k("cred.set", FACT, _C, _W, tags=(INTEL, GAINED)),
    _k("finding.add", FACT, _C, _W, tags=(INTEL, GAINED)),
    _k("finding.lead", FACT, _O),
    _k("lead.add", FACT, _O, _P, _W, tags=(INTEL, SINCE_ROW, GAINED)),
    _k("lead.picked", FACT, _O),     # brought by his `lead.pick`: whose the lead is, and that he picked it
    _k("finding.review", FACT, _C, _O, tags=(GAINED,)),     # the operator's: his rating of an accepted finding, his send-back
    _k("finding.proof", FACT, _C),
    _k("finding.promote", FACT, _C),
    _k("draft.version", FACT, _C),
    _k("deliverable.review", FACT, _C),
    _k("surface.notes", FACT, _C),
    _k("deadend.meet", FACT, _C, _O, _P, _W),     # the coordinator's: a right, a port or a scope a condition waits for
    _k("deadend.condition", FACT, _P),
    _k("deadend.lift", FACT, _O),
    _k("picture.set", FACT, _P),
    _k("picture.reset", FACT, _O),
    _k("message", FACT, _O),     # that the thread took it, which no pass admits: a lead may name it as its basis
    _k("journal", FACT, _C, _O, _W),
    _k("scope.counted", FACT, _C, _W),     # the hosts ctf auto-scope counted for a call; the pass's rule follows
    _k("rule.refused", FACT, _W),     # that a rule of engagement refused a session's call, which the client's report counts
    _k("run.start", FACT, _C),     # what runs the run, which no pass decides
    # terms: what the engagement is allowed and asked to do
    _k("engagement.init", TERM, _C),
    _k("scope.add", TERM, _C, _O),
    _k("scope.remove", TERM, _C, _O),
    _k("setting.set", TERM, _C, _O),
    _k("goal.set", TERM, _C, _O, _P, tags=(SINCE_GOAL,)),
    _k("goal.confirm", TERM, _O, tags=(SINCE_GOAL,)),
    _k("order.add", TERM, _C, _O, _P, tags=(GAINED,)),
    _k("order.withdraw", TERM, _C, _O),
)

KINDS: dict[str, Kind] = {k.name: k for k in TABLE}


@cache
def granted() -> frozenset[str]:
    """The kinds only a write under the pass's grant records: the control class."""
    return frozenset(k.name for k in TABLE if k.cls == CONTROL)


@cache
def tagged(tag: str) -> frozenset[str]:
    """The kinds that carry `tag`."""
    return frozenset(k.name for k in TABLE if tag in k.tags)
