"""A coordinator under which the stages the planner writes take effect, and the stages and hand-backs its tests
script."""
from fixtures.coordinator import DELIV, SI, FakePlanner, FakeRuntime, coordinator, own_cfg
from fixtures.ledger_seed import journal_of, planned

from magi.coordinator.loop import Coordinator

NEXT = "Escalate from the foothold to the domain controller"
RETIRED = {"status": "retired"}


def _restarts(d) -> list[dict]:
    """The `target` journal entries about row SI: one per start the planner staged nothing for."""
    return [e for e in journal_of(d, "target") if e.get("scope_item") == SI]


OTHER = "10.0.0.6"
OBJECTIVE, STOP = "Fingerprint the admin panel behind the login", "its framework and version known"

PARKED = {"status": "parked", "gate": ("state-change", "write a marker")}


def _staged(store, si: str = SI, **fields) -> int:
    """The planner's stage of row `si`, as its turn records it; the ledger position it was recorded after."""
    return planned(store, si, objective=OBJECTIVE, stop_condition=STOP, **fields)[0]


def _directed(d, rt: FakeRuntime, planner: FakePlanner | None = None) -> Coordinator:
    """A coordinator under which a stage the planner writes takes effect. The default `planner` is one whose turns do
    nothing."""
    own_cfg(rt).setdefault("coordinator", {}).update(planner_session="direct", planner_directs=["stage"])
    return coordinator(d, rt, DELIV, planner=FakePlanner() if planner is None else planner)


def _read(store) -> None:
    """A turn of the planner that read up to the ledger's head and answered."""
    n = store.state["last_seq"]
    store.apply({"kind": "planner.turn", "cause": "handback", "seen_to": n, "read_to": n, "started_at": n, "answered": True})
