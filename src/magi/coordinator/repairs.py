"""The repair of a support (`state/supports.py`): whose it is, what its stage is told, and when a network that stays down
is let go. docs/architecture/sessions.md (Pod work) tells it.

While open rows wait for a support, the row that answers for it owes a `repair`, a stage aside (`owed.KINDS`), closed or
not. It starts before every ranked row and alone: what a session did is read from a look at the pod that began after its
return (`owed.Read.looked`), and the row's own stages wait until then (`supports.keeps_back`). A row that cannot take the
repair hands it on to the oldest waiting row that can (`hand_on`). A network that more repairs than `policy.RETRIES` left
down since its loss is let go (`let_go`), and each row behind it builds a way of its own."""
from __future__ import annotations

from collections.abc import Collection, Mapping
from typing import TYPE_CHECKING, Any

from magi.mcp.worker import DRIVER
from magi.state import lifecycle as LC
from magi.state import reach as RC
from magi.state import steers as SR
from magi.state import supports as SU
from magi.state import tracks as TR
from magi.state.models import ENDED_PARKED
from magi.state.queries import map_host
from magi.state.runs import WORKING
from magi.state.text import on_lines
from magi.state.triggers import HARNESS

from . import admission as AD
from . import live_commands as LV
from . import owed as OW
from . import policy as P
from . import stages as ST
from . import tracking as TK
from .memory import Launch

if TYPE_CHECKING:
    from .loop import Coordinator

SKILL, REFS = "internal-methodology", ("pivot-ligolo-chisel",)        # the pivot's page (`reach.OWNER`)
ROWS_SHOWN = 6          # the waiting rows a text names

LOST_STEER = ("{lost}. Nothing reaches your target until it is up again, so what fails there now says nothing about the "
              "target. Go on with what needs no path to it, and build no second one. Then hand back: your row waits, and "
              "its stage starts again by itself once the path is up.")
REPAIR_STEER = ("{lost}. That is your row, and other targets wait for it. Bring the path back now, before you go on, as the "
                "attached page says. Where its job is not yours to end, hand back: a stage of your row starts with the job.")
LET_GO_STEER = ("{su} was given up: {n} repairs left the pod with no path to {net}. Nothing brings it back, so reach your "
                "target by a way of your own, as the attached page says, or record the dead end when none can be built.")
OBJECTIVE = """Bring back what other targets are worked through. Until it is up nothing starts on them.
{supports}
Find which end failed before you start anything again: the job in the pod (its output), then what it was connected to on
the host it stands on. The jobs named here are yours now, so end and start them as the page says, with the configuration,
the network and the port they had. What still stands is used and not built anew.
This stage is about the path alone. It says nothing about your target's coverage and plans no other stage: hand back with
coverage_verdict n/a, and say in the summary what failed and what you changed."""
STOP = "a TCP connect from the pod reaches a host behind each path named, or what prevents it is shown and named"


def _rows(rows: Collection[str]) -> str:
    more = f" and {len(rows) - ROWS_SHOWN} more" if len(rows) > ROWS_SHOWN else ""
    return ", ".join([*rows][:ROWS_SHOWN]) + more


def _mine(c: Coordinator, si: str) -> list[tuple[SU.Row, list[str]]]:
    """The supports rows wait for that row `si` answers for, each with those rows."""
    with c.store.borrowed() as (st, mp):
        waited = SU.waited(st, mp)
        return [(s, waited[s["id"]]) for s in SU.standing(st) if s.get("by") == si and s["id"] in waited]


def _can(c: Coordinator, read: OW.Read, si: str) -> bool:
    """Whether row `si` can be given a repair: a handler works it, and neither a hold, the operator's word nor a gate that
    a session of another stage parks on keeps it from one. A repair parked on its own gate goes on once that is decided."""
    st, row = read.st, read.rows.get(si)
    if (row is None or not AD.bound(c, si) or LC.row_held(st, row) or LC.set_aside(row) or TR.hostless(st, si)
            or TR.is_container(st, si) or TK.no_handler(c, si, st)):
        return False
    return not (LC.done(row) and OW.waived(c.store, si)) and (
        si in c.running or si not in read.gated or SR.aside(read.handlers.get(si) or {}) == "repair")


def hand_on(c: Coordinator) -> None:
    """Have each support that rows wait for answered for by a row that can take its repair: the one that does, else the
    oldest waiting one that can."""
    with c.store.borrowed() as (st, mp):
        if not (waited := SU.waited(st, mp)):
            return
        read = ST.read_of(c, st, mp)
        given = [(s, si) for s in SU.standing(st) if s["id"] in waited and not (s.get("by") and _can(c, read, s["by"]))
                 and (si := next((x for x in waited[s["id"]] if _can(c, read, x)), None)) is not None]
    for s, si in given:
        if c.apply({"kind": "support.set", "id": s["id"], "by": si}) is not None:
            c.log(f"  {si}: the repair of {s['id']} is its row's now — {s.get('by') or 'no row'} cannot take it")


def due(c: Coordinator) -> list[tuple[str, OW.Step]]:
    """The rows whose repair starts now, each with its step."""
    with c.store.borrowed() as (st, mp):
        read, order = ST.read_of(c, st, mp), c.work.order
        return [(si, s) for si in sorted(read.answering) if si not in c.running and _can(c, read, si)
                and (si not in read.gated or ST.goes_past(c, si, st))
                and (s := OW.step(read, si, order)) is not None and s.kind == "repair"]


def stage(c: Coordinator, si: str) -> Launch:
    lines = [f"- {s['id']}: {SU.lost_words(s)}. Its job in the pod is {s['job']}"
             + (f", on port {', '.join(map(str, s['ports']))}" if s["ports"] else "")
             + (f", and {', '.join(s['stands_on'])} was connected to it" if s["stands_on"] else "")
             + f". Waiting: {_rows(rows)}" for s, rows in _mine(c, si)]
    return Launch(OBJECTIVE.format(supports=on_lines(lines)), STOP, skill=SKILL, refs=REFS)


def _sets(c: Coordinator, su: str) -> list[dict[str, Any]]:
    """What was recorded of support `su`, oldest first."""
    return [e for e in c.store.log.tail(0, ("support.set",)) if e["id"] == su]


def takes(c: Coordinator, si: str) -> tuple[list[str], list[str]]:
    """(whose, which) jobs a repair session of row `si` takes over: those of the supports it answers for, from the harness
    or from the ended sessions of the rows that answered for them before."""
    mine = [s for s, _ in _mine(c, si)]
    rows = {e["by"] for s in mine for e in _sets(c, s["id"]) if e.get("by")}
    return ([DRIVER, *(x["worker_id"] for x in c.store.runs.sessions()
                       if x["role"] == "handler" and x["scope_item"] in rows and x["status"] != WORKING)],
            [s["job"] for s in mine])


def _steer(si: str, text: str, why: str, *, page: bool) -> dict[str, Any]:
    material = {"skill": SKILL, "refs": REFS} if page else {}
    return {**LV.steer_event(si, text, trigger=why, **material), "actor": HARNESS}


def lost_steers(at_work: Collection[str], mp: Mapping, was: dict, now: dict) -> list[dict[str, Any]]:
    """A steer to each row of `at_work` whose path is down in state `now` and was not in `was`, and to each that answers
    for a support that rows wait for since."""
    of, before, waited = {s["id"]: s for s in SU.standing(now)}, SU.waited(was, mp), SU.waited(now, mp)
    out = []
    for si in sorted(at_work):
        su = next((i for i in waited if i not in before and of[i].get("by") == si), None)
        if su is not None or (su := SU.down(now, mp, si)) is not None and SU.down(was, mp, si) is None:
            text = REPAIR_STEER if of[su].get("by") == si else LOST_STEER
            out.append(_steer(si, text.format(lost=f"{su}: {SU.lost_words(of[su])}"), f"{su} down", page=text is REPAIR_STEER))
    return out


def _spent(c: Coordinator, s: SU.Row, looked: int) -> list[str]:
    """The networks of support `s` that more repairs than `policy.RETRIES` left down since each was lost: stages of the
    row that answered for it then, begun after the loss and ended by position `looked` by their work. A parked one goes on."""
    sets = _sets(c, s["id"])
    lost: dict[str, int] = {}
    for e in sets:
        if e.get("nets") is not None:
            lost = {net: lost.get(net, int(e["seq"])) for net, state in e["nets"].items() if state == SU.DOWN}
    if not lost:
        return []
    begun, failed = dict[str, int](), list[int]()
    for e in c.store.log.tail(min(lost.values()), ("handler.spawn", "handler.return")):
        si = e["scope_item"]
        if e["seq"] > looked:
            break
        at = begun.pop(si, None)
        if e["kind"] == "handler.return":
            failed += [at] if at is not None and e.get("cause") == "work" and e.get("ending") != ENDED_PARKED else []
        elif e.get("reason") == "repair" and si == next((x["by"] for x in reversed(sets) if x.get("by") and x["seq"] < e["seq"]), None):
            begun[si] = int(e["seq"])
    return [net for net, at in lost.items() if P.retries_spent(sum(x > at for x in failed))]


def let_go(c: Coordinator, looked: int) -> None:
    """Take out of each support the networks its repairs left down (`_spent`), as a look that began at position `looked`
    still showed them, and tell the rows that waited there, in one write. What the map says of their reach goes with it."""
    with c.store.borrowed() as (st, mp):
        made = [(s, gone, _told(st, mp, s, gone)) for s in SU.standing(st)
                if SU.DOWN in s["nets"].values() and (gone := _spent(c, s, looked))]
    for s, gone, (rows, told) in made:
        text = (f"{s['id']} is given up: {P.RETRIES + 1} repairs left the pod with no path to {', '.join(gone)}. "
                f"{len(rows)} row(s) that waited for it go on without: {_rows(rows) or 'none'}")
        if c.apply_many([{"kind": "support.set", "id": s["id"], "nets": {n: x for n, x in s["nets"].items() if n not in gone}},
                         *told, {"kind": "journal", "category": "infra", "text": text}]) is not None:
            c.log(f"  {text}")


def _told(st: dict, mp: Any, s: SU.Row, gone: Collection[str]) -> tuple[list[str], list[dict[str, Any]]]:
    """(the rows that waited for the networks `gone` of support `s` alone, what is recorded for them): `unrouted` on each
    map host held to be reached, and a steer to each row that still has work."""
    now = SU.after(st, [{**s, "nets": {n: x for n, x in s["nets"].items() if n not in gone}}])
    rows = [si for si in SU.waited(st, mp).get(s["id"], ()) if SU.down(now, mp, si) is None]
    hosts = {h["host"]: None for si in rows if (r := RC.recorded(h := map_host(mp, si))) is not None and h and r.positive}
    of = {r["scope_item"]: r for r in st["coverage"]}
    text = LET_GO_STEER.format(su=s["id"], n=P.RETRIES + 1, net=", ".join(gone))
    return rows, [
        *({"kind": "map.upsert_host", "host": h, "facts": [f"{RC.FACT}={RC.UNROUTED}|{s['id']}, which carried it, was given up"],
           "source": "coordinator: support", "confidence": "high"} for h in hosts),
        *(_steer(si, text, f"{s['id']} given up", page=True) for si in rows if not of[si].get("carried_verdict"))]
