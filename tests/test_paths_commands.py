"""Every registry command run once on a seeded engagement, with arguments derived from its arguments model: no run
live, a run live, and a lock holder that is no run. Asserted is `docs/security.md`'s I2, O3, O6 and R1, never what
a command says: it runs or is refused with a sentence, what it records is admitted by the kinds table, each request
is applied by the holder's next pass or lapses, and every ledger replays to its snapshot."""
from __future__ import annotations

import shutil
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fixtures import commands as FX
from fixtures.coordinator import FakeControl, coordinator, idle_runtime, in_flight
from fixtures.engyaml import edit_doc
from fixtures.frozen import frozen_cfg
from fixtures.heartbeat import live_heartbeat
from fixtures.ledger_seed import REPO, private
from fixtures.paths import (
    BURST,
    R5,
    R7,
    R9,
    WORKER,
    head,
    opening,
    recorded,
    replays,
    seeded_root,
    unadmitted,
)
from fixtures.pod import FakePods

from magi.commands import REGISTRY, CommandError, Ctx, execute
from magi.commands import ops as OPS
from magi.commands.core import Command, Param
from magi.commands.runs import RunManager
from magi.coordinator.lock import CoordinatorLock
from magi.runtime import health as H
from magi.state import EventStore
from magi.state import facets as FC
from magi.state import requests as RQ
from magi.state.tracks import coverage_row

fakes = FX.fakes  # the shared fixture of fixtures.commands, named here for pytest

NO_RUN, LIVE, ALONE = "no run", "a run live", "a holder that is no run"
SAID = "the operator's reason, given for the check"


def _facet(d: Path, raw: dict[str, Any]) -> str:
    """The first facet of the row the command targets."""
    with private(d) as s:
        return FC.of(coverage_row(s.state, raw["target"]))[0]["id"]


# An argument whose value no model gives, by its name: what it names in the seeded engagement (a callable reads it
# from the engagement and the arguments derived before it).
BY_NAME: dict[str, Any] = {
    "id": _facet,
    "hops": "1",                          # the chain link R6 -> R5
    "host": "api.other.example",
    "entry": "10.0.0.20",
    "asn": "AS64496",
    "name": "app.box1.lab",
    "slug": "logic",
    "work": "flag-hunt",
    "owner": "lab",
    "row": R5,
    "seed": R5,
    "creds": "token api-admin:s3cr:et",
    "engagement": "labs/other",
    "option": "answer",
}


def _archived(root: Path, _d: Path) -> str:
    return next(f"labs/{p.name}" for p in (root / "_archive" / "labs").iterdir())


def _is(value: Any) -> Callable[[Path, Path], Any]:
    return lambda _r, _d: value


# A command whose argument names a particular record (deny ends R9's standing approval, by its opening) or takes a
# shape no model states.
BY_COMMAND: dict[str, dict[str, Callable[[Path, Path], Any]]] = {
    "deny": {"target": _is(R9), "opening": lambda _r, d: opening(d, R9, BURST)},
    "met": {"fact": _is("signing_key"), "on": _is(R5)},
    "close": {"verdict": _is("clean")},
    "set": {"key": _is("budgets.max_concurrent_handlers"), "value": _is("4")},
    "stage": {"target": _is(R7), "text": _is("map the admin panel --stop it is mapped")},
    "scope-remove": {"entry": _is("host:10.0.0.9")},
    "open-surface": {"target": _is(REPO)},
    "new": {"slug": _is("box2")},
    "restore": {"name": _archived},
    "delete-archived": {"name": _archived},
}


@pytest.fixture(scope="module")
def template(tmp_path_factory) -> Path:
    root = tmp_path_factory.mktemp("paths") / "engagements"
    seeded_root(root)
    return root


def _ctx(cmd: Command, root: Path, d: Path) -> Ctx:
    """The operator's context of `cmd` as the CLI builds it (a root command's names no engagement)."""
    return Ctx(root=root, eng_dir=None if cmd.root else d, source="cli", runs=RunManager(), cfg=frozen_cfg,
               docker=lambda: None, pods_for=FakePods)


def _available(cmd: Command, root: Path, d: Path) -> tuple[bool, str]:
    ctx = _ctx(cmd, root, d)
    try:
        return cmd.available(ctx)
    finally:
        ctx.close()


def _offered(cmd: Command, ctx: Ctx) -> dict[str, list[str]]:
    try:
        return cmd.choices(ctx) if cmd.available(ctx)[0] else {}
    except CommandError:
        return {}


def _value(slug: str, p: Param, offered: dict[str, list[str]], root: Path, d: Path, raw: dict[str, Any]) -> Any:
    """The value of argument `p` of command `slug`, or None to leave it at its default."""
    if (pick := BY_COMMAND.get(slug, {}).get(p.name)) is not None:
        return pick(root, d)
    if offered.get(p.name):
        return offered[p.name][0]
    if p.kind == "bool" or not (p.required or p.positional):
        return None
    if p.kind == "choice":
        return p.choices[0]
    if p.kind == "file":
        (d / p.files).mkdir(exist_ok=True)
        (d / p.files / f"{p.name}.conf").write_text("client\nremote 10.10.10.10 1194\n")
        return f"{p.name}.conf"
    if p.name in BY_NAME:
        return BY_NAME[p.name](d, raw) if callable(BY_NAME[p.name]) else BY_NAME[p.name]
    if p.kind in ("int", "float"):
        return 1
    return [SAID] if p.kind == "list" else SAID


def _confirm(cmd: Command, ctx: Ctx, raw: dict[str, Any]) -> str | None:
    """What the operator types to confirm `cmd` with `raw`: `yes`, or the typed text its arguments ask."""
    try:
        args = cmd.parse({k: v for k, v in raw.items() if not (isinstance(v, str) and v.endswith(".conf"))})
    except CommandError:
        return None
    level = cmd.level(args)
    return (cmd.typed(ctx, args) if cmd.typed else None) if level == "typed" else "yes" if level == "confirm" else None


def _named(cmd: Command, ctx: Ctx, root: Path, d: Path) -> dict[str, Any]:
    """Arguments of `cmd` as a form fills them in, a naming argument taking a candidate the command takes after those
    before it. `met` gets neither `on`, `fact` nor `cred`."""
    raw: dict[str, Any] = {}
    for p in cmd.params:
        if cmd.slug == "met" and p.name in ("on", "fact", "cred"):
            continue
        if not p.of:
            if (v := _value(cmd.slug, p, {}, root, d, raw)) is not None:
                raw[p.name] = v
        elif taken := [c.value for c in cmd.candidates(ctx, p.name, raw) if not c.why]:
            named = str(BY_COMMAND.get(cmd.slug, {}).get(p.name, _is(None))(root, d))
            pick = named if named in taken else taken[0]
            raw[p.name] = [pick] if p.kind == "list" else pick
    return raw


def test_an_action_is_offered_at_the_most_specific_thing_it_names_and_at_no_other():
    """What names a thing within a target is not offered on the target; an argument names each place."""
    at = {slug: cmd.at for slug, cmd in REGISTRY.items()}
    assert {s for s, on in at.items() if "gate" in on} == {"approve", "answer", "deny"}
    assert {s for s, on in at.items() if "opening" in on} == {"approve", "deny"}
    assert {s for s, on in at.items() if "facet" in on} == {"facet-accept", "facet-refuse", "facet-rule-out", "facet-reopen"}
    assert {s for s, on in at.items() if "worker" in on} == {"cancel", "budget"}
    assert not any(at[s] for s in ("goal-add", "order", "steer!"))
    assert all(on.keys() == {"row"} for on in at.values() if "row" in on)
    assert all(thing in {p.name: p.of for p in REGISTRY[s].params}[arg] for s, on in at.items() for thing, arg in on.items())


@pytest.mark.parametrize("slug", sorted(slug for slug, cmd in REGISTRY.items() if any(p.of for p in cmd.params)))
def test_what_a_form_offers_for_an_argument_is_what_its_command_takes(tmp_path, fakes, template, slug):
    """The reader's taken values are those the availability lists, and the command runs with the first of each."""
    root = tmp_path / "engagements"
    shutil.copytree(template, root)
    d, cmd = root / "labs" / "box1", REGISTRY[slug]
    with edit_doc(d) as doc:
        doc["scope"]["in"].append({"kind": "host", "value": "shop.box1.lab"})
    with EventStore(d) as s:
        s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": "shop.box1.lab", "source": "new-host",
                 "vhost_of": R7}, actor="coordinator")
        s.apply({"kind": "finding.add", "title": "anonymous ftp", "severity": "medium", "scope_item": R7,
                 "draft": "findings/10.0.0.7-ftp.md", "artifact": "evidence/ftp.txt", "root_cause": "anonymous-ftp-write"})
        s.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept"})
        if slug == "prioritise-clear":
            s.apply({"kind": "coverage.set", "scope_item": R7, "prioritised": True}, actor="operator")
    if cmd.requires is OPS._with_workers:
        live_heartbeat(d, "running", running=(R5,))
    if slug == "runtime-end-cooldown":
        fakes.setattr(H, "read_runners", lambda _client, _cfg: H.Records(
            cooling={"mistral": H.Cooling("mistral", "outage", time.time() + 600, "")}, read=True))
    ctx = _ctx(cmd, root, d)
    try:
        for name, listed in _offered(cmd, ctx).items():
            assert {c.value for c in cmd.candidates(ctx, name) if not c.why} == set(listed), name
        raw = _named(cmd, ctx, root, d)
        if slug == "lead-settle":                   # which takes a lead of no target: `tests/test_lead_settle.py`
            return
        assert not [p.name for p in cmd.params if p.of and p.required and p.name not in raw]
        assert cmd.parse(raw)
        if cmd.available(ctx)[0]:
            execute(ctx, slug, raw, confirm=_confirm(cmd, ctx, raw))
    finally:
        ctx.close()


class _InFlight:
    """The task of a session in flight, as far as the coordinator's cancel reads it."""

    def __init__(self, name: str) -> None:
        self.name, self.cut = name, False

    def get_name(self) -> str:
        return self.name

    def done(self) -> bool:
        return self.cut

    def cancel(self) -> bool:
        self.cut = True
        return True


def _started(c: Any, si: str) -> None:
    """The live run `c` works the start row `si` holds (the template's): its control and its task in flight."""
    [start] = c.store.log.events(kinds=("handler.spawn",))
    assert (start["scope_item"], start["worker_id"]) == (si, WORKER)
    c.controls[f"handler:{si}"] = FakeControl(spawn=start["seq"])
    in_flight(c, si, _InFlight(f"handler:{si}"))


def _next_pass(d: Path, holder: Any) -> None:
    """The lock holder's next pass reads the requests: the live run's, else the first of a run started now."""
    c = holder or coordinator(d, idle_runtime())
    try:
        c.poll_commands()
    finally:
        c.close()


@pytest.mark.parametrize("state", (NO_RUN, LIVE, ALONE))
@pytest.mark.parametrize("slug", sorted(REGISTRY.keys() - {"gateway-keep"}))      # which never returns: `tests/test_gateway_rules.py`
def test_every_command_answers_records_what_the_table_admits_and_leaves_no_request_open(tmp_path, fakes, template,
                                                                                         slug, state):
    root = tmp_path / "engagements"
    shutil.copytree(template, root)
    d = root / "labs" / "box1"
    cmd = REGISTRY[slug]
    holder, alone = None, CoordinatorLock(d, runs=False)
    if state == LIVE:
        live_heartbeat(d, "running", running=(R5,))
        holder = coordinator(d, idle_runtime())
        _started(holder, R5)
    elif state == ALONE:
        before = _available(cmd, root, d)
        alone.acquire()
        assert _available(cmd, root, d) == before, "a holder that is no run is no run live"
    if not _available(cmd, root, d)[0]:
        fakes.setattr(FakePods, "status_of", "running")      # the pod state in which it runs, when one is
        if not _available(cmd, root, d)[0]:
            fakes.setattr(FakePods, "status_of", "absent")
    after = head(d)
    ctx = _ctx(cmd, root, d)
    offered = _offered(cmd, ctx)
    raw: dict[str, Any] = {}
    for p in cmd.params:
        if (v := _value(slug, p, offered, root, d, raw)) is not None:
            raw[p.name] = v
    try:
        execute(ctx, slug, raw, confirm=_confirm(cmd, ctx, raw))
    except CommandError as e:
        assert str(e).strip(), "a refusal says why"
        assert not isinstance(e.__cause__, RuntimeError), f"a programming fault, not a refusal: {e.__cause__!r}"
    finally:
        ctx.close()
        if state == ALONE:
            alone.release()
    if (d / "magi.db").exists():
        mine = recorded(d, after)
        assert unadmitted(mine) == []
        _next_pass(d, holder)
        with EventStore(d) as s:
            left = [(r.at, r.word, r.state, r.refusal) for e in mine if e["kind"] == "request"
                    if (r := s.projected(RQ.REQUESTS).get(e["seq"])) is not None and r.state not in ("applied", "lapsed")]
        assert left == [], "a request the holder's next pass neither applied nor let lapse"
    elif holder is not None:
        holder.close()
    assert replays(root) == []
