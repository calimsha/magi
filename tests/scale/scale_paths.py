"""The hot paths of the scale gate. Each function takes an `Env` and returns a `Path_`, whose `call` is the work of one
trigger: an event applied, a tick, a lens, a check of a tool call, a web read. `measure` counts that work once, after a
warm-up call; the gate compares the counts at two scales."""
import asyncio
import re
import shutil
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import scale_seed as SS
from fixtures.frozen import frozen_cfg
from fixtures.ledger_seed import session_opened
from fixtures.tuned import tuned
from scale_work import Work

from magi.state import EventStore
from magi.state.models import Stamp
from magi.state.views import viewed


class Env:
    """A private copy of a built engagements root at one scale. `hosts` are the hosts the seed made; the first `n["rows"]` of
    them are rows."""

    def __init__(self, root: Path, scale: int) -> None:
        self.root, self.scale = root, scale
        self.d = root / SS.ENGAGEMENT
        self.n = SS.counts(scale)
        self.hosts = [SS.host(i) for i in range(self.n["hosts"])]
        self._store: EventStore | None = None
        self.cleanups: list[Callable[[], None]] = []

    @property
    def store(self) -> EventStore:
        if self._store is None:
            self._store = EventStore(self.d)
            _ = self._store.state                  # the process cache, warm
        return self._store

    def close(self) -> None:
        for fn in reversed(self.cleanups):
            fn()
        if self._store is not None:
            self._store.close()


@dataclass
class Path_:
    """`call(i)` is the i-th use of a path, `before(i)` and `after(i)` the uncounted work around it. The apply paths use a
    fresh row or key each time."""
    call: Callable[[int], object]
    before: Callable[[int], object] | None = None
    after: Callable[[int], object] | None = None


def measure(path: Path_, whole: bool = False) -> Counter:
    """The work of the second use of `path`: the first warms what is built once. `whole` is `Work`'s."""
    out = Counter()
    for i in (0, 1):
        if path.before:
            path.before(i)
        if i == 1:
            with Work(whole) as out:
                path.call(i)
        else:
            path.call(i)
        if path.after:
            path.after(i)
    return out


# ---------------------------------------------------------------- one event applied

def _apply(env: Env, event: Callable[[int], dict], *, actor: str | None = None, before=None, after=None) -> Path_:
    s = env.store
    return Path_(lambda i: s.apply(event(i), actor=actor),
                 (lambda i: s.apply_many(before(i), actor=actor)) if before else None,
                 (lambda i: s.apply(after(i), actor=actor)) if after else None)


def apply_map_upsert_host_new(env):
    return _apply(env, lambda i: {"kind": "map.upsert_host", "host": f"10.200.{i % 250}.{i // 250 % 250 + 1}",
                                  "ports": ["22/tcp:ssh"], "facts": ["os=linux|b"]}, actor="coordinator")


def apply_map_upsert_host_existing(env):
    return _apply(env, lambda i: {"kind": "map.upsert_host", "host": env.hosts[env.n["rows"] + 5 + i],
                                  "ports": [f"{9000 + i}/tcp:http"], "facts": [f"k{i}=v|x"]}, actor="coordinator")


def apply_inventory_upsert(env):
    return _apply(env, lambda i: {"kind": "inventory.upsert", "asset": f"new{i}.corp.example.com",
                                  "resolves_to": [env.hosts[i]], "sources": ["dns"]}, actor="coordinator")


def apply_coverage_seed(env):
    return _apply(env, lambda i: {"kind": "coverage.seed", "items": [env.hosts[env.n["rows"] + 100 + i]]})


def apply_coverage_close(env):
    return _apply(env, lambda i: {"kind": "coverage.close", "scope_item": env.hosts[env.n["rows"] - 1 - i],
                                  "state": "covered", "verdict": "clean", "note": "x"})


def apply_finding_add_new(env):
    return _apply(env, lambda i: {"kind": "finding.add", "title": f"nf{i}", "severity": "high",
                                  "draft": f"findings/nf{i}.md", "artifact": f"evidence/nf{i}.txt",
                                  "scope_item": env.hosts[7], "root_cause": f"nrc{i}"})


def apply_finding_add_instance(env):
    env.store.apply({"kind": "finding.add", "title": "base", "severity": "high", "draft": "findings/base.md",
                     "artifact": "evidence/base.txt", "scope_item": env.hosts[7], "root_cause": "base-rc"})
    return _apply(env, lambda i: {"kind": "finding.add", "title": f"ni{i}", "severity": "medium",
                                  "draft": f"findings/ni{i}.md", "artifact": f"evidence/ni{i}.txt",
                                  "scope_item": env.hosts[7], "root_cause": "base-rc", "affected": f"/z{i}"})


def _gate(env, i):
    return {"kind": "gate.open", "scope_item": env.hosts[env.n["rows"] - 1 - i], "gate_kind": "state-change",
            "next_step": f"bench step {i}"}


def apply_gate_open(env):
    return _apply(env, lambda i: _gate(env, i))


def apply_gate_decide(env):
    s = env.store
    return Path_(lambda i: s.apply({"kind": "gate.decide", "scope_item": env.hosts[env.n["rows"] - 1 - i],
                                    "status": "approved", "next_step": f"bench step {i}"}, actor="operator"),
                 lambda i: s.apply(_gate(env, i)))


def _bulk(env, i):
    return {"kind": "gate.open", "scope_item": env.hosts[env.n["rows"] - 1 - i], "gate_kind": "destructive",
            "next_step": f"bulk delete: DELETE FROM bench{i}", "ask": "bulk-delete",
            "facts": {"statements": [f"DELETE FROM bench{i}"]}}


def apply_gate_use(env):
    """The use of an approved bulk delete: the admission counts the approvals of its gate left unused."""
    s = env.store

    def approve(i):
        s.apply(_bulk(env, i))
        s.apply({"kind": "gate.decide", "scope_item": _bulk(env, i)["scope_item"], "status": "approved",
                 "next_step": _bulk(env, i)["next_step"]}, actor="operator")
    return Path_(lambda i: s.apply({"kind": "gate.use", "scope_item": _bulk(env, i)["scope_item"],
                                    "next_step": _bulk(env, i)["next_step"]}), approve)


def apply_cred_set_new(env):
    return _apply(env, lambda i: {"kind": "cred.set", "cred": f"evidence/creds/b{i}.password", "type": "password",
                                  "username": f"bu{i}", "found_on": env.hosts[3], "suspected_on": [env.hosts[9]]})


def apply_cred_set_existing(env):
    return _apply(env, lambda i: {"kind": "cred.set", "cred": f"evidence/creds/u{i}.password",
                                  "suspected_on": [env.hosts[i + 2]]})


def _row(env, i):
    return env.hosts[3 + i * 3]            # rows without a handler (the seed worked every tenth)


def apply_handler_spawn(env):
    s = env.store
    spawn = lambda i: {"kind": "handler.spawn", "scope_item": _row(env, i), "objective": "o", "stop_condition": "s",
                       "worker_id": f"worker:b{i}", "session_id": f"bs{i}"}
    return Path_(lambda i: s.apply(spawn(i)),
                 after=lambda i: s.apply({"kind": "handler.return", "scope_item": _row(env, i), "status": "idle",
                                          "session_id": f"bs{i}"}))


def apply_handler_return(env):
    s = env.store
    return Path_(lambda i: s.apply({"kind": "handler.return", "scope_item": _row(env, i), "status": "idle",
                                    "work_calls": 2, "summary": "x", "session_id": f"bs{i}"}),
                 lambda i: s.apply({"kind": "handler.spawn", "scope_item": _row(env, i), "objective": "o",
                                    "stop_condition": "s", "worker_id": f"worker:b{i}", "session_id": f"bs{i}"}))


def _spend(env) -> None:
    """Spend one row's stage, by a hand-back that names no next one after a gate's answer reached it: from then on the
    admission of every resume asks the projection of the sessions (`fold/handlers.py::_resume_as_recorded`)."""
    si = env.hosts[101]
    env.store.apply_many([
        {"kind": "handler.spawn", "scope_item": si, "objective": "o", "stop_condition": "s", "worker_id": "worker:spent",
         "session_id": "spent", "authored": 1},
        {"kind": "gate.open", "scope_item": si, "gate_kind": "state-change", "next_step": "spend"},
        {"kind": "gate.decide", "scope_item": si, "next_step": "spend", "status": "approved"}])
    at = env.store.state["last_seq"]
    env.store.apply_many([
        {"kind": "session.read", "scope_item": si, "worker_id": "worker:spent", "upto": at, "told": {"spend": at}},
        {"kind": "handler.return", "scope_item": si, "status": "idle", "ending": "handback", "cause": "work",
         "session_id": "spent"}])


def _resume(env, i):
    return {"kind": "handler.spawn", "scope_item": _row(env, i), "objective": "o", "stop_condition": "s",
            "worker_id": f"worker:r{i}", "session_id": f"rs{i}", "resume": True}


def apply_handler_resume(env):
    """A resume of a row's own session on a ledger that holds a spent stage."""
    s = env.store
    _spend(env)
    back = lambda i: {"kind": "handler.return", "scope_item": _row(env, i), "status": "idle", "session_id": f"rs{i}"}
    return Path_(lambda i: s.apply(_resume(env, i)),
                 lambda i: s.apply_many([{**_resume(env, i), "resume": False}, back(i)]),
                 lambda i: s.apply(back(i)))


def apply_coverage_decompose(env):
    """A network row split into a host mapped inside it."""
    s = env.store
    net = lambda i: f"10.250.{i}.0/24"
    return Path_(lambda i: s.apply({"kind": "coverage.decompose", "scope_item": net(i), "hosts": [f"10.250.{i}.5"]}),
                 lambda i: s.apply({"kind": "coverage.seed", "items": [net(i)]}))


def _carried(env, event: Callable[[int, int], dict]) -> Path_:
    """`event(i, at)` bound to the hand-back at position `at`, which carried a clean verdict of row `_row(env, i)`: the
    admission holds it to the row's last such hand-back."""
    s = env.store
    carried: dict[int, int] = {}

    def hand_back(i):
        si = _row(env, i)
        s.apply_many([{"kind": "handler.spawn", "scope_item": si, "objective": "o", "stop_condition": "s",
                       "worker_id": f"worker:v{i}", "session_id": f"vs{i}"},
                      {"kind": "handler.return", "scope_item": si, "status": "idle", "work_calls": 1, "summary": "x",
                       "session_id": f"vs{i}", "coverage_verdict": "clean"}])
        carried[i] = s.head()[1]
    return Path_(lambda i: s.apply(event(i, carried[i])), hand_back)


def apply_coverage_close_bound(env):
    """A close bound to its row's last hand-back that carried a coverage verdict (`coverage.close.returned`)."""
    return _carried(env, lambda i, at: {"kind": "coverage.close", "scope_item": _row(env, i), "returned": at})


def apply_coverage_review_bound(env):
    """A verdict review bound to the hand-back that carried the verdict it judged (`coverage.review.returned`)."""
    return _carried(env, lambda i, at: {"kind": "coverage.review", "scope_item": _row(env, i), "verdict": "accept",
                                        "returned": at})


def apply_journal(env):
    return _apply(env, lambda i: {"kind": "journal", "category": "run", "text": f"bench {i}"})


def apply_steer(env):
    return _apply(env, lambda i: {"kind": "steer", "scope_item": env.hosts[20 + i], "text": f"steer {i}"}, actor="operator")


def apply_attempt(env):
    """An attempt a handler's session records on its row, the session opened before the counted write."""
    s = env.store

    def record(i):
        si, worker = _row(env, i), f"worker:a{i}"
        return s.apply({"kind": "attempt", "scope_item": si, "facet": f"f{i}", "outcome": "failed"}, actor=worker,
                       stamp=Stamp(session=worker, role="handler", row=si))
    return Path_(record, lambda i: session_opened(s, _row(env, i), f"worker:a{i}"))


# ---------------------------------------------------------------- the coordinator

def coordinator_construct(env):
    """A coordinator opened on the ledger and closed. A read-only store keeps the process cache warm across the uses: else
    the count would depend on whether the garbage collector had dropped the cache of the coordinator closed before."""
    from fixtures.coordinator import DELIV, FakeRuntime, coordinator
    env.store.close()
    env._store = None
    held = EventStore(env.d, readonly=True)
    _ = held.state
    env.cleanups.append(held.close)

    def build(_i):
        c = coordinator(env.d, FakeRuntime(lambda role, call: {}), DELIV)
        c.close()
    return Path_(build)


NEVER = 1e9      # `loop.RECONCILE_S`: no tick's passes but the first are over the whole ledger


def _runs_asked(c, si: str) -> list[str]:
    from magi.coordinator import driver as DV
    with c.store.borrowed() as (st, mp):
        return sorted({a.facet["id"] for a in DV.asked(c, st, mp, si)})


LOOKED_AT = 20       # rows whose first look is over in a ticking coordinator


def _ticking(env, settings: dict[str, int] | None = None, *, reconcile: float = NEVER):
    """A coordinator whose sessions and pipeline runs all stay in flight, ticked until handlers run, and its tick. `settings`
    are the operator's; the passes are over the whole ledger every `reconcile` seconds."""
    from fixtures.coordinator import DELIV, FakeRuntime, coordinator, decide, hold_role

    from magi.coordinator import driver as DV
    from magi.coordinator import seeding as SD
    from magi.engagement.settings import change_settings
    from magi.state import gates as GT
    from magi.state import rows as RW
    if settings:
        change_settings(env.d, env.store, settings, cfg=frozen_cfg(), source="cli")
    env.store.close()
    env._store = None
    rt = FakeRuntime(lambda role, call: {})
    holds = [hold_role(rt, role) for role in ("handler", "scout")]
    c = coordinator(env.d, rt, DELIV)
    tuned("coordinator.loop.RECONCILE_S", reconcile)
    tuned("coordinator.targets.PASS_MAX", 10_000)         # the hosts of a range get their rows before the steady tick
    loop = asyncio.new_event_loop()
    run, drive = loop.run_until_complete, DV.drive

    async def held(_c, _si, _asked):
        await holds[0].wait()
    DV.drive = held

    def stop():
        DV.drive = drive
        for hold in holds:
            hold.set()
        for w in [*c.workers.values(), *c.effects.driving.values()]:
            w.cancel()
        run(asyncio.sleep(0))
        c.close()
        loop.close()
    env.cleanups.append(stop)
    SD.seed(c)
    run(c.tick())
    for g in GT.of(c.store.state, "coordinator"):  # the checkpoint the seed's spawn count opens: the operator's request
        decide(c.store, "coordinator", "approved", g["next_step"])
    looked = [r["scope_item"] for r in c.store.state["coverage"][:LOOKED_AT] if r["scope_item"] != RW.HOSTS]     # the surface has no handler
    while owing := {si: ids for si in looked if (ids := _runs_asked(c, si))}:      # one step's run waits for another's
        for si, ids in owing.items():
            c.store.apply({"kind": "facet.rule", "scope_item": si,
                           "rule_out": [{"id": i, "reason": "its first look is over"} for i in ids]}, actor="operator")
    for _ in range(5):
        run(c.tick())
    assert c.running or not looked, "a steady tick has handlers in flight"
    return c, lambda: run(c.tick())


def coordinator_tick(env):
    """One steady tick: handlers in flight, the slots full, nothing left to write. Its passes read what changed since the
    tick before, which is nothing."""
    _c, tick = _ticking(env)
    return Path_(lambda _i: tick())


def coordinator_tick_whole(env):
    """The steady tick with its passes over the whole ledger, the checklist scan in no slices, as before a run ends."""
    _c, tick = _ticking(env, reconcile=0)
    return Path_(lambda _i: tick())


def coordinator_tick_free_slots(env):
    """One tick with the concurrency cap lifted past the rows and no checkpoint due, once every row that can start runs
    and every other is held: allocation walks each candidate and starts none."""
    rows = env.n["rows"]
    tuned("state.rules.CHECKPOINT_EVERY", 100 * rows)
    c, tick = _ticking(env, {"budgets.max_concurrent_handlers": rows})
    running = -1
    while running != len(c.running):               # each tick starts what the one before left startable
        running = len(c.running)
        tick()
    return Path_(lambda _i: tick())


def coordinator_tick_after_map_write(env):
    """One tick after one map write: a host no row names, inside the scope's network, with a name and a second address, which
    the placement pass decides for."""
    c, tick = _ticking(env)
    # the skill-trigger scan reads every row's hosts each tick; this path counts what one new host costs
    tuned("coordinator.skill_triggers.scan", lambda _c: None)
    return Path_(lambda _i: tick(),
                 lambda i: c.store.apply({"kind": "map.upsert_host", "host": f"10.200.{i % 250}.{i // 250 % 250 + 1}",
                                          "hostnames": [f"new{i}.corp.example.com"],
                                          "facts": [f"interface eth1=10.202.{i % 250}.5/24|ip a"]},
                                         actor="coordinator"))


# ---------------------------------------------------------------- the hosts scope.in names (`scale_seed.build_named`)

def _surface(env):
    """A coordinator on the ledger of the named hosts, and the pipelines of their row's steps, in order."""
    from fixtures.coordinator import DELIV, FakeRuntime, coordinator

    from magi.state import facets as FC
    from magi.state import rows as RW
    from magi.state import tracks as TR
    env.store.close()
    env._store = None
    c = coordinator(env.d, FakeRuntime(lambda role, call: {}), DELIV)
    env.cleanups.append(c.close)
    owed = [f["decl"]["run"] for f in FC.of(TR.coverage_row(c.store.state, RW.HOSTS)) if f["decl"].get("run")]
    assert owed
    return c, owed


def _runs(c, pipelines, **run) -> None:
    from magi.state import rows as RW
    c.store.apply_many([{"kind": "pipeline.run", "scope_item": RW.HOSTS, "seed": RW.HOSTS, "pipeline": n, **run}
                        for n in pipelines], actor="coordinator")


def seeding(env):
    """The start of a run on a fresh engagement of as many named hosts: the scope recorded, the row made, each host an
    asset."""
    from fixtures.coordinator import DELIV, FakeRuntime, coordinator

    from magi.coordinator import seeding as SD
    fresh = {}

    def before(i):
        d = SS.named_engagement(env.root / "labs" / f"fresh{i}", env.scale)
        fresh[i] = coordinator(d, FakeRuntime(lambda role, call: {}), DELIV)
    return Path_(lambda i: SD.seed(fresh[i]), before, lambda i: fresh[i].close())


def driver_asked(env):
    """The runs the harness owes the row once each step's run was refused for a reason that is gone: all are asked again but
    those that need another run first."""
    from magi.coordinator import driver as DV
    from magi.exec.pipelines import load_pipelines
    from magi.state import rows as RW
    c, owed = _surface(env)
    _runs(c, owed, status="refused", reason="refused for a reason that is gone")
    again = {n for n in owed if not load_pipelines()[n].needs}

    def call(_i):
        with c.store.borrowed() as (st, mp):
            assert {a.pipeline for a in DV.asked(c, st, mp, RW.HOSTS)} == again
    return Path_(call)


def pipeline_inputs(env):
    """The input of each pipeline of the row's steps as its start builds it. The pod resolves each name, and each host holds
    one archived URL that a run recorded."""
    from unittest import mock

    from fixtures.pod import PodNet

    from magi.coordinator import driver as DV
    from magi.exec.pipelines import load_pipelines, plan, run_input
    from magi.exec.service import ExecService
    from magi.mcp.tools_pipelines import PipelineTools
    from magi.state import rows as RW
    c, owed = _surface(env)
    n = SS.NAMED * env.scale
    c.store.apply_many([{"kind": "map.upsert_host", "host": (h := SS.named(i)), "run": "ext-archive", "facts": [
        {"what": f"https://{h}/old/{i}.bak", "value": "archived sensitive-extension", "method": "archive"}]}
        for i in range(n)], actor="coordinator")
    net = PodNet((), {SS.named(i): ((SS.routable(i),), "") for i in range(n) if i % 5})
    for asked in ("self_addresses", "resolve_many"):
        patch = mock.patch.object(ExecService, asked, lambda _self, *a, of=getattr(net, asked): of(*a))
        patch.start()
        env.cleanups.append(patch.stop)
    tools = PipelineTools(DV.context(c, RW.HOSTS))

    def call(_i):
        for name in owed:
            p, seed = load_pipelines()[name], tools._own()
            built = run_input(tools.st, tools.ctx.scope, p, seed, RW.HOSTS)
            assert len(built.items) >= n * 4 // 5 and not built.dropped
            assert plan(p, seed, built, tools.ctx.scope, tools.ctx.pipeline_policy).files
    return Path_(call)


def checkpoint_lens(env):
    """The planner's lens once the row closed on its inventory: every cluster awaits a promotion."""
    from magi.state import rank as RK
    from magi.state import rows as RW
    c, owed = _surface(env)
    _runs(c, owed, status="ended", exit=0)
    c.store.apply({"kind": "coverage.close", "scope_item": RW.HOSTS, "state": "covered", "verdict": "enumerated",
                   "note": "its runs are in"}, actor="coordinator")
    assert len(RK.waiting(c.store)) >= SS.NAMED * env.scale // 5
    return Path_(lambda _i: viewed(c.store, "planner-chain"))


def _surveyed(env):
    """The store of the named hosts once their recon was worked: the last step's run failed, and every other held one name in
    fifty back. One name in ten has a foreign certificate, a detection, a leaked secret and an address they all share."""
    from magi.state import rows as RW
    c, owed = _surface(env)
    names = [h for i in range(SS.NAMED * env.scale) if (h := SS.named(i)) != SS.routable(i)]
    _runs(c, owed[:-1], status="ended", exit=0, held=names[::50])
    _runs(c, owed[-1:], status="failed", reason="ended with exit 1 past its retries")
    c.store.apply_many([e for h in names[::10] for e in (
        {"kind": "map.upsert_host", "host": h, "run": "ext-detect", "facts": [
            {"what": "tls:443", "value": "issuer Some CA, san a.example.com;b.example.com, mismatched", "method": "tlsx"},
            {"what": f"nuclei:exposed-panel https://{h}/login", "value": "severity medium, name Exposed panel", "method": "nuclei"},
            {"what": "leaked secret", "value": "unverified AWS: script 66854f78a6b2 line 21", "method": "jsluice"}]},
        {"kind": "inventory.upsert", "asset": h, "resolves_to": ["203.0.113.9"], "sources": ["dnsx"]})], actor="coordinator")
    c.store.apply({"kind": "coverage.close", "scope_item": RW.HOSTS, "state": "covered", "verdict": "enumerated",
                   "note": "its runs are in"}, actor="coordinator")
    return c.store


def recon(env):
    """What the recon of the seed came to."""
    from magi.state import recon as RCN
    s = _surveyed(env)
    [seed] = RCN.recon(s)
    assert len(seed.hosts) == SS.NAMED * env.scale and len(seed.missing) == 1 and seed.unsurveyed
    return Path_(lambda _i: RCN.recon(s))


def _scanned(env):
    """The surveyed ledger with what the scans of a wide surface leave of each host: web replies, a certificate, detections,
    scripts, and ports that many hosts share."""
    s, n = _surveyed(env), SS.NAMED * env.scale
    fact = lambda what, value, method: {"what": what, "value": value, "method": method}
    found = [{"kind": "map.upsert_host", "host": (h := SS.named(i)), "run": "ext-detect",
              "ports": ["80/tcp:http:nginx", "443/tcp:https:nginx:1.2", f"{8000 + i % 90}/tcp:http"], "facts": [
                  fact(f"https://{h}/", f"status 200, length {4000 + i}, title Portal {i % 300}, server nginx/1.{i % 30}, tech "
                       f"Nginx:1.{i % 30};PHP;jQuery:3.{i % 7}, content-type text/html, cert-issuer Some CA, cert-san {h}",
                       "httpx"),
                  fact(f"http://{h}/", f"status 301, length 162, server nginx, redirect https://{h}/", "httpx"),
                  fact("tls:443", f"issuer Some CA, subject-cn {h}, san {h}, not-after 2027-01-{1 + i % 28:02}T00:00:00Z, "
                       "version tls13", "tlsx"),
                  fact(f"nuclei:http-missing-security-headers https://{h}", "severity info, name Missing headers, matchers "
                       f"csp;hsts{';x-frame-options' * (i % 2)}, class http/misconfiguration, tags misconfig;headers", "nuclei"),
                  fact(f"nuclei:nginx-version https://{h}", f"severity info, name nginx, matchers 1.{i % 30}, class "
                       "http/technologies, tags tech;nginx", "nuclei"),
                  fact("scripts", f"requests {i % 14}, endpoints {i % 60}, hosts {i % 5}", "jsluice"),
                  fact(f"https://{h}/old/{i}.bak", "archived sensitive-extension", "gau")]} for i in range(n)]
    for i in range(0, n, 200):
        s.apply_many(found[i:i + 200], actor="coordinator")
    ranked = s.ranking()
    assert len(ranked.hosts) >= n and len(ranked.clusters) > 200 and len({h.band.id for h in ranked.hosts}) > 1
    return s


def ranking(env):
    """The list of the hosts read again after an event that does not concern it: it is kept."""
    s = _scanned(env)
    return Path_(lambda _i: s.ranking(), lambda i: s.apply({"kind": "journal", "category": "run", "text": f"w{i}"}))


def ranking_cold(env):
    """The list as the first reader of a process builds it: every record read, every host placed."""
    opened = {}
    _scanned(env)

    def before(i):
        opened[i] = EventStore(shutil.copytree(env.d, env.root / f"copy{i}"))
        _ = opened[i].state
    return Path_(lambda i: opened[i].ranking(), before, lambda i: opened[i].close())


def ranking_after_map_write(env):
    """The list read after a scan recorded one host: that host is read again, and the whole is put in order."""
    s = _scanned(env)
    return Path_(lambda _i: s.ranking(), lambda i: s.apply(
        {"kind": "map.upsert_host", "host": SS.named(10 + i), "run": "ext-ports", "ports": [f"{9100 + i}/tcp:http"]},
        actor="coordinator"))


def waiting(env):
    """What awaits a promotion, read off the list once the row closed on its inventory: every cluster and lone host."""
    from magi.state import rank as RK
    s = _scanned(env)
    assert len(RK.waiting(s)) >= len(s.ranking().clusters)
    return Path_(lambda _i: RK.waiting(s))


def inventory_document(env):
    """The client's inventory of the surface as close-out renders it."""
    from magi.engagement.render import inventory as INV
    s = _surveyed(env)
    body = (INV.document(s) or INV.Rendered("", "", {})).body
    assert body.count("\n### ") == SS.NAMED * env.scale and "`AWS`, unverified" in body and "redacted" not in body
    return Path_(lambda _i: INV.document(s))


# ---------------------------------------------------------------- lenses and the planner's frame

def _rights(env, question):
    """`question(access, st, mp)` over the ledger of the named hosts once they were sprayed (`scale_seed.logins`)."""
    from magi.state import access as AC
    s, evs = env.store, SS.logins(env.scale)
    for i in range(0, len(evs), 500):
        s.apply_many(evs[i:i + 500])

    def call(_i):
        with s.borrowed() as (st, mp):
            assert question(AC, st, mp)
    return Path_(call)


def rights_of_a_row(env):
    """What the run holds and tried on one host, by an index of the projection."""
    return _rights(env, lambda AC, st, mp: AC.held(st, mp, SS.named(7)) and AC.tried(st, mp, SS.named(7)))


def uses_of_a_session(env):
    """What one session's uses still owe."""
    return _rights(env, lambda AC, st, mp: AC.unanswered(st, mp, worker="w4"))


def login_counted_and_written(env):
    """One login of an account as the harness and each call count it, where every host took logins of others."""
    from magi.clock import utc_stamp
    from magi.mcp import loginguard as LG
    from magi.state import models as M
    s, evs = env.store, SS.logins(env.scale)
    evs += [{"kind": "login.try", "realm": SS.routable(i), "accounts": {f"user{k}": 1 for k in range(SS.LOGINS)}, "at": utc_stamp()}
            for i in range(SS.NAMED * env.scale)]
    for i in range(0, len(evs), 500):
        s.apply_many(evs[i:i + 500])
    terms = LG.Terms(M.TryLimit(tries=1000, minutes=15), ("someone@d1.test",), True)

    def call(_i):
        assert LG.reserve(s, terms, [LG.own((SS.routable(7),), {"late": 1})], s.apply_many) is None
    return Path_(call)


def rights_of_every_row(env):
    """What the run holds and tried on every host: the table is read once and grouped once."""
    return _rights(env, lambda AC, st, mp: AC.held(st, mp) and AC.tried(st, mp))


def ranking_after_logins(env):
    """The rows in the order allocation takes them, with the rights on every host asked anew: a pass after a login."""
    from magi.state.allocation import rank
    return _rights(env, lambda AC, st, mp: rank(st, AC.by_name(st, mp, AC.held(st, mp)), {}))


def _sprayed(env, *answers: str):
    """A coordinator's sliver on the ledger whose every host `SS.LOGINS` accounts of its own were tried on, `answers` by
    turns."""
    from fixtures.checklists import Coord
    from fixtures.content import CONTENT
    s, hosts = env.store, env.hosts
    s.apply_many([{"kind": "login.seen", "job": f"spray{k}", "part": at, "service": "ssh", "answers": {
        answers[k % len(answers)]: {h: [f"user{k}"] for h in hosts[at:at + 1000]}}}
        for k in range(SS.LOGINS) for at in range(0, len(hosts), 1000)])
    return Coord(s, CONTENT, work="pentest")


def checklist_scan_after_a_login(env):
    """The checklist scan after a host's own account logged in where every host was sprayed: it reads that host's rights."""
    from fixtures.checklists import scan
    s, hosts, c = env.store, env.hosts, _sprayed(env, "admin", "opened", "runs", "refused")
    for _ in range(3):
        scan(c)
    return Path_(lambda _i: scan(c), before=lambda i: s.apply(
        {"kind": "login.seen", "job": f"one{i}", "service": "ssh", "answers": {"admin": {hosts[3 + i]: [f"late{i}"]}}}))


def _meetings(env, before: Callable[[str, int], dict] | None = None) -> Path_:
    """The step of the pass that meets the waiting conditions (`loop.MEETINGS`), where every host was sprayed and nothing
    meets one: after the record `before(host of a waiting right, i)`, else over the whole ledger."""
    from magi.coordinator.loop import MEETINGS
    from magi.state import dead_ends as DE
    from magi.state import waits as WT
    c = _sprayed(env, "opened", "refused")
    on = next(w["host"] for d in env.store.state["dead_ends"] for *_, w in DE.conditions(d) if w["kind"] == "right" and "host" in w)

    def step(_i):
        c.steps.begin()
        assert c.steps.run(MEETINGS, lambda lent, moved: WT.due(lent.st, lent.mp, moved, lent.log)) == []
    step(0)
    return Path_(step, (lambda _i: c.steps.whole()) if before is None else lambda i: env.store.apply(before(on, i), actor="coordinator"))


def waits_after_a_login(env):
    """One account logged in on a host that conditions name: its rights are read, and no other condition is asked."""
    return _meetings(env, lambda on, i: {"kind": "login.seen", "job": f"one{i}", "service": "ssh", "answers": {"opened": {on: [f"late{i}"]}}})


def waits_after_a_map_write(env):
    """One host that no condition names was mapped."""
    return _meetings(env, lambda _on, i: {"kind": "map.upsert_host", "host": env.hosts[5 + i], "ports": [f"{9200 + i}/tcp:http"]})


def waits_whole(env):
    """Every condition, as every `loop.RECONCILE_S` and at the first pass of a process."""
    return _meetings(env)


def planner_lens_after_logins(env):
    """The planner's page once every host was sprayed."""
    from magi.state.views import planner as PV
    return _rights(env, lambda _AC, st, mp: PV.chain(st, mp, planner=True, inventory=None))


def lens(name: str):
    def path(env):
        return Path_(lambda _i: viewed(env.store, name))
    path.__name__ = "lens_" + name.replace("-", "_")
    return path


def plan_read(env):
    """The plan: every row's facets with their state."""
    from magi.state.views import plan as PL
    s = env.store

    def call(_i):
        with s.borrowed() as (st, mp):
            PL.plan(st, mp)
    return Path_(call)


def planner_snapshot(env):
    from magi.coordinator import frame as FR
    s = env.store
    return Path_(lambda _i: FR.snapshot(env.d, s, s.state["control"]["max_cost_usd"]))


def planner_read(env):
    """What a turn of the planner reads before any of its sessions: its position and the waking records after it."""
    from magi.coordinator import turns as TU
    return Path_(lambda _i: TU._read(env.d, env.store, TU.Wake("handback"), False))


# ---------------------------------------------------------------- a worker session's start and a tool call

def _row_si(env):
    return env.hosts[1]


def spawn_brief(env):
    return Path_(lambda _i: viewed(env.store, "spawn-brief", _row_si(env)))


def creds_of_a_row(env):
    from magi.state import leases

    return Path_(lambda _i: leases.creds_on(env.store.state, _row_si(env)))


def _admitted(env, si, session_id):
    """The admission of a handler's start on row `si`, a resume of `session_id` when given; nothing is applied."""
    from magi.coordinator.launch import spawn_event

    def admit(_i):
        with env.store.pinned():
            env.store.admitted(*env.store.snapshot(), spawn_event(si, "o", "s", worker_id="worker:zz", binding="glm",
                                                                  session_id=session_id))
    return Path_(admit)


def admit_spawn(env):
    """The admission of a fresh handler's start."""
    return _admitted(env, _row_si(env), None)


def admit_resume(env):
    """The admission of a start that resumes a row's own session, on a ledger that holds a spent stage."""
    _spend(env)
    return _admitted(env, env.hosts[0], "sess0")


def _context(env):
    from fixtures.worker import context_of
    return context_of(env.d, "handler", store=env.store, cfg=frozen_cfg(), scope_item=_row_si(env))


def worker_context(env):
    return Path_(lambda _i: _context(env))


def _check(env, line: str):
    from fixtures.linecheck_scope import passed

    from magi.mcp.refusal import ToolRefused
    ctx = _context(env)
    ctx.live = lambda: None

    def call(_i):
        try:
            passed(ctx, line)
        except ToolRefused:
            pass
    return Path_(call)


def check_scope_plain(env):
    return _check(env, f"nmap -sV -p- {env.hosts[5]}")


def check_scope_names_credential(env):
    return _check(env, f"hydra -l user5 -P pw.txt ssh://{env.hosts[5]}")


def check_scope_long_script(env):
    """A script whose lines grow with the scale: printers, some to a file of their own, a request, a substitution and an
    inline program."""
    host = env.hosts[5]
    return _check(env, "".join(
        f"echo start\nif true; then echo step; fi\necho {i} > out{i}\ncurl -s http://{host}/{i}\n"
        f"x=$(id | grep uid)\npython3 -c 'print(\"{i}\")'\n" for i in range(25 * env.scale)))


def check_scope_long_command(env):
    """One command whose words grow with the scale."""
    host = env.hosts[5]
    return _check(env, "curl -s " + " ".join(f"http://{host}/{i}" for i in range(50 * env.scale)))


def check_scope_long_pipe(env):
    """One pipe whose printers grow with the scale, the last read by a client, and as many files, each copied to the next."""
    host, n = env.hosts[5], 50 * env.scale
    return _check(env, "echo a" + " | cat" * n + f" | nc {host} 80\necho b > f0\n" + "".join(
        f"cat f{i} > f{i + 1}\n" for i in range(n)) + f"nc {host} 80 < f{n}")


def logins_of_a_long_text(env):
    """What a script, a Python program and another log in as, whose lines grow with the scale: requests beside logins, some in a
    loop, and calls of a function that logs in."""
    from magi.exec.extract.walk import walk
    from magi.mcp.calltext import CallText, on_display
    from magi.mcp.linecheck import PROGRAM, SCRIPT
    at, n, ctx = "http://10.0.0.5", range(50 * env.scale), _context(env)
    texts = [
        (SCRIPT, "".join(f"curl -s {at}/{i}\nmysql -h 10.0.0.5 -u user{i} -px -e 'select 1'\n" for i in n)),
        (PROGRAM, "import requests\ndef go(u):\n    requests.post(U, data={'user': u, 'password': 'x'})\n" + "".join(
            f"go('user{i}')\nrequests.get('{at}/{i}')\n" for i in n) + "for p in ['a', 'b']:\n" + "".join(
            f"    requests.post('{at}', data={{'user': 'u{i}', 'password': p}})\n" for i in n)),
        (PROGRAM, "".join(f"fetch('{at}/{i}');\nfetch('{at}/login', {{body: JSON.stringify({{user: 'u{i}', password: 'x'}})}});\n" for i in n))]

    def call(_i):
        assert all(CallText(kind, walk(text), ctx.scope, on_display(ctx.exec)).logins for kind, text in texts)
    return Path_(call)


def guard_bulk_delete(env):
    """A worker's command that deletes in bulk on its target, its gate pending: the delete guard's check."""
    from magi.exec.extract.walk import walk
    from magi.mcp.calltext import CallText, on_display
    from magi.mcp.linecheck import EXEC, deletes
    from magi.mcp.refusal import ToolRefused
    ctx = _context(env)
    ctx.live = lambda: None

    def call(_i):
        try:
            line = walk(f'ssh root@{_row_si(env)} "rm -rf /var/www/html/*"')
            deletes(ctx, CallText(EXEC, line, ctx.scope, on_display(ctx.exec)))
        except ToolRefused:
            pass
    return Path_(call)


def evidence_of_row(env):
    return Path_(lambda _i: env.store.evidence(_row_si(env)))


# ---------------------------------------------------------------- the web

def _client(env):
    from fixtures.web import signed_in
    return signed_in(env.root)


def web_get(url: str):
    def path(env):
        env.store.close()
        env._store = None
        c = _client(env)

        def call(_i):
            r = c.get(url.format(eng="/api/e/labs/box1"))
            assert r.status_code == 200, (url, r.status_code)
        return Path_(call)
    path.__name__ = "web_" + re.sub(r"\W+", "_", url.strip("/").replace("{eng}", "eng"))
    return path


def stream_sample(env):
    from magi.config.paths import harness_path
    from magi.web.api.stream import all_engagements, engagement_sources
    from magi.web.context import WebContext
    ctx = WebContext(env.root, harness_path())
    env.cleanups.append(ctx.close)

    def call(_i):
        all_engagements(ctx)
        engagement_sources(ctx, "labs", "box1")
    return Path_(call)


