"""Pruning runner state: what is kept, archived or orphaned, how ids and paths are confined, plan and apply over a
fake docker client, and the prune of one engagement. pi keeps `WORK_ROOT/<worker>/sessions/<ts>_<uuid>.jsonl`."""
import asyncio
import shutil

import pytest
from fixtures.engyaml import dump_yaml, engagement_doc, new_engagement
from fixtures.fake_docker import Client, MemoryRunner, Unreachable
from fixtures.frozen import frozen_cfg
from fixtures.heartbeat import held_turn, live_heartbeat
from fixtures.raw_ledger import below_the_floor, sessions_ledger

from magi.commands import CommandError, Ctx, execute
from magi.commands import lifecycle as L
from magi.commands.runs import RunManager
from magi.coordinator.lock import TurnLock
from magi.runtime import prune as P
from magi.runtime.pi import SESSION_ID
from magi.runtime.prune import core as PC
from magi.runtime.prune.core import _safe_child

CFG = {"bindings": {"glm": {"runner": "pi"}, "opus": {"runner": "pi"}},
       "runtime": {"runners": {"pi": {"container": "magi-runner-pi", "driver": "pi"}}}}

UUID_A = "11111111-2222-3333-4444-555555555555"
UUID_B = "aaaaaaa1-bbbb-cccc-dddd-e0123456789e"
UUID_OLD = "99999999-8888-7777-6666-555555555555"
UUID_SCOUT_OLD = "88888888-7777-6666-5555-444444444444"
UUID_ORPHAN = "00000000-0000-0000-0000-00000000000f"
UUID_ODD = "0dd0dd0d-0dd0-0dd0-0dd0-0dd0dd0dd0dd"
UUID_LINKED = "11aaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
UUID_AWAY = "22aaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


@pytest.fixture()
def eng_root(tmp_path):
    """A live engagement (two workers with sessions) and an archived one."""
    root = tmp_path / "engagements"
    sessions_ledger(root / "labs" / "live1", [
        ("handler-1", "handler", "glm", UUID_A, "done", "10.0.0.1"),
        ("handler-2", "handler", "opus", UUID_B, "done", "10.0.0.1"),
    ])
    sessions_ledger(root / "_archive" / "labs" / "old1@20260101T000000Z", [
        ("handler-old", "handler", "glm", UUID_OLD, "done", "10.0.0.9"),
        ("scout-old", "scout", "opus", UUID_SCOUT_OLD, "done", "10.0.0.9"),
    ])
    return root


# ---------------------------------------------------------------- keep-set / archived vs orphan


def test_keep_set_excludes_archive_and_reads_workers_and_sessions(eng_root):
    ks, unread = P.keep_set(eng_root, CFG)
    assert unread == ([], [])
    assert ks["pi"]["sessions"] == {UUID_A, UUID_B} and ks["pi"]["workers"] == {"handler-1", "handler-2"}
    # the archived engagement's ids are NOT in the keep-set (they are prunable)
    assert UUID_OLD not in ks["pi"]["sessions"] and "handler-old" not in ks["pi"]["workers"]


def test_archive_owners_labels_archived_state(eng_root):
    ids, owners = P.archive_owners(eng_root, CFG)
    assert ids["pi"]["sessions"] == {UUID_OLD, UUID_SCOUT_OLD}
    assert ids["pi"]["workers"] == {"handler-old", "scout-old"}
    assert owners[UUID_OLD] == "labs/old1@20260101T000000Z"
    assert owners["worker:scout-old@pi"] == "labs/old1@20260101T000000Z"
    # a live id has no archived owner: it is orphan only if listed and unkept
    assert UUID_A not in owners


def test_unknown_binding_runner_is_ignored(eng_root):
    sessions_ledger(eng_root / "labs" / "live2", [("w", "handler", "nope", "x" * 36, "done", "i")])
    ks, _ = P.keep_set(eng_root, CFG)
    assert all("x" * 36 not in v["sessions"] for v in ks.values())


def test_keep_set_keeps_the_sessions_of_every_ledger_under_the_root_not_only_of_valid_engagement_directories(eng_root, tmp_path):
    """Retention reads a superset of the engagement-directory rule (`layout.engagements`): a ledger the rule rejects
    still protects the runner sessions it references, or prune would delete them as orphans."""
    from magi.engagement import layout as L
    odd = eng_root / "labs" / "_odd"                       # a `_`-prefixed slug: no engagement to the rule
    sessions_ledger(odd, [("w-odd", "handler", "glm", UUID_ODD, "done", "10.0.0.3")])
    linked = eng_root / "labs" / "linked"                  # its engagement.yaml leads out of the directory
    sessions_ledger(linked, [("w-linked", "handler", "glm", UUID_LINKED, "done", "10.0.0.4")])
    dump_yaml(tmp_path / "elsewhere.yaml", engagement_doc("lab", "linked"))
    (linked / "engagement.yaml").symlink_to(tmp_path / "elsewhere.yaml")
    away = sessions_ledger(tmp_path / "outside" / "away", [("w-away", "handler", "glm", UUID_AWAY, "done", "10.0.0.5")])
    (eng_root / "labs" / "away").symlink_to(away, target_is_directory=True)   # its real path is outside the root
    assert {s for _t, s, _d in L.engagements(eng_root)} == {"live1"}     # the rule rejects all three
    ks, _ = P.keep_set(eng_root, CFG)
    assert {UUID_A, UUID_B, UUID_ODD, UUID_LINKED, UUID_AWAY} <= ks["pi"]["sessions"]
    assert {"w-odd", "w-linked", "w-away"} <= ks["pi"]["workers"]


def test_engagement_refs_read_before_removal(eng_root):
    refs = P.engagement_refs(eng_root / "labs" / "live1")
    assert {(r["worker_id"], r["session_id"]) for r in refs} == {("handler-1", UUID_A), ("handler-2", UUID_B)}
    assert all(r["binding"] for r in refs)


# ---------------------------------------------------------------- id validation / path confinement


def test_safe_child_rejects_bad_ids():
    root = "/home/runner/work"
    assert _safe_child(root, "handler-1", P.WORKER_RE) == f"{root}/handler-1"
    # traversal, spaces, shell metacharacters, empty, dot-dot: all refused
    for bad in ("../escape", "a b", "a;rm -rf /", "", "..", "a/b", "."):
        assert _safe_child(root, bad, P.WORKER_RE) is None
    assert _safe_child(root, "handler-1", SESSION_ID) is None          # wrong shape for that pattern


# ---------------------------------------------------------------- plan / apply over a fake runner


def _finds(listing: dict[str, list[tuple[int, str]]]):
    """A runner's answer to the scan's `find <root> …` scripts: the (size, path) rows `listing` holds for each root.
    Anything else (a delete) exits 0 and stays in the runner's `execs`."""
    def answer(cmd, user):
        script = cmd[2] if cmd[0] == "sh" and len(cmd) > 2 else None
        if script and script.startswith("find "):
            root = script.split()[1].strip("'\"")
            rows = listing.get(root, [])
            return 0, ("\n".join(f"{s} {p}" for s, p in rows) + "\n").encode()
        return None
    return answer


def _fake_client(listing_by_container: dict[str, dict[str, list[tuple[int, str]]]]):
    """The runner containers by name, each answering `find`; no magi-core (`updates.CORE_CONTAINER`): no magi process
    lingers there."""
    return Client({name: MemoryRunner(_finds(listing)) for name, listing in listing_by_container.items()})


def _pi_file(worker: str, sid: str) -> str:
    return f"/home/runner/work/{worker}/sessions/2026-10-11T07-59-38-945Z_{sid}.jsonl"


def _pi_listing():
    """`find WORK_ROOT …` answers: the worker dirs and the session files below them, plus names that must never
    be listed (a file without the uuid suffix, a worker dir name WORKER_RE refuses)."""
    workers = [(50, f"/home/runner/work/{w}") for w in ("handler-1", "handler-old", "handler-orphan")]
    files = [(10, _pi_file("handler-1", UUID_A)), (10, _pi_file("handler-old", UUID_OLD)),
             (10, _pi_file("handler-orphan", UUID_ORPHAN)),
             (10, "/home/runner/work/handler-1/sessions/notes.jsonl"),
             (10, _pi_file("bad worker", UUID_ORPHAN))]
    return {"/home/runner/work": workers + files}


def _rm_paths(container) -> list[str]:
    return [c[0][2].split("rm -rf -- ")[1].strip("'") for c in container.execs if c[0][0] == "sh" and "rm -rf --" in c[0][2]]


def test_plan_keeps_live_and_classifies_archived_vs_orphan(eng_root):
    fc = _fake_client({"magi-runner-pi": _pi_listing()})
    p = P.plan(fc, CFG, eng_root)
    pi = next(r for r in p.runners if r.runner == "pi")
    assert pi.error is None
    assert pi.kept_sessions == 2 and pi.kept_workers == 2            # the live engagement's
    sessions = {(e.kind, e.ident, e.path) for e in pi.entries if e.is_session}
    assert sessions == {("pi_session", UUID_OLD, _pi_file("handler-old", UUID_OLD)),        # archived-owned
                        ("pi_session", UUID_ORPHAN, _pi_file("handler-orphan", UUID_ORPHAN))}  # orphan
    assert {e.ident for e in pi.entries if e.kind == "worker_dir"} == {"handler-old", "handler-orphan"}  # handler-1 kept
    assert {e.owner for e in pi.entries if e.ident in (UUID_OLD, "handler-old")} == {"labs/old1@20260101T000000Z"}
    assert all(e.owner is None for e in pi.entries if e.ident in (UUID_ORPHAN, "handler-orphan"))
    c = pi.counts()
    assert c["archived"]["count"] == 2 and c["orphan"]["count"] == 2


def test_plan_never_raises_for_a_down_runner(eng_root):
    p = P.plan(Unreachable(), CFG, eng_root)
    rp = next(r for r in p.runners if r.runner == "pi")
    assert rp.status == "unreachable" and rp.error is not None and "connection refused" in rp.error
    assert rp.entries == []
    assert [x.split(" ")[0] for x in p.live] == ["magi-core"]            # its process table unknown: refused


def test_a_down_runner_is_reported_and_never_blocks_the_others(eng_root):
    runners = {"down": {"container": "magi-runner-down", "driver": "pi"}, **CFG["runtime"]["runners"]}
    cfg = {"bindings": {**CFG["bindings"], "old": {"runner": "down"}}, "runtime": {"runners": runners}}
    fc = _fake_client({"magi-runner-pi": _pi_listing()})                         # magi-runner-down is gone
    p = P.apply(P.plan(fc, cfg, eng_root), fc, cfg)
    down = next(r for r in p.runners if r.runner == "down")
    assert down.status == "unreachable" and down.error
    assert next(r for r in p.runners if r.runner == "pi").entries == [] and len(_rm_paths(fc.get("magi-runner-pi"))) == 4

    refs: list[dict[str, str | None]] = [{"worker_id": "w-old", "role": "handler", "binding": "old", "session_id": UUID_OLD},
                                         {"worker_id": "handler-1", "role": "handler", "binding": "glm", "session_id": UUID_A}]
    err = P.prune_engagement(fc, cfg, refs)
    assert err is not None and err.startswith("down: ")
    assert _pi_file("handler-1", UUID_A) in _rm_paths(fc.get("magi-runner-pi"))
    err = P.prune_engagement(Unreachable(), cfg, refs)                           # every runner down
    assert err is not None and "connection refused" in err


def test_apply_deletes_only_plan_entries(eng_root):
    fc = _fake_client({"magi-runner-pi": _pi_listing()})
    p = P.plan(fc, CFG, eng_root)
    pi = next(r for r in p.runners if r.runner == "pi")

    P.apply(p, fc, CFG)
    assert sorted(_rm_paths(fc.get("magi-runner-pi"))) == sorted([
        _pi_file("handler-old", UUID_OLD), _pi_file("handler-orphan", UUID_ORPHAN),
        "/home/runner/work/handler-old", "/home/runner/work/handler-orphan"])   # live state never deleted
    assert pi.entries == [] and p.failures == []


def test_apply_refuses_while_a_coordinator_runs(eng_root):
    """A running coordinator's planner and just-opened sessions are in no ledger yet: they would read as
    orphans, so nothing is deleted until it stops."""
    live_heartbeat(eng_root / "labs" / "live1", "running")
    fc = _fake_client({"magi-runner-pi": _pi_listing()})
    p = P.apply(P.plan(fc, CFG, eng_root), fc, CFG)
    assert p.live == ["labs/live1"]
    assert _rm_paths(fc.get("magi-runner-pi")) == []


def _not_a_database(d):
    d.mkdir(parents=True)
    (d / "magi.db").write_bytes(b"not a database, " * 64)


def _below_the_floor(d):
    below_the_floor(new_engagement(d, d.name, "lab"), schema=True)


def test_a_prune_skips_an_engagement_below_the_floor_and_deletes_no_session_that_may_be_its_own(eng_root):
    """O6: nothing is read of such a ledger, so only what an archived ledger names is deleted.
    Once the engagement is archived by hand its sessions are orphans."""
    d = eng_root / "labs" / "before"
    _below_the_floor(d)
    mark = (d / "magi.db").read_bytes()
    fc = _fake_client({"magi-runner-pi": _pi_listing()})
    p = P.prune_all(fc, CFG, eng_root)
    assert p.live == [] and p.skipped == ["labs/before"] and "skipped labs/before" in p.summary()
    assert sorted(_rm_paths(fc.get("magi-runner-pi"))) == sorted([_pi_file("handler-old", UUID_OLD),
                                                                  "/home/runner/work/handler-old"])
    assert (d / "magi.db").read_bytes() == mark
    shutil.move(d, eng_root / "_archive" / "labs" / "before@20260102T000000Z")
    p = P.prune_all(fc, CFG, eng_root)
    assert p.skipped == [] and _pi_file("handler-orphan", UUID_ORPHAN) in _rm_paths(fc.get("magi-runner-pi"))


@pytest.mark.parametrize("act", ["archive", "delete", "delete-archived"])
def test_an_engagement_below_the_floor_is_archived_and_deleted_by_hand_as_the_refusal_says(eng_root, act):
    """Nothing moves, no pod is purged and no runner is asked: the sentence names the directory, what to do with it
    and what stays behind."""
    d = eng_root / "labs" / "before"
    _below_the_floor(d)
    if act == "delete-archived":
        d = d.rename(eng_root / "_archive" / "labs" / "before@20260102T000000Z")

    def no_docker():
        raise AssertionError("the pod or a runner was asked")
    ctx = Ctx(root=eng_root, eng_dir=None if act == "delete-archived" else d, source="cli", runs=RunManager(),
              cfg=frozen_cfg, docker=no_docker)
    args = {"archive": {"purge_evidence": True}, "delete": {}, "delete-archived": {"name": f"labs/{d.name}"}}[act]
    try:
        with pytest.raises(CommandError) as refused:
            execute(ctx, act, args, confirm="before")
    finally:
        ctx.close()
    said = str(refused.value)
    assert refused.value.status == 409 and str(d) in said and "runner sessions" in said and "by hand" in said
    assert (str(eng_root / "_archive" / "labs" / "before@") in said) is (act != "delete")
    assert (d / "magi.db").exists()


def test_an_engagement_whose_ledger_does_not_read_refuses_the_whole_prune_and_nothing_is_deleted(eng_root):
    """The sessions of a live ledger that does not read would look like orphans."""
    d = eng_root / "labs" / "broken"
    _not_a_database(d)
    fc = _fake_client({"magi-runner-pi": _pi_listing()})
    assert [x.split(" ")[0] for x in P.plan(fc, CFG, eng_root).live] == ["labs/broken"]
    p = P.prune_all(fc, CFG, eng_root)
    assert [x.split(" ")[0] for x in p.live] == ["labs/broken"] and "does not read" in p.summary()
    assert _rm_paths(fc.get("magi-runner-pi")) == []


def test_apply_survives_a_container_going_down_midway(eng_root):
    fc = _fake_client({"magi-runner-pi": _pi_listing()})
    runner = fc.get("magi-runner-pi")
    scan = runner.answer

    def down_on_delete(cmd, user):
        if "rm -rf" in " ".join(map(str, cmd)):
            raise RuntimeError("runner went down")
        return scan(cmd, user)
    runner.answer = down_on_delete
    p = P.plan(fc, CFG, eng_root)
    P.apply(p, fc, CFG)
    assert len(p.failures) == 4                     # every deletion failed; the plan never raised


def test_pi_deletes_refuse_unvalidated_ids_and_paths_outside_a_worker_sessions_dir():
    fc = _fake_client({"magi-runner-pi": _pi_listing()})
    ad = P.PiStore("pi", CFG["runtime"]["runners"]["pi"], fc)
    for bad in ("not-a-uuid; rm -rf /", UUID_B.upper()):                  # a session id is the lowercase uuid4 pi names its file by
        with pytest.raises(ValueError, match="unvalidated"):
            ad.delete_session_id(bad)
    with pytest.raises(ValueError, match="unvalidated"):
        ad.delete_work(P.Entry("pi", "worker_dir", "../escape", ""))
    for path in (f"/home/runner/work/handler-1/sessions/../../x/sessions/2026-10-11T07-59-38-945Z_{UUID_A}.jsonl",
                 f"/home/runner/work/handler-1/2026-10-11T07-59-38-945Z_{UUID_A}.jsonl",
                 _pi_file("handler-1", UUID_OLD)):                            # the file names another session
        with pytest.raises(ValueError, match="refusing pi delete"):
            ad.delete_session(P.Entry("pi", "pi_session", UUID_A, path, session_id=UUID_A))
    assert _rm_paths(fc.get("magi-runner-pi")) == []


# ---------------------------------------------------------------- the per-engagement hook


def test_prune_engagement_deletes_only_owned_ids(eng_root):
    fc = _fake_client({"magi-runner-pi": _pi_listing()})
    refs = P.engagement_refs(eng_root / "labs" / "live1")
    assert P.prune_engagement(fc, CFG, refs) is None
    # the owned session file and worker dirs, nothing else (UUID_B has no file on the runner)
    assert sorted(_rm_paths(fc.get("magi-runner-pi"))) == sorted([
        _pi_file("handler-1", UUID_A), "/home/runner/work/handler-1", "/home/runner/work/handler-2"])


def test_prune_engagement_skips_pre_pi_session_ids_and_still_prunes_the_rest(eng_root):
    """A `ses_*` id is no pi session: it is skipped without an error."""
    fc = _fake_client({"magi-runner-pi": _pi_listing()})
    refs: list[dict[str, str | None]] = [
        {"worker_id": "handler-1", "role": "handler", "binding": "glm", "session_id": "ses_0123456789abcdef"},
        {"worker_id": "handler-2", "role": "handler", "binding": "glm", "session_id": "ses_fedcba9876543210"},
        {"worker_id": "handler-old", "role": "handler", "binding": "opus", "session_id": UUID_OLD}]
    assert P.prune_engagement(fc, CFG, refs) is None
    assert sorted(_rm_paths(fc.get("magi-runner-pi"))) == sorted([
        _pi_file("handler-old", UUID_OLD), "/home/runner/work/handler-1", "/home/runner/work/handler-2",
        "/home/runner/work/handler-old"])

    only_old = _fake_client({"magi-runner-pi": _pi_listing()})          # nothing but old ids and no worker dirs: nothing to do
    refs = [{"worker_id": None, "role": "handler", "binding": "glm", "session_id": "ses_0123456789abcdef"}]
    assert P.prune_engagement(only_old, CFG, refs) is None and _rm_paths(only_old.get("magi-runner-pi")) == []

    real = _fake_client({"magi-runner-pi": _pi_listing()})              # a real pi id that the runner refuses still reports
    real.get("magi-runner-pi").exec_run = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("runner gone"))
    refs = [{"worker_id": None, "role": "handler", "binding": "glm", "session_id": UUID_A}]
    err = P.prune_engagement(real, CFG, refs)
    assert err is not None and "runner gone" in err


UUID_PLANNER = "33aaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
UUID_THREAD = "44aaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def _planned(root):
    """The lab `labs/planned` under `root`, with no planner session yet."""
    return new_engagement(root / "labs" / "planned", "planned", "lab")


def _planner_listing():
    """A runner holding the planner's and the console assistant's worker dirs, a session file in each."""
    return {"/home/runner/work": [(50, "/home/runner/work/planner"), (50, "/home/runner/work/assistant"),
                                  (10, _pi_file("planner", UUID_PLANNER)), (10, _pi_file("assistant", UUID_THREAD))]}


def _turn_takes(d) -> bool:
    """Whether a turn of the planner's session starting now on engagement `d` gets the turn lock, taking it as a turn
    does (`TurnLock`: without waiting on a holder)."""
    async def take() -> bool:
        async with TurnLock(d) as lock:
            return lock.held
    return asyncio.run(take())


def _while_listing(runner, act):
    """`runner` (a `_fake_client` runner) runs `act()` each time a prune lists it, before it answers."""
    scan = runner.answer

    def listing(cmd, user):
        if "find " in " ".join(map(str, cmd)):
            act()
        return scan(cmd, user)
    runner.answer = listing


def test_a_turn_that_starts_while_a_prune_lists_the_runner_finds_the_turn_lock_held(eng_root):
    """A prune holds every engagement's turn lock from its keep-set read through its deletions, so no turn records a
    session that the listing would take for an orphan."""
    d = _planned(eng_root)
    fc = _fake_client({"magi-runner-pi": _planner_listing()})
    runner, taken = fc.get("magi-runner-pi"), []
    _while_listing(runner, lambda: taken.append(_turn_takes(d)))
    p = P.prune_all(fc, CFG, eng_root)
    assert taken and not any(taken)
    assert p.live == [] and "/home/runner/work/assistant" in _rm_paths(runner)
    assert _turn_takes(d)


def test_an_engagement_that_appears_while_a_prune_lists_the_runner_refuses_the_prune_and_nothing_is_deleted(eng_root):
    """The prune holds no lock of an engagement created while it lists, whose turn could record a session that the
    listing takes for prunable."""
    late = eng_root / "labs" / "late"
    fc = _fake_client({"magi-runner-pi": _planner_listing()})
    runner = fc.get("magi-runner-pi")
    _while_listing(runner, lambda: late.exists() or new_engagement(late, "late", "lab"))
    p = P.prune_all(fc, CFG, eng_root)
    assert [x.split(" ")[0] for x in p.live] == ["labs/late"] and _rm_paths(runner) == []


def test_a_prune_whose_scan_found_an_engagement_an_archive_then_moved_takes_its_turn_lock(eng_root, monkeypatch):
    """An archive that moves an engagement between a prune's scan and its take of the engagement's turn lock leaves
    the take working: the prune holds the lock rather than failing on a lock file gone with the directory."""
    d = _planned(eng_root)
    scan = PC._live_ledgers

    def scanned(root):
        found = scan(root)
        if d.exists():
            L.archive(eng_root, "labs", "planned", cfg={}, docker_client=lambda: None)
        return found
    monkeypatch.setattr(PC, "_live_ledgers", scanned)
    with P.turns_held(eng_root) as held:
        assert held.turns == () and not d.exists() and not _turn_takes(d)
    assert _turn_takes(d)


def test_an_archive_refuses_while_a_turn_runs_and_holds_the_turn_lock_while_it_moves_the_engagement(eng_root,
                                                                                                    monkeypatch):
    """While a turn holds the engagement's turn lock the archive is refused and moves nothing; with none running the
    archive holds the lock itself, so a turn that starts while the directory moves is refused it."""
    d = _planned(eng_root)
    with held_turn(d), pytest.raises(L.LifecycleError) as refused:
        L.archive(eng_root, "labs", "planned", cfg={}, docker_client=lambda: None)
    assert refused.value.status == 409 and d.is_dir()
    move, taken = shutil.move, []

    def moving(src, dst):
        taken.append(_turn_takes(src))
        return move(src, dst)
    monkeypatch.setattr(shutil, "move", moving)
    dst, _note = L.archive(eng_root, "labs", "planned", cfg={}, docker_client=lambda: None)
    assert taken == [False] and dst.is_dir() and not d.exists()
