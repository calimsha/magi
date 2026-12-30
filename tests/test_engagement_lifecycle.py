from datetime import UTC, datetime

import pytest
from fixtures.engyaml import amend_engagement, engagement_model, new_engagement
from fixtures.fake_docker import FakeDocker
from fixtures.heartbeat import held_lock, live_heartbeat
from fixtures.lifecycle import lifecycle
from pydantic import ValidationError

from magi.commands import lifecycle as LC
from magi.state import EventStore


def _acme(root, pod: dict):
    """`<root>/clients/acme` with `pod` as its pod."""
    return amend_engagement(new_engagement(root / "clients" / "acme", "acme", "client"), pod=pod)


def _lifecycle_root(tmp_path, pod: dict):
    root = tmp_path / "engagements"
    return root, _acme(root, pod)


@pytest.fixture
def no_wrapper(monkeypatch):
    """No Exegol wrapper on this host: `PodManager.wrapper_available` finds none."""
    from magi.pods.manager import PodManager
    monkeypatch.setattr(PodManager, "wrapper_available", lambda self: None)


def test_archive_and_delete_refuse_while_the_coordinator_lock_is_held_with_a_stale_heartbeat(tmp_path):
    root, d = _lifecycle_root(tmp_path, {"mode": "wrapper"})
    live_heartbeat(d, "running", age_s=3600)                  # a heartbeat that stopped ticking
    lc = lifecycle(root, FakeDocker())
    with held_lock(d):
        for call in (lc.archive, lc.delete):
            with pytest.raises(LC.LifecycleError) as e:
                call("clients", "acme")
            assert e.value.status == 409 and d.is_dir()
    arc, _note = lc.archive("clients", "acme")
    assert arc.is_dir() and not d.exists()


@pytest.mark.usefixtures("no_wrapper")
def test_a_delete_leaves_the_pod_a_live_engagement_uses_and_remove_pod_false_leaves_it(tmp_path):
    """Deleting an archive leaves the pod when a live engagement has a pod of that name again. The delete that does
    remove a pod is tested in test_delete_of_a_wrapper_pod_asks_the_wrapper_and_refuses_when_it_cannot."""
    removed: list = []

    def remover(eng_dir):
        removed.append(eng_dir)
        dk.by_name["exegol-acme"].remove()
    root, _d = _lifecycle_root(tmp_path, {"mode": "wrapper"})
    dk = FakeDocker()
    dk.add("exegol-acme", "running")
    lc = lifecycle(root, dk)
    arc, _note = lc.archive("clients", "acme")
    assert dk.log == [] and arc.is_dir()                                     # a plain archive leaves the pod
    _acme(root, {"mode": "wrapper"})  # the slug lives again, same pod name
    lc.delete_archived("clients", arc.name, wrapper_remove=remover)
    assert not arc.exists() and dk.log == [] and "exegol-acme" in dk.by_name and removed == []
    lc.delete("clients", "acme", remove_pod=False, wrapper_remove=remover)
    assert dk.log == [] and removed == []


def test_one_rule_decides_which_directory_is_an_engagement(tmp_path):
    """`layout.engagement_dir`: `<root>/<type dir>/<slug>` with a ledger and an engagement.yaml, symlinks resolved
    inside the root, no part starting with `.` or `_`; an archive is `<root>/_archive/<type dir>/<slug>@<stamp>`."""
    from magi.engagement import layout as L
    root, d = _lifecycle_root(tmp_path, {"mode": "wrapper"})
    elsewhere = new_engagement(tmp_path / "elsewhere" / "clients" / "far", "far", "client")
    (root / "clients" / "link").symlink_to(elsewhere, target_is_directory=True)      # the directory leaves the root
    leaky = new_engagement(root / "clients" / "leaky", "leaky", "client")
    (leaky / "engagement.yaml").unlink()
    (leaky / "engagement.yaml").symlink_to(elsewhere / "engagement.yaml")            # its engagement.yaml leaves it
    new_engagement(root / "_drafts" / "acme", "acme", "client")
    (root / "clients" / "bare").mkdir()                                              # no ledger
    assert L.engagement_dir(root, "clients", "acme") == d == L.find_engagement(root, "client", "acme")
    for (t, s), reason in {("clients", "link"): "outside", ("clients", "leaky"): "outside", ("_drafts", "acme"): "outside",
                           ("clients", ".."): "outside", ("clients", "bare"): "missing", ("clients", "nope"): "missing"}.items():
        with pytest.raises(L.NotAnEngagement) as e:
            L.engagement_dir(root, t, s)
        assert e.value.reason == reason, (t, s)
    assert list(L.engagements(root)) == [("clients", "acme", d)]
    with pytest.raises(LC.LifecycleError) as lc:
        LC.delete(root, "clients", "leaky", cfg={"pods": {}}, docker_client=lambda: None)
    assert lc.value.status == 404 and leaky.is_dir()
    arc, _note = LC.archive(root, "clients", "acme", cfg={"pods": {}}, docker_client=lambda: None)
    stamp = arc.name.removeprefix("acme@")
    assert list(L.engagements(root, archived=True)) == [("clients", arc.name, arc)] and L.archive_ref(arc.name) == ("acme", stamp)
    assert L.engagement_dir(root, "clients", arc.name, archived=True) == arc and LC.list_archived(root) == [f"clients/{arc.name}"]
    with pytest.raises(L.NotAnEngagement):
        L.engagement_dir(root, "clients", "acme", archived=True)                     # no `@<stamp>`: no archive name


@pytest.mark.usefixtures("no_wrapper")
def test_archive_purge_evidence_drops_the_run_logs_that_carry_worker_output(tmp_path):
    """`purge_evidence` removes the pod and every file or directory that holds tool output; the ledger,
    engagement.yaml, findings and deliverables stay."""
    root, d = _lifecycle_root(tmp_path, {"mode": "wrapper"})
    logs = ("coordinator.log", "coordinator.log.1", "coordinator.out", "chat.jsonl")
    for rel in (*logs, "evidence/x.txt", "attachments/poc/x.txt", "artifacts/x.zst", "transcripts/session-1.log", "threads/0a1b2c3d.jsonl",
                "gateway/out/web/1768035600/7"):
        (d / rel).parent.mkdir(parents=True, exist_ok=True)
        (d / rel).write_text("worker output: root:x:0:0")
    (d / "findings" / "F-1.md").write_text("# finding")
    (d / "writeup.md").write_text("# report")
    dk = FakeDocker()
    dk.add("exegol-acme", "running")
    arc, note = lifecycle(root, dk).archive("clients", "acme", purge_evidence=True,
                                            wrapper_remove=lambda eng_dir: dk.by_name["exegol-acme"].remove())
    assert [x for x in (*logs, "evidence", "attachments", "artifacts", "transcripts", "threads", "gateway") if (arc / x).exists()] == []
    assert all(x in note for x in logs)
    assert ("remove", "exegol-acme") in dk.log and not dk.by_name
    assert (arc / "findings" / "F-1.md").read_text() == "# finding"
    assert (arc / "writeup.md").read_text() == "# report"
    assert (arc / "engagement.yaml").exists() and EventStore(arc).verify()


@pytest.mark.usefixtures("no_wrapper")
def test_delete_of_a_wrapper_pod_asks_the_wrapper_and_refuses_when_it_cannot(tmp_path):
    """Only the Exegol wrapper deletes the private workspace: without it or a host-agent remover nothing is removed; a
    remover runs while the engagement still exists."""
    root, d = _lifecycle_root(tmp_path, {"mode": "wrapper"})
    dk = FakeDocker()
    dk.add("exegol-acme", "running")
    lc = lifecycle(root, dk)
    with pytest.raises(LC.LifecycleError) as ei:
        lc.delete("clients", "acme")
    assert ei.value.status == 409 and d.is_dir() and "exegol-acme" in dk.by_name

    seen: list[bool] = []

    def remover(eng_dir):
        seen.append((eng_dir / "engagement.yaml").exists())
        dk.by_name["exegol-acme"].remove()
    lc.delete("clients", "acme", wrapper_remove=remover)
    assert seen == [True] and not d.exists()


# ---------------------------------------------------------------- rules of engagement: window and blackouts
def test_roe_windows_are_utc_and_ordered():
    e = engagement_model("client", roe={
        "window": {"start": "2026-10-10T08:00:00", "end": "2026-10-10T18:00:00+02:00"}})
    w = e.roe.window
    assert w is not None and w.start == datetime(2026, 10, 10, 8, tzinfo=UTC)          # a zoneless time is UTC
    assert w.end is not None and w.end.astimezone(UTC).hour == 16
    with pytest.raises(ValidationError, match=r"roe\.blackout"):
        engagement_model("client", roe={
            "blackout": [{"start": "2026-10-10T12:00:00Z", "end": "2026-10-10T11:00:00Z"}]})


def test_roe_hold_follows_the_window_and_chained_blackouts():
    from magi.state.holds import closed as hold_of

    def roe_hold(roe, now):
        return hold_of(roe.window, roe.blackout, now)
    roe = engagement_model("client", roe={
        "window": {"start": "2026-10-10T08:00:00Z", "end": "2026-10-10T18:00:00Z"},
        "blackout": [{"start": "2026-10-10T12:00:00Z", "end": "2026-10-10T13:00:00Z"},
                     {"start": "2026-10-10T12:30:00Z", "end": "2026-10-10T14:00:00Z"}]}).roe

    def at(h, m=0):
        return datetime(2026, 10, 10, h, m, tzinfo=UTC)
    assert roe_hold(roe, at(9)) is None and roe_hold(roe, at(17, 59)) is None
    before = roe_hold(roe, at(7))
    assert before is not None and before.until == at(8)
    lunch = roe_hold(roe, at(12, 10))
    assert lunch is not None and lunch.until == at(14)                                  # overlapping blackouts chain
    closed = roe_hold(roe, at(18))
    assert closed is not None and closed.until is None
    assert roe_hold(engagement_model().roe, at(3)) is None   # no RoE times: always open


# ---------------------------------------------------------------- liveness: magi processes where coordinators run
def test_a_magi_process_row_names_its_verb_and_engagement_and_nothing_else_reads_as_one():
    """A process-table row is (host pid, seconds up, command line). A runner's `docker exec`, other subcommands and
    the core container's own processes are no `magi run`."""
    from magi.engagement.layout import MagiProcess, magi_process
    run = magi_process("1973007", "2211", "/magi/.venv/bin/python /usr/local/bin/magi run -d /magi/engagements/labs/lab-x")
    assert run == MagiProcess(1973007, 2211, "run", "labs/lab-x")
    assert magi_process(7, 3, "magi run --row 10.0.0.5 --dir=engagements/labs/box1/") == MagiProcess(
        7, 3, "run", "labs/box1")
    assert magi_process(7, 3, "uv run magi run --row 10.0.0.5 -e lab/box1") == MagiProcess(
        7, 3, "run", "labs/box1")                                                   # the profile type names its dir
    launch = ("sh -c printf '\\n%s\\n' '=== 2026-10-13T11:57:32Z' >> /magi/engagements/labs/box1/coordinator.out; "
              "exec magi run -d /magi/engagements/labs/box1 >> /magi/engagements/labs/box1/coordinator.out 2>&1")
    assert magi_process(9, 0, launch) == MagiProcess(9, 0, "run", "labs/box1")      # the shell about to exec it
    assert magi_process(10, 1, "magi run") == MagiProcess(10, 1, "run", None)        # cwd or $MAGI_ENGAGEMENT_DIR
    for other in ("/sbin/docker-init -- sleep infinity", "sleep infinity", "magi runtime live", "magi web --port 8781",
                  "docker exec -i magi-runner-pi pi --mode rpc -e /opt/pi-ext/magi.ts --tools mcp__magi__*",
                  "/magi/.venv/bin/python /usr/local/bin/magi runtime conform"):
        assert magi_process(1, 1, other) is None, other
    assert magi_process(1, 1, "magi run -d ../x") == MagiProcess(1, 1, "run", None)


def test_a_magi_process_keeps_its_engagement_live_past_its_heartbeat_and_lock(tmp_path):
    """A `magi run` process that names the engagement keeps it live; `live_coordinators` lists each live run once,
    then each process no heartbeat or lock covers."""
    from fixtures.web import live_heartbeat

    from magi.engagement.layout import MagiProcess, coordinator_live, live_coordinators
    box1, box2 = tmp_path / "labs" / "box1", tmp_path / "labs" / "box2"
    live_heartbeat(box1, "stopped")
    live_heartbeat(box2, "running")
    lingering = MagiProcess(1973007, 2211, "run", "labs/box1")
    worker = MagiProcess(77, 30, "run", "labs/box2")
    unnamed = MagiProcess(88, 5, "run", None)
    assert not coordinator_live(box1)
    assert coordinator_live(box1, procs=[lingering]) and not coordinator_live(box1, procs=[worker, unnamed])
    assert live_coordinators(tmp_path) == ["labs/box2"]
    assert live_coordinators(tmp_path, [lingering, worker, unnamed]) == [
        "labs/box2", "labs/box1 (magi run, host pid 1973007, up 2211s)", "magi run (host pid 88, up 5s)"]
