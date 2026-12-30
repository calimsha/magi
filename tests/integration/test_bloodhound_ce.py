"""The BloodHound tools against throwaway Exegol containers (`MAGI_INTEGRATION=1`, Docker and the image): the pod's
instance starts on its own loopback ports with its own secrets, a CE-format collection loads to `complete` and a
`MATCH` answers, the instance itself refuses a procedure call, a CSV load from an http or a file URL and an update,
and two pods on the host's network run two instances apart. The instances' resident memory is printed."""
import io
import json
import tarfile
import time
import zipfile
from pathlib import Path

import pytest
from fixtures.ledger_seed import init_event, seed, spawn

from magi.exec.programs import runs_bloodhound as P
from magi.exec.service import PY_RUN, ExecService
from magi.mcp import tools_bloodhound as T
from magi.mcp.refusal import ToolRefused
from magi.mcp.worker import WorkerContext
from magi.skills.service import SkillsService
from magi.state import EventStore

ROOT = Path(__file__).resolve().parents[2]
COLLECTION = ROOT / "tests" / "fixtures" / "ingest" / "bloodhound"
START_S = 600            # how long an instance has to come up and a load to complete
FIXED = {1030, 2112, 5432, 7474, 7473, 7687}    # the image's own ports, which the pod's instance never takes


def _box(docker_client, image: str, name: str, **kw):
    c = docker_client.containers.run(image, entrypoint=["sleep", "infinity"], detach=True, name=name,
                                     labels={"source": "magi-test"}, auto_remove=True, init=True, **kw)
    c.exec_run(["mkdir", "-p", "/workspace/recon"])
    return c


def _tools(box, docker_client, tmp_path: Path) -> T.BloodHoundTools:
    store = EventStore(tmp_path, create=True)
    store.apply(init_event("lab", "bh", mode="ctf"))
    seed(store, "h1")
    spawn(store, "h1", worker_id="worker:w1")
    svc = ExecService(box.name, client=docker_client, soft_limit=20, poll=0.2)
    ctx = WorkerContext(worker_id="w1", role="handler", scope_item="h1", store=store, exec=svc,
                        skills=SkillsService(ROOT / "content" / "skills"))
    return T.BloodHoundTools(ctx)


def _up(bh: T.BloodHoundTools) -> str:
    end = time.monotonic() + START_S
    while time.monotonic() < end:
        out = bh.bloodhound_load()
        if "is up" in out:
            return out
        time.sleep(5)
    raise AssertionError(f"the instance did not come up: {_log(bh)}")


def _log(bh: T.BloodHoundTools) -> str:
    _c, out, _e = bh.ex.sh(f"tail -n 40 {T.WORK}/start.log {T.WORK}/bloodhound-api.out 2>&1")
    return out


def _state(bh: T.BloodHoundTools) -> dict:
    _c, out, _e = bh.ex.sh(f"cat {T.WORK}/state.json")
    return json.loads(out)


def _raw_query(bh: T.BloodHoundTools, cypher: str) -> tuple[int, str]:
    """The program's answer to `cypher` sent past the tool's own clause check: what the instance itself does."""
    code, out, _e = bh.ex.sh(PY_RUN, args=[T.CLIENT, T.WORK, "query", "0", "50", "200"], stdin=cypher.encode())
    return code, out


def _listeners(box) -> list[tuple[str, int, str]]:
    """(address, port, process) of every TCP listener in the pod."""
    _c, out = box.exec_run(["sh", "-c", "ss -Hltnp"])
    found = []
    for line in out.decode().splitlines():
        cols = line.split()
        addr, _, port = cols[3].rpartition(":")
        found.append((addr.strip("[]"), int(port), cols[-1] if len(cols) > 5 else ""))
    return found


def _collection() -> bytes:
    """The fixture collection as CE's collectors write it (meta version 6), zipped."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(COLLECTION.glob("*.json")):
            doc = json.loads(f.read_text())
            doc["meta"]["version"] = 6
            z.writestr(f.name, json.dumps(doc))
    return buf.getvalue()


@pytest.fixture(scope="module")
def pod(docker_client, exegol_image, tmp_path_factory):
    box = _box(docker_client, exegol_image, "magi-test-bhce")
    yield box, _tools(box, docker_client, tmp_path_factory.mktemp("bh"))
    box.remove(force=True)


def test_the_instance_starts_on_its_own_loopback_ports_and_the_tools_log_in(pod):
    box, bh = pod
    status = _up(bh)
    state = _state(bh)
    assert f"127.0.0.1:{state['ports']['api']}" in status, status
    ours = set(state["ports"].values()) - {state["ports"]["metrics"]}
    listening = _listeners(box)
    print("listeners:", listening)
    assert ours <= {p for _a, p, _w in listening}
    assert all(a.removeprefix("::ffff:") == "127.0.0.1" for a, p, _w in listening if p in set(state["ports"].values()))
    assert not FIXED & {p for _a, p, _w in listening}, "the pod's instance took an image default port"
    assert all(a.removeprefix("::ffff:") in ("127.0.0.1", "::1") for a, _p, w in listening if any(n in w for n in ("bloodhound", "postgres",
                                                                                          "java")))


def test_a_ce_collection_loads_to_complete_and_a_match_answers(pod):
    box, bh = pod
    _up(bh)
    box.put_archive("/workspace/recon", _tar("c.zip", _collection()))
    assert "upload" in bh.bloodhound_load(path="recon/c.zip")
    end = time.monotonic() + START_S
    while "complete" not in (out := bh.bloodhound_load()) and time.monotonic() < end:
        time.sleep(5)
    assert "complete" in out, out
    got = bh.bloodhound_query("MATCH (u:User) RETURN u")
    print(got)
    assert "ADMINISTRATOR@ACME.LAB" in got
    print("a MATCH of nothing answers:", _raw_query(bh, "MATCH (u:User {name: 'NO SUCH'}) RETURN u"))


@pytest.mark.parametrize("cypher", [
    "CALL dbms.components()", "LOAD CSV FROM 'http://127.0.0.1:9/x' AS r RETURN r",
    "LOAD CSV FROM 'file:///etc/passwd' AS r RETURN r", "MATCH (n) DETACH DELETE n"])
def test_the_instance_itself_refuses_a_procedure_a_csv_load_and_an_update(pod, cypher):
    bh = pod[1]
    _up(bh)
    code, out = _raw_query(bh, cypher)
    assert code == P.REFUSED, (code, out)
    with pytest.raises(ToolRefused):
        bh.bloodhound_query(cypher)
    assert "ADMINISTRATOR@ACME.LAB" in bh.bloodhound_query("MATCH (u:User) RETURN u")   # nothing was deleted


def test_the_instances_resident_memory_is_printed(pod):
    box, bh = pod
    _up(bh)
    _c, out = box.exec_run(["sh", "-c", "ps -eo rss=,args= | grep -E 'bloodhound|postgres|java' | grep -v grep"])
    rows = [ln.split(None, 1) for ln in out.decode().splitlines() if ln.strip()]
    print("resident memory (KiB):", sum(int(r[0]) for r in rows), rows)
    assert rows


@pytest.mark.timeout(900)      # an instance takes two minutes to start
def test_two_host_network_pods_run_two_instances_on_different_ports_and_neither_logs_into_the_other(
        docker_client, exegol_image, tmp_path):
    boxes = [_box(docker_client, exegol_image, f"magi-test-bhce-host{i}", network_mode="host") for i in (1, 2)]
    try:
        tools = [_tools(b, docker_client, tmp_path / str(i)) for i, b in enumerate(boxes)]
        for bh in tools:
            _up(bh)
        one, two = (_state(bh) for bh in tools)
        assert not set(one["ports"].values()) & set(two["ports"].values())
        assert one["secrets"]["admin"] != two["secrets"]["admin"]
        # the first pod's secret against the second pod's API, from the first pod: the login is refused
        crossed = {"ports": {**one["ports"], "api": two["ports"]["api"]}, "secrets": one["secrets"]}
        a = tools[0]
        a.ex.sh("mkdir -p -m 700 /tmp/crossed && cat > /tmp/crossed/state.json", stdin=json.dumps(crossed).encode())
        code, _out, _err = a.ex.sh(PY_RUN, args=[T.CLIENT, "/tmp/crossed", "status"])
        assert code == P.LOGIN
    finally:
        for b in boxes:
            b.remove(force=True)


def _tar(name: str, data: bytes) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
    return buf.getvalue()
