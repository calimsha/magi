"""What a session's own NetExec runs print, and what nxc's database holds, reaches the ledger's access records, once
across repeated waits."""
import json
import sqlite3

import pytest
from fixtures.autoingest import ROW, Worker

from magi.mcp.autoingest import _Jobs, job_ended
from magi.state import access as AC

OTHER = "10.0.0.6"
REF = "loot/svc.txt"


def _output(w, lines, code=0):
    path = w.fixture("logins.txt", "\n".join(lines) + "\n")
    w.tool("nxc", f"cat {path}\nexit {code}\n")


def _line(host, answer, account="svc"):
    mark = "+" if answer == "admin" else "-"
    tail = "(Pwn3d!)" if answer == "admin" else "STATUS_LOGON_FAILURE "
    return f"SMB {host} 445 FS01 [{mark}] CORP\\{account}:Winter2026! {tail}"


@pytest.mark.parametrize("code", (0, 1))
def test_a_synchronous_exec_records_its_own_answers_and_only_in_scope_hosts(tmp_path, monkeypatch, code):
    w = Worker(tmp_path, monkeypatch, scope=("cidr 10.0.0.0/24",))
    w.st.apply({"kind": "cred.set", "cred": REF, "type": "password", "username": "svc", "found_on": ROW})
    w.st.apply({"kind": "account.set", "cred": REF, "status": "approved"})
    _output(w, [_line(ROW, "admin"), _line(OTHER, "refused"), _line("203.0.113.8", "admin")], code)
    out = w.call("exec", command=f"nxc smb 10.0.0.0/24 -u svc -p {REF}")
    assert "nxc-logins 1 account 2 hosts: 1 admin, 1 refused" in out, out
    events = w.st.log.events(kinds=("login.seen",))
    assert len(events) == 1 and events[0]["cred"] == REF and events[0]["job"]
    assert events[0]["answers"] == {"admin": {ROW: ["svc"]}, "refused": {OTHER: ["svc"]}}
    assert "Winter2026!" not in json.dumps(events) + json.dumps(w.journal())
    assert not w.st.state["cred_approvals"][0].get("valid_on")
    assert w.st.verify()


def test_an_ended_job_is_read_only_for_its_owner_and_is_deduplicated_with_fresh_process_memory(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch)
    _output(w, [_line(ROW, "refused"), _line(ROW, "admin"), _line(ROW, "refused")])
    foreign = w.ctx.exec.job_start(f"nxc smb {ROW}", cwd=w.pod.workspace, worker_id="somebody-else")
    assert "ingested" not in w.call("job_wait", job_id=foreign, max_seconds=30)
    assert not w.st.log.events(kinds=("login.seen",))
    jid = w.call("job_start", command=f"nxc smb {ROW}").strip()
    assert "ingested" in w.call("job_wait", job_id=jid, max_seconds=30)
    events = w.st.log.events(kinds=("login.seen",))
    assert [next(iter(e["answers"])) for e in events] == ["refused", "admin", "refused"]
    before = w.st.projected(AC.ACCESS).rows()
    assert before[0]["answer"] == "refused" and before[0]["count"] == 3
    assert len(w.st.projected(AC.ACCESS).refusals("corp")) == 2
    job_ended(w.ctx, jid, _Jobs(), 0)
    assert w.st.log.events(kinds=("login.seen",)) == events
    assert w.st.projected(AC.ACCESS).rows() == before and w.st.verify()


def test_database_relations_are_recorded_once_and_stale_access_never_replaces_a_refusal(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch, scope=("cidr 10.0.0.0/24",))
    workspace = w.home / ".nxc" / "workspaces" / "default"
    workspace.mkdir(parents=True)
    with sqlite3.connect(workspace / "smb.db") as db:
        db.executescript("CREATE TABLE hosts(id INTEGER, ip TEXT, hostname TEXT, domain TEXT); "
                         "CREATE TABLE users(id INTEGER, domain TEXT, username TEXT, password TEXT); "
                         "CREATE TABLE admin_relations(userid INTEGER, hostid INTEGER); "
                         "CREATE TABLE loggedin_relations(userid INTEGER, hostid INTEGER);")
        db.executemany("INSERT INTO hosts VALUES (?, ?, 'FS01', 'corp')", [(1, ROW), (2, OTHER), (3, "203.0.113.8")])
        db.execute("INSERT INTO users VALUES (1, 'corp', 'svc', 'Winter2026!')")
        db.executemany("INSERT INTO admin_relations VALUES (1, ?)", [(1,), (2,), (3,)])
    w.tool("nxc", "echo ok\n")
    command = f"nxc smb {ROW}"
    w.call("exec", command=command)
    recorded = w.st.log.events(kinds=("login.seen",))
    assert len(recorded) == 1 and recorded[0]["basis"] == "database"
    assert recorded[0]["answers"] == {"admin": {ROW: ["svc"]}}
    before = w.st.projected(AC.ACCESS).rows()
    assert all(p["count"] == 0 and not p["last_ts"] for p in before)
    w.call("exec", command=command)
    assert w.st.log.events(kinds=("login.seen",)) == recorded
    assert w.st.projected(AC.ACCESS).rows() == before
    _output(w, [_line(ROW, "refused")])
    w.call("exec", command=command)
    latest = w.st.projected(AC.ACCESS).rows()
    refused = next(p for p in latest if p["host"] == ROW)
    assert (refused["answer"], refused["count"], refused["confirmed"]) == ("refused", 1, 2)
    snapshot = [{"workspace": "default", "protocol": "smb", "hosts": [{"id": 1, "ip": ROW}],
                 "users": [{"id": 1, "domain": "corp", "username": "svc"}],
                 "admin_relations": [{"userid": 1, "hostid": 1}]}]
    (w.ws / "recon" / "snapshot.json").write_text(json.dumps(snapshot))
    said = w.call("ingest_file", path="recon/snapshot.json", format="nxc-db")
    assert said.startswith("ingested") and w.st.projected(AC.ACCESS).rows() == latest
    assert "Winter2026!" not in json.dumps(w.st.log.events(kinds=("login.seen",))) + json.dumps(w.journal())
    assert w.st.verify()


@pytest.mark.parametrize(("command", "said", "seen"), [
    (f"nxc ssh {ROW} -u root -p x", "", {("database", ROW)}),
    ("nxc ssh 10.0.0.0/29 -u root -p x", "", {("database", ROW), ("database", OTHER)}),
    ("nxc ssh app02.shop.test -u root -p x", "", {("database", OTHER)}),
    ("nxc ssh hosts.lst -u root -p x", f"SSH {OTHER} 22 {OTHER} [+] root:x  Linux - Shell access!", {("stdout", OTHER)}),
    ("nxc ssh hosts.lst -u root -p x", "", set())])
def test_a_login_of_the_tools_database_is_the_jobs_only_where_its_command_names_the_host(
        tmp_path, monkeypatch, command, said, seen):
    """The database holds the logins the operator made by hand in the pod too, and none of them is recorded for the next job
    that ends. One the job's output shows is recorded from the output."""
    w = Worker(tmp_path, monkeypatch, scope=("cidr 10.0.0.0/24", "domain shop.test"))
    w.st.apply({"kind": "map.upsert_host", "host": OTHER, "hostnames": ["app02.shop.test"], "source": "nmap"})
    workspace = w.home / ".nxc" / "workspaces" / "default"
    workspace.mkdir(parents=True)
    with sqlite3.connect(workspace / "ssh.db") as db:
        db.executescript("CREATE TABLE hosts(id INTEGER, host TEXT); CREATE TABLE credentials(id INTEGER, username TEXT); "
                         "CREATE TABLE loggedin_relations(credid INTEGER, hostid INTEGER);")
        db.executemany("INSERT INTO hosts VALUES (?, ?)", [(1, ROW), (2, OTHER)])
        db.execute("INSERT INTO credentials VALUES (1, 'root')")
        db.executemany("INSERT INTO loggedin_relations VALUES (1, ?)", [(1,), (2,)])
    _output(w, [said])
    assert not (out := w.call("exec", command=command)).startswith("REFUSED"), out
    events = w.st.log.events(kinds=("login.seen",))
    assert {(e.get("basis", "stdout"), h) for e in events for h in e["answers"]["opened"]} == seen and w.st.verify()


def test_a_login_with_no_in_scope_pair_records_nothing(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch)
    _output(w, [_line("203.0.113.8", "admin")])
    w.call("exec", command=f"nxc smb {ROW}")
    assert not w.st.log.events(kinds=("login.seen",)) and w.st.verify()


def test_account_identifiers_that_look_like_tokens_survive_a_client_secret_gate(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch, type_="client", mode="supervised")
    account = "c7a03c565c68c6fac5f8913fab576ebd"
    _output(w, [_line(ROW, "refused", account)])
    w.call("exec", command=f"nxc smb {ROW}")
    events = w.st.log.events(kinds=("login.seen",))
    assert len(events) == 1 and events[0]["answers"] == {"refused": {ROW: [account]}}
    assert "Winter2026!" not in json.dumps(events) + json.dumps(w.journal())
    assert w.st.state["cred_approvals"] == [] and w.st.verify()
