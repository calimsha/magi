"""The client's index, engagement creation and Archive (`web/api/system.py`): the New engagement form and the `new`
command, restore and delete of an archive, the commands that archive and delete, the guards while a run is live, and
the read-only reads of an archive and of a ledger below the floor."""
import json
import re
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import get_args

import pytest
from fixtures.agent import FakeAgent, pod_job
from fixtures.audit import audit_lines
from fixtures.engyaml import doc_of, text_of
from fixtures.fake_docker import LINGERING_RUN, FakeDocker
from fixtures.heartbeat import live_heartbeat
from fixtures.perms import mode_of
from fixtures.raw_ledger import below_the_floor
from fixtures.web import (
    ArchiveWatch,
    actions,
    archived,
    command,
    index_lines,
    ledger_mark,
    pod_status_is,
    read_only_client,
    seed_engagement,
    seeded_client,
    signed_in,
)
from fixtures.web_system import _actions
from typer.testing import CliRunner

import magi.commands.runs as R
from magi.cli.main import app as cli
from magi.commands import REGISTRY
from magi.commands import lifecycle as LC
from magi.engagement.loader import load_owners, load_works
from magi.engagement.models import Platform
from magi.runtime import prune as PR
from magi.state import EventStore
from magi.state.modes import MODES, Owner, Work
from magi.web.engagements import ago


def test_the_creation_model_offers_the_two_lists_and_each_scope_line_reads_as_new_would_read_it(tmp_path):
    c, _root, _d = seeded_client(tmp_path, browser=True)
    out = c.get("/api/create").json()
    works, owners = ({x["name"]: x for x in out[side]} for side in ("works", "owners"))
    assert set(works) == set(get_args(Work)) and set(owners) == set(get_args(Owner))
    assert out["default"] == {"work": "flag-hunt", "owner": "lab"}               # the engagement worked on last
    assert {n: o["dir"] for n, o in owners.items()} == {"lab": "labs", "client": "clients", "program": "programs", "own": "own"}
    for name, w in load_works().items():                                         # each side as its file reads
        assert (works[name]["scope_kinds"], works[name]["description"]) == (list(w.scope_kinds), w.description), name
        assert works[name]["depth"] == {o: w.depth_for(o) for o in get_args(Owner)}, name
    for name, o in load_owners().items():
        assert (owners[name]["modes"], owners[name]["default_mode"]) == (list(o.modes_allowed), o.default_mode), name
    assert [n for n, w in works.items() if w["per_finding"]] == ["bug-bounty"]
    assert out["platform"]["choices"] == list(get_args(Platform)) and out["platform_default"] == "generic"
    assert out["ineligible"]["key"] == "roe.ineligible" and out["modes"] == sorted(MODES)
    assert c.post("/api/commands/new", json={"work": "pentest", "owner": "client", "slug": "acme", "scope": "host 10.0.0.9"}).json()["ok"] is True
    assert c.get("/api/create").json()["default"] == {"work": "pentest", "owner": "client"}                      # the one worked on last

    lines = ["host 10.0.0.5", "10.0.1.0/24", "web01.corp.example", "*.corp.example", "ad_domain corp.example",
             "repo github.com/org/proj@abc1234", "cidr 10.0.0.0/99", "repo not-a-repo@@", "first host pay.corp.example",
             "first ad_domain corp.example", "  "]
    rows = c.get("/api/create/scope", params={"work": "flag-hunt", "line": lines}).json()["entries"]
    assert [r["line"] for r in rows] == lines[:-1]                       # a blank line is no entry
    host, net, named, wild, ad, repo, bad_net, bad_repo, pay, no_target = rows
    assert (host["kind"], host["value"], host["hint"], host["allowed"]) == ("host", "10.0.0.5", "", True)
    assert (net["kind"], net["value"]) == ("cidr", "10.0.1.0/24") and (wild["kind"], wild["value"]) == ("domain", "*.corp.example")
    assert named["kind"] == "host" and named["hint"]
    assert (ad["kind"], ad["value"], ad["allowed"]) == ("ad_domain", "corp.example", True) and "is no target" in ad["hint"]
    assert (repo["kind"], repo["value"], repo["commit"], repo["allowed"]) == ("repo", "github.com/org/proj", "abc1234", True)
    assert bad_net["kind"] is None and "10.0.0.0/99" in bad_net["error"] and bad_repo["kind"] is None and bad_repo["error"]
    assert (pay["kind"], pay["value"], pay["first"]) == ("host", "pay.corp.example", True) and host["first"] is False
    assert no_target["kind"] is None and "`first` does not apply to an ad_domain" in no_target["error"]
    only_local = c.get("/api/create/scope", params={"work": "code-audit", "line": ["host 10.0.0.5", "http://127.0.0.1:8080"]})
    assert [(r["kind"], r["allowed"]) for r in only_local.json()["entries"]] == [("host", False), ("local_instance", True)]
    assert c.get("/api/create/scope", params={"work": "flag-hunt"}).json() == {"entries": []}


def test_an_engagement_is_created_by_the_new_command_as_json_or_multipart_with_its_secrets_kept_out_of_the_audit_line(tmp_path):
    c, root, _d = seeded_client(tmp_path, browser=True)
    r = c.post("/api/commands/new", json={"work": "pentest", "owner": "client", "slug": "acme", "mode": "supervised", "network": "host",
                                          "scope": "host 10.20.0.5\ncidr:10.20.1.0/24\ndomain *.acme.example\n",
                                          "brief": "# acme\n"})
    assert r.status_code == 200 and r.json()["ok"] is True and r.json()["incomplete"] is False
    assert r.json()["redirect"] == {"engagement": {"type": "clients", "slug": "acme"}, "tab": "settings"}
    doc = doc_of(root / "clients" / "acme")
    assert doc["pod"]["network"] == "host" and {e["kind"] for e in doc["scope"]["in"]} == {"host", "cidr", "domain"}
    assert (root / "clients" / "acme" / "brief.md").read_text() == "# acme\n"

    r = c.post("/api/commands/new", data={"work": "flag-hunt", "owner": "lab", "slug": "vpnbox", "scope": "host 10.0.0.9", "network": "nat",
                                          "desktop": "1", "creds": "jdoe:Winter2026!"},
               files={"vpn": ("my lab.ovpn", b"client\nremote 10.10.10.10 1194\n"), "vpn_auth": ("auth.txt", b"user\npass\n")})
    assert r.status_code == 200 and r.json()["ok"] is True, r.json()
    d = root / "labs" / "vpnbox"
    pod = doc_of(d)["pod"]
    assert (pod["network"], pod["desktop"], pod["vpn"], pod["vpn_auth"]) == ("nat", True, "vpn/my_lab.ovpn", "vpn/auth.txt")
    assert mode_of(d / "vpn" / "my_lab.ovpn") == 0o600 and mode_of(d / "vpn" / "auth.txt") == 0o600
    assert c.post("/api/commands/new", json={"work": "flag-hunt", "owner": "lab", "slug": "nodesk", "scope": "host 10.0.0.5"}).json()["ok"]
    assert "pod" not in doc_of(root / "labs" / "nodesk")                  # no desktop unless asked
    trail = (root / ".audit.jsonl").read_text()
    assert "Winter2026" not in trail and "--creds=[redacted]" in trail     # a provided credential never reaches the trail
    form = next(a for a in audit_lines(root) if a["path"] == "/api/commands/new" and a["form"].get("slug") == "vpnbox")["form"]
    assert form["creds"] == "[redacted 16 chars]" and form["vpn"] == "<file my lab.ovpn>"

    for body, status, why in (({"work": "flag-hunt", "owner": "lab", "slug": "box8", "platform": "hackerone"}, 400, "per-finding"),
                               ({"work": "flag-hunt", "owner": "lab", "slug": "box9", "network": "bridge"}, 400, "network"),
                               ({"work": "pentest", "owner": "homelab", "slug": "x"}, 400, "owner"),
                               ({"work": "pentest", "owner": "own", "slug": "x", "mode": "ctf"}, 409, "ctf"),
                               ({"work": "flag-hunt", "owner": "lab", "slug": "box1"}, 409, "exists")):
        r = c.post("/api/commands/new", json={"scope": "host 10.0.0.5", **body})
        assert r.status_code == status and r.json()["ok"] is False and why in r.json()["error"], (body, r.json())
    assert not any((root / "labs" / slug).exists() for slug in ("box8", "box9")) and not (root / "own").exists()
    assert (root / "labs" / "box1" / "magi.db").exists()                # the engagement that was there stays


def test_pod_up_after_create_goes_through_the_host_agent_and_a_pod_that_cannot_be_created_leaves_the_engagement(tmp_path):
    agent = FakeAgent()
    c, root, _d = seeded_client(tmp_path, browser=True, agent_factory=agent)
    r = c.post("/api/commands/new", json={"work": "flag-hunt", "owner": "lab", "slug": "auto", "scope": "host 10.0.0.9", "up": True})
    assert r.status_code == 200 and r.json()["ok"] is True and r.json()["incomplete"] is False and "job j-up" in r.json()["message"]
    assert [op for op, _ in agent.calls] == ["up"] and agent.calls[0][1].endswith("labs/auto")
    assert c.post("/api/commands/new", json={"work": "flag-hunt", "owner": "lab", "slug": "manual", "scope": "host 10.0.0.9"}).json()["ok"] is True
    assert len(agent.calls) == 1                                        # opt-out: no agent call

    agent.down = True                                                   # the engagement is created, its pod is not
    r = c.post("/api/commands/new", json={"work": "flag-hunt", "owner": "lab", "slug": "noagent", "scope": "host 10.0.0.9", "up": True})
    assert r.status_code == 200 and r.json()["ok"] is True and r.json()["incomplete"] is True
    assert (root / "labs" / "noagent" / "magi.db").exists()
    line = audit_lines(root, "cmd.new")[-1]
    assert line["outcome"] == "ok" and line["engagement"] == "labs/noagent" and "pod" in line["detail"] and "agent" in line["detail"]


def test_an_archived_engagement_is_listed_restored_and_deleted_only_with_its_slug_typed(tmp_path):
    c, root, d = seeded_client(tmp_path, browser=True, docker_client=FakeDocker())
    live_heartbeat(d, "stopped")
    assert c.post("/api/e/labs/box1/commands/archive", json={"confirm": "yes"}).json()["ok"] is True
    (arc,) = (root / "_archive" / "labs").iterdir()
    (row,) = c.get("/api/archive").json()["rows"]
    assert (row["type"], row["work"], row["owner"], row["name"], row["slug"]) == ("labs", "flag-hunt", "lab", arc.name, "box1") and row["when"]["iso"]

    restored = {"name": f"labs/{arc.name}"}
    r = c.post("/api/commands/restore", json=restored)
    assert r.status_code == 200 and r.json()["redirect"] == {"engagement": {"type": "labs", "slug": "box1"}, "tab": None}
    assert (root / "labs" / "box1" / "magi.db").exists() and not arc.exists() and c.get("/api/archive").json() == {"rows": []}
    assert c.post("/api/commands/restore", json=restored).status_code == 404       # nothing is archived under that name now

    live_heartbeat(d, "stopped")
    assert c.post("/api/e/labs/box1/commands/archive", json={"confirm": "yes"}).json()["ok"] is True
    (arc,) = (root / "_archive" / "labs").iterdir()
    gone = {"name": f"labs/{arc.name}"}
    for confirm in (None, "box2", "yes"):                                # no word, another slug, a plain yes
        r = c.post("/api/commands/delete-archived", json=gone if confirm is None else {**gone, "confirm": confirm})
        assert r.status_code == 428 and "box1" in r.json()["error"] and arc.exists(), confirm
    r = c.post("/api/commands/delete-archived", json={**gone, "confirm": "box1"})
    assert r.status_code == 200 and r.json()["redirect"] == {"page": "/archive"} and not arc.exists()
    assert [a["outcome"] for a in audit_lines(root, "cmd.delete-archived")] == ["refused"] * 3 + ["ok"]


def _scope_of(root, path: str) -> list[tuple]:
    return [(e["kind"], e["value"]) for e in doc_of(root / path)["scope"]["in"]]


# ---------------------------------------------------------------- the index and the creation of an engagement
def test_the_new_command_reads_each_scope_line_leniently_reports_a_scope_its_work_does_not_take_and_refuses_an_invalid_one(
        tmp_path):
    c, root, _d = seeded_client(tmp_path, browser=True)
    assert c.post("/api/commands/new", json={"work": "pentest", "owner": "client", "slug": "acme", "scope": "host 10.20.0.5"}).json()["ok"] is True
    assert doc_of(root / "clients" / "acme")["pod"] == {"gateway": "enforce"}
    # case-insensitive kinds, aliases and bare values; a bare dotted name is that host
    r = c.post("/api/commands/new", json={
        "work": "flag-hunt", "owner": "lab", "slug": "lenient",
        "scope": ("CIDR 10.10.0.0/24\nIP 10.10.0.9\n*.corp.example\n10.20.0.0/16\nhttp://127.0.0.1:8080\n"
                  "https://app.example.com/login\nrepo github.com/org/proj@abc1234\nweb01.corp.example")})
    assert r.status_code == 200 and r.json()["ok"] is True, r.json()
    assert _scope_of(root, "labs/lenient") == [
        ("cidr", "10.10.0.0/24"), ("host", "10.10.0.9"), ("domain", "*.corp.example"), ("cidr", "10.20.0.0/16"),
        ("local_instance", "http://127.0.0.1:8080"), ("url", "https://app.example.com/login"), ("repo", "github.com/org/proj"),
        ("host", "web01.corp.example")]
    assert doc_of(root / "labs" / "lenient")["scope"]["in"][-2]["commit"] == "abc1234"
    # a scope its work does not take is created and reported (valid yaml, the problem named)
    r = c.post("/api/commands/new", json={"work": "code-audit", "owner": "own", "slug": "broken", "scope": "host 10.0.0.5"})
    assert r.status_code == 200 and r.json()["ok"] is True and "host:10.0.0.5" in r.json()["message"]
    assert (root / "own" / "broken").is_dir()
    # an invalid one leaves nothing behind
    for slug, scope in (("broken2", "repo not-a-repo@@"), ("broken3", "cidr 10.0.0.0/99")):
        r = c.post("/api/commands/new", json={"work": "flag-hunt", "owner": "lab", "slug": slug, "scope": scope})
        assert r.status_code == 409 and r.json()["ok"] is False and not (root / "labs" / slug).exists(), slug


def test_credentials_given_at_creation_or_added_later_stay_out_of_engagement_yaml_and_out_of_the_audit_trail(tmp_path):
    c, root, _d = seeded_client(tmp_path, browser=True)
    creds = "jdoe:pa:ss word\n\ntoken bearer-admin:eyJhbGciOiJIUzI1NiJ9.e30.x\napi-key prod:sk_live_123\n"
    r = c.post("/api/commands/new", json={"work": "flag-hunt", "owner": "lab", "slug": "pc", "scope": "host 10.0.0.5", "creds": creds})
    assert r.status_code == 200 and r.json()["ok"] is True, r.json()
    d = root / "labs" / "pc"
    assert not any(s in text_of(d) for s in ("pa:ss", "eyJhbGciOiJIUzI1NiJ9", "sk_live_123"))
    assert doc_of(d)["roe"]["provided_credentials"] == [
        {"username": "jdoe", "type": "password", "secret_file": "creds/jdoe.password"},
        {"name": "bearer-admin", "type": "token", "secret_file": "creds/bearer-admin.token"},
        {"name": "prod", "type": "api-key", "secret_file": "creds/prod.api-key"}]
    secret = d / "creds" / "jdoe.password"
    assert secret.read_text() == "pa:ss word" and mode_of(secret) == 0o600
    assert (d / "creds" / "bearer-admin.token").read_text() == "eyJhbGciOiJIUzI1NiJ9.e30.x"
    shown = c.get("/api/e/labs/pc/settings").json()["provided"]                  # the client sees where, never the secret
    assert [x["ref"] for x in shown] == ["evidence/provided/jdoe.password", "evidence/provided/bearer-admin.token",
                                         "evidence/provided/prod.api-key"]
    assert "pa:ss" not in c.get("/api/e/labs/pc/settings").text

    # the same label and type replaces, a new one is added
    r = c.post("/api/e/labs/pc/commands/cred-add", json={"creds": "jdoe:rotated\nsvc:x"})
    assert r.status_code == 200 and r.json()["ok"] is True
    entries = doc_of(d)["roe"]["provided_credentials"]
    assert [e.get("name") or e["username"] for e in entries] == ["bearer-admin", "prod", "jdoe", "svc"]
    assert secret.read_text() == "rotated"
    r = c.post("/api/e/labs/pc/commands/cred-add", json={"creds": "ssh-key root:-----BEGIN"})
    assert r.status_code == 400 and "engagement.yaml" in r.json()["error"]
    trail = (root / ".audit.jsonl").read_text()
    assert not any(s in trail for s in ("pa:ss", "rotated", "eyJhbGciOiJIUzI1NiJ9", "sk_live_123", "BEGIN"))

    # a malformed line refuses the whole creation and leaves nothing behind
    r = c.post("/api/commands/new", json={"work": "flag-hunt", "owner": "lab", "slug": "pc2", "scope": "host 10.0.0.5", "creds": "no-colon"})
    assert r.status_code == 400 and r.json()["ok"] is False and not (root / "labs" / "pc2").exists()


def test_a_bug_bounty_is_created_with_its_platform_and_ineligible_classes_and_other_work_refuses_them(tmp_path):
    c, root, _d = seeded_client(tmp_path, browser=True)
    scope = {"scope": "host 10.0.0.5"}
    r = c.post("/api/commands/new", json={"work": "bug-bounty", "owner": "program", "slug": "prog", "platform": "hackerone", **scope,
                                           "ineligible": "Self-XSS\r\n\r\n  Missing security headers \r\nClickjacking\r\n"})
    assert r.status_code == 200 and r.json()["ok"] is True, r.json()
    d = root / "programs" / "prog"
    assert doc_of(d)["deliverable"] == {"platform": "hackerone"}
    assert doc_of(d)["roe"]["ineligible"] == ["Self-XSS", "Missing security headers", "Clickjacking"]   # one per line
    recorded = {e["key"]: (e["value"], e["origin"]) for e in EventStore(d).log.events() if e["kind"] == "setting.set"}
    assert recorded["deliverable.platform"] == ("hackerone", "engagement")
    assert recorded["roe.ineligible"] == (["Self-XSS", "Missing security headers", "Clickjacking"], "engagement")
    rows = {x["key"]: x for g in c.get("/api/e/programs/prog/settings").json()["groups"] for card in g["cards"] for x in card["rows"]}
    assert rows["deliverable.platform"]["value"] == "hackerone" and rows["deliverable.platform"]["origin"] == "engagement"
    assert rows["roe.ineligible"]["value"] == ["Self-XSS", "Missing security headers", "Clickjacking"]
    # the fields a form posts untouched (the platform on its blank option, an empty textarea) set nothing, whatever the
    # work: a hidden block changes no engagement but a bug bounty's
    for home, work, owner, slug in (("programs", "bug-bounty", "program", "plain"), ("labs", "flag-hunt", "lab", "box9"),
                                    ("clients", "pentest", "client", "acme")):
        r = c.post("/api/commands/new", json={"work": work, "owner": owner, "slug": slug, "platform": "", "ineligible": "", **scope})
        assert r.status_code == 200 and r.json()["ok"] is True, (work, r.json())
        doc = doc_of(root / home / slug)
        assert "deliverable" not in doc and "roe" not in doc, work
    # any other work refuses them, and so does a platform the model lacks; nothing is created and the answer says why
    for body, why in (({"work": "pentest", "owner": "client", "slug": "acme2", "ineligible": "Self-XSS"}, "--ineligible"),
                      ({"work": "bug-bounty", "owner": "program", "slug": "prog2", "platform": "intigriti"}, "platform")):
        r = c.post("/api/commands/new", json={**body, **scope})
        assert r.status_code == 400 and r.json()["ok"] is False and why in r.json()["error"], (body, r.json())
    assert not any((root / dirs / slug).exists() for dirs, slug in (("labs", "box8"), ("clients", "acme2"), ("programs", "prog2")))


def test_a_pod_that_cannot_be_created_without_a_configured_agent_is_on_the_audit_line_of_the_engagement_that_was(tmp_path):
    c, root, _d = seeded_client(tmp_path, browser=True)
    r = c.post("/api/commands/new", json={"work": "flag-hunt", "owner": "lab", "slug": "noagent", "scope": "host 10.0.0.9", "up": True})
    assert r.status_code == 200 and r.json()["ok"] is True and r.json()["incomplete"] is True       # the pod failed
    assert (root / "labs" / "noagent" / "magi.db").exists()
    (line,) = audit_lines(root, "cmd.new")
    assert line["outcome"] == "ok" and line["engagement"] == "labs/noagent"
    assert "pod" in line["detail"] and "agent" in line["detail"]                                     # the pod failure is on it


def test_the_pod_job_a_new_engagement_started_is_the_one_its_header_shows(tmp_path):
    agent = FakeAgent()
    c, _root, _d = seeded_client(tmp_path, browser=True, agent_factory=agent)
    r = c.post("/api/commands/new", json={"work": "flag-hunt", "owner": "lab", "slug": "auto", "scope": "host 10.0.0.9", "up": True})
    assert "job j-up" in r.json()["message"]
    agent.listed = [pod_job(agent.calls[0][1], id="j-up", output="creating")]
    job = c.get("/api/e/labs/auto").json()["status"]["job"]
    assert job["id"] == "j-up" and "creating" in job["output"]


# ---------------------------------------------------------------- archive, restore, delete and the index
def test_archive_and_restore_and_delete_run_as_registry_commands_and_leave_their_audit_lines(tmp_path):
    c, root, d = seeded_client(tmp_path, browser=True)
    live_heartbeat(d, "stopped")
    r = command(c, "archive", confirm="1")
    assert r.status_code == 200 and r.json()["redirect"] == {"page": "/"} and not d.exists()
    (archived,) = (root / "_archive" / "labs").iterdir()
    assert "box1" not in index_lines(c)                                                                  # gone from the list
    r = c.post("/api/commands/restore", json={"name": f"labs/{archived.name}"})
    assert r.status_code == 200 and d.exists()
    line = audit_lines(root)[-1]
    assert line["action"] == "cmd.restore" and line["outcome"] == "ok" and line["engagement"] == "labs/box1"
    restored = c.get("/api/audit", params={"engagement": "labs/box1", "action": "cmd.restore"}).json()
    assert _actions(restored) == ["cmd.restore"]
    # delete needs the slug typed exactly: a wrong confirmation is refused and nothing is removed
    bad = command(c, "delete", confirm="nope")
    assert bad.status_code == 428 and "box1" in bad.json()["error"] and d.exists()
    r = command(c, "delete", confirm="box1", remove_pod=False)
    assert r.status_code == 200 and r.json()["redirect"] == {"page": "/"} and not d.exists()
    assert c.get("/api/e/labs/box1").status_code == 404


def test_deleting_reads_the_ledger_before_the_directory_goes_and_hands_its_sessions_to_the_runner_prune(tmp_path, monkeypatch):
    real_refs = PR.engagement_refs
    calls: list[tuple] = []

    def fake_refs(db):
        calls.append(("refs", Path(db).resolve()))
        return real_refs(db)

    def fake_prune(docker_client, cfg, refs):
        calls.append(("prune", len(refs), {r["session_id"] for r in refs}))
        return ""

    monkeypatch.setattr(PR, "engagement_refs", fake_refs)
    monkeypatch.setattr(LC, "prune_owned", fake_prune)
    c, _root, d = seeded_client(tmp_path, browser=True)
    live_heartbeat(d, "stopped")
    r = command(c, "delete", confirm="box1", remove_pod=False)
    assert r.status_code == 200 and not d.exists()
    refs_calls = [x for x in calls if x[0] == "refs"]
    prune_calls = [x for x in calls if x[0] == "prune"]
    assert refs_calls and prune_calls
    assert refs_calls[0][1] == d.resolve()                         # the ids were read while the ledger still existed
    assert prune_calls[0][1] == 1 and prune_calls[0][2] == {"sess-1"}       # the fixture's live session


def test_archiving_prunes_the_engagements_sessions_and_a_runner_that_is_down_never_blocks_it(tmp_path, monkeypatch):
    c, root, d = seeded_client(tmp_path, browser=True)
    live_heartbeat(d, "stopped")
    monkeypatch.setattr(LC, "prune_owned", lambda docker_client, cfg, refs:
                        "; runner session state NOT fully pruned (pi: connection refused)")
    r = command(c, "archive", confirm="1")
    assert r.status_code == 200 and r.json()["ok"] is True and not d.exists()
    assert "connection refused" in r.json()["message"]               # the runner's failure is in the answer
    assert len(audit_lines(root, "cmd.archive")) == 1


def test_a_magi_process_that_outlives_its_heartbeat_keeps_the_engagement_live_for_archive_and_delete(tmp_path, monkeypatch):
    """A `magi run` process of another engagement does not count."""
    monkeypatch.setenv("MAGI_RUN_CONTAINER", "magi-core")
    monkeypatch.setattr(R, "PROCS_TTL", 0.0)
    dk = FakeDocker()
    core = dk.core(LINGERING_RUN, (77, 30, "magi run --row 10.0.0.5 -d /magi/engagements/labs/other"))
    c, _root, d = seeded_client(tmp_path, browser=True, docker_client=dk)
    live_heartbeat(d, "stopped")
    pid = str(LINGERING_RUN[0])

    def acts() -> dict[str, dict]:
        return actions(c)
    assert not acts()["archive"]["available"] and pid in acts()["archive"]["reason"]
    assert not acts()["delete"]["available"] and pid in acts()["delete"]["reason"]
    r = command(c, "archive", confirm="yes")
    assert r.status_code == 409 and pid in r.json()["error"] and d.exists()
    typed = c.post("/api/e/labs/box1/console", json={"text": "/delete --confirm=box1"}).json()
    assert typed["ok"] is False and pid in typed["message"] and d.exists()
    core.procs = core.procs[1:]                                                  # the lingering run ended
    assert acts()["archive"]["available"] and acts()["delete"]["available"]


def _lifecycle_effects(root: Path) -> dict:
    """What a lifecycle command left: the archives and every live engagement.yaml under the root."""
    arc = sorted(re.sub(r"@\d{8}T\d{6}Z", "@STAMP", f"{p.parent.name}/{p.name}") for p in (root / "_archive").glob("*/*"))
    return {"archive": arc, "engagements": {f"{p.parent.name}/{p.name}": doc_of(p) for p in root.glob("[!_]*/*")}}


def _on_surface(surface: str, root: Path, d: Path, slug: str, line: str, args: list[str], form: dict) -> tuple[bool, str]:
    """Run registry command `slug` on `surface` (a typed console line over the API, the CLI, or the command API): (ok, the
    answer an operator reads). A root command's console is the one of labs/other."""
    root_command = REGISTRY[slug].root
    if surface == "cli":
        res = CliRunner().invoke(cli, [*args, *(["--root", str(root)] if root_command else ["-d", str(d)])])
        return res.exit_code == 0, (res.stdout if res.exit_code == 0 else res.output).strip().removeprefix("magi: REFUSED: ")
    c = signed_in(root)
    at = "/api/e/labs/other" if root_command else f"/api/e/{d.parent.name}/{d.name}"
    if surface == "api":
        r = c.post(f"/api/commands/{slug}" if root_command else f"{at}/commands/{slug}", json=form)
        return r.json()["ok"], r.json().get("message") or r.json()["error"]
    r = c.post(f"{at}/console", json={"text": line}).json()
    return r["ok"], r["message"].removeprefix("refused: ")


@pytest.fixture
def lifecycle_fakes(monkeypatch):
    """Stubs the runner prune and the pod purge, on which the parity of the three surfaces does not depend."""
    monkeypatch.setattr(LC, "prune_owned", lambda *_a, **_k: "")
    monkeypatch.setattr(LC, "purge_pod", lambda *_a, **_k: "; pod purged")
    monkeypatch.delenv("MAGI_ENGAGEMENT_DIR", raising=False)
    return monkeypatch


@pytest.mark.parametrize(("slug", "line", "args", "form"), [
    ("archive", "/archive --yes", ["archive", "--yes"], {"confirm": "1"}),
    ("delete", "/delete --confirm=box1", ["delete", "--confirm", "box1"], {"confirm": "box1"})])
def test_archive_and_delete_are_refused_with_the_reason_on_every_surface_while_a_run_is_live(
        tmp_path, lifecycle_fakes, slug, line, args, form):
    reasons = set()
    for surface in ("console", "cli", "api"):
        root, d = seed_engagement(tmp_path / surface)
        live_heartbeat(d, "running", running=("10.0.0.5",))
        before = _lifecycle_effects(root)
        ok, msg = _on_surface(surface, root, d, slug, line, args, form)
        assert not ok and msg, (surface, msg)
        reasons.add(msg.removeprefix("refused: "))
        assert _lifecycle_effects(root) == before and d.exists(), surface                    # nothing changed
    assert len(reasons) == 1, reasons                                                        # one reason, every surface


def test_relative_times_carry_the_iso_time():
    now = datetime(2026, 10, 9, 18, 0, tzinfo=UTC)
    # (timestamp, its ISO form, the number its relative form states: none under a minute)
    cases = (("2026-10-09T17:59:30Z", "2026-10-09T17:59:30Z", None), ("2026-10-09T17:55:00+00:00", "2026-10-09T17:55:00Z", 5),
             ("2026-10-09T14:00:00Z", "2026-10-09T14:00:00Z", 4), ("20261007T120000Z", "2026-10-07T12:00:00Z", 2))
    shown = []
    for ts, iso, count in cases:
        got = ago(ts, now)
        assert got and got["iso"] == iso and re.findall(r"\d+", got["rel"]) == ([] if count is None else [str(count)]), ts
        shown.append(got["rel"])
    assert len(set(shown)) == len(cases)                                      # one form per bucket
    assert (ago((now - timedelta(days=90)).isoformat(), now) or {}).get("rel") == "2026-07-11"     # older: the date
    assert ago(None) is None and ago("garbage") is None


def test_an_engagements_line_says_its_run_its_findings_its_spend_its_last_activity_and_its_next_command(tmp_path, monkeypatch):
    c, _root, d = seeded_client(tmp_path, browser=True)
    pod_status_is(monkeypatch, {"status": "running"})
    with EventStore(d) as s:
        s.runs.record_usage(worker_id="handler-2", role="handler", binding="glm", input_tokens=10, output_tokens=1,
                            cost_usd=1.5, cost_source="reported")
    line = index_lines(c)["box1"]
    assert (line["id"], line["work"], line["owner"], line["co_alive"], line["findings"], line["cost"], line["error"]) == (
        "labs/box1", "flag-hunt", "lab", False, {"low": 1}, 1.5, None)
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", line["last"]["iso"])
    assert (line["next"]["label"], line["next"]["a"]["slug"]) == ("Start", "start")


def test_the_index_is_searched_by_name_work_and_owner_and_sets_apart_what_runs_or_waits(tmp_path):
    """What waits for the operator or has a live run stands in a group of its own; the rest opens with ten lines."""
    c, root, d = seeded_client(tmp_path, browser=True)
    for n in range(12):
        shutil.copytree(d, root / "labs" / f"copy-{n:02}")
    c.post("/api/commands/new", json={"work": "pentest", "owner": "client", "slug": "acme", "scope": "host 10.0.0.9"})
    assert command(c, "hold", target="10.0.0.5").json()["ok"] is True
    live_heartbeat(root / "labs" / "copy-03", "running")

    def groups(**q: str) -> list[tuple[str, int, int, int]]:
        return [(g["key"], g["total"], g["left"], len(g["rows"])) for g in c.get("/api/engagements", params=q).json()["groups"]]
    assert groups() == [("active", 2, 0, 2), ("rest", 12, 2, 10)] and {*index_lines(c, group="active")} == {"box1", "copy-03"}
    assert groups(group="rest", page="2") == [("rest", 12, 0, 2)]
    assert [*index_lines(c, q="Copy 1")] == [*index_lines(c, q="copy-1")] and {*index_lines(c, q="copy-1")} == {"copy-10", "copy-11"}
    assert [*index_lines(c, q="pentest client")] == ["acme"] and index_lines(c, q="nothing of it") == {}


def test_a_damaged_archived_ledger_reads_as_unavailable_not_as_an_error(tmp_path):
    c, root, d = seeded_client(tmp_path, browser=True)
    live_heartbeat(d, "stopped")
    assert command(c, "archive", confirm="yes").json()["ok"] is True
    (arc,) = (root / "_archive" / "labs").iterdir()
    (arc / "magi.db").write_bytes(b"not a database")
    r = c.get(f"/api/e/labs/{arc.name}")
    assert r.status_code == 409
    assert c.get("/api/archive").status_code == 200                              # the listing opens no ledger


def test_an_archived_engagement_is_never_written_and_only_its_read_views_resolve_it(tmp_path):
    c, root, d = seeded_client(tmp_path, browser=True)
    live_heartbeat(d, "stopped")
    assert command(c, "archive", confirm="yes").json()["ok"] is True
    (arc,) = (root / "_archive" / "labs").iterdir()
    e = f"/api/e/labs/{arc.name}"
    before = (ledger_mark(arc), (arc / "engagement.yaml").read_text())
    for path, body in (("/commands/note", {"text": "x", "confirm": "yes"}), ("/commands/archive", {"confirm": "yes"}),
                       ("/console", {"text": "/note x"}), ("/edit/brief", {"text": "x"}), ("/threads/planner/messages", {})):
        assert c.post(e + path, json=body).status_code == 404, path
    for path in ("/frags/status", "/frags/findings", "/frags/pod", "/targets", "/targets/10.0.0.5",
                 "/file?path=/workspace/x", "/terminal", "/desktop", "/coordinator", "/log/stream", "/frags/jobs", "/settings",
                 "/tabs/console"):
        assert c.get(e + path).status_code == 404, path
    assert c.get(e + "/actions").json() == {"commands": [], "console": []}       # no command is offered on an archive
    assert (ledger_mark(arc), (arc / "engagement.yaml").read_text()) == before


def _index_reads(archive: str | None = None) -> list[str]:
    """The reads of the index, the Archive, the inbox and the audit trail, and of an archive's own trail."""
    return ["/api/engagements", "/api/archive", "/api/inbox", "/api/audit",
            *([f"/api/audit?engagement=labs/{archive}"] if archive else [])]


def test_a_ledger_below_the_floor_is_listed_as_refused_beside_the_engagements_that_open(tmp_path):
    """Live or archived, its listing carries the refusal in place of its figures, its page and Start answer 409, and no
    read writes it."""
    c, root, d = seeded_client(tmp_path, browser=True)
    refused, said = {}, {}
    for slug, schema in (("oldevent", False), ("oldschema", True), ("gone", True)):
        refused[slug] = root / "labs" / slug
        shutil.copytree(d, refused[slug])
        said[slug] = below_the_floor(refused[slug], schema=schema)
    refused["gone"] = archived(root, refused["gone"])
    marks = {slug: ledger_mark(o) for slug, o in refused.items()}
    for url in (*_index_reads(refused["gone"].name), "/api/system"):
        assert c.get(url).status_code == 200, url
    rows = index_lines(c)
    assert set(rows) == {"box1", "oldevent", "oldschema"} and (rows["box1"]["work"], rows["box1"]["owner"], rows["box1"]["error"]) == ("flag-hunt", "lab", None)
    assert {slug: rows[slug]["error"] for slug in ("oldevent", "oldschema")} == {k: v for k, v in said.items() if k != "gone"}
    inbox = c.get("/api/inbox").json()
    assert [g["engagement"]["slug"] for g in inbox["gates"]] == ["box1"]
    assert {x["slug"]: x["error"] for x in inbox["unreadable"]} == {slug: f"LedgerTooOld: {said[slug]}" for slug in ("oldevent", "oldschema")}
    (gone,) = c.get("/api/archive").json()["rows"]
    assert (gone["name"], gone["work"], gone["error"]) == (refused["gone"].name, "?", f"LedgerTooOld: {said['gone']}")
    for slug, name in (("oldevent",) * 2, ("oldschema",) * 2, ("gone", refused["gone"].name)):
        r = c.get(f"/api/e/labs/{name}")
        assert r.status_code == 409 and said[slug] in r.json()["detail"], name
    for slug in ("oldevent", "oldschema"):
        r = c.post(f"/api/e/labs/{slug}/commands/start", json={})
        assert r.status_code == 409 and said[slug] in str(r.json()), r.text
    listed = CliRunner().invoke(cli, ["ls", "--root", str(root)])
    assert listed.exit_code == 0, listed.output
    assert [ln.split()[0] for ln in listed.output.splitlines() if "magi.db is too old" in ln] == ["labs/oldevent", "labs/oldschema"], listed.output
    assert [ln.split()[0] for ln in listed.output.splitlines()] == ["labs/box1", "labs/oldevent", "labs/oldschema"]
    assert CliRunner().invoke(cli, ["ls", "--root", str(root), "--archived"]).output.split() == [f"labs/{refused['gone'].name}"]
    assert {slug: ledger_mark(o) for slug, o in refused.items()} == marks


def test_the_index_the_archive_and_the_audit_reads_render_from_a_read_only_engagement_and_archive(tmp_path):
    root, d = seed_engagement(tmp_path)
    with read_only_client(root, d) as c:
        for url in _index_reads("box1@20261010T000000Z"):
            r = c.get(url)
            assert r.status_code == 200, (url, r.status_code)
        index = index_lines(c)
        assert "ro" in index and "readonly database" not in json.dumps(index)
        assert "box1@20261010T000000Z" in [x["name"] for x in c.get("/api/archive").json()["rows"]]


def test_an_archived_engagements_events_and_intel_read_through_a_read_only_ledger_and_offer_no_command(tmp_path, monkeypatch):
    c, root, d = seeded_client(tmp_path, browser=True)
    live_heartbeat(d, "stopped")
    assert command(c, "archive", confirm="yes").json()["ok"] is True
    (arc,) = (root / "_archive" / "labs").iterdir()

    watch = ArchiveWatch(arc, monkeypatch)
    url = f"/api/e/labs/{arc.name}"
    assert [r["name"] for r in c.get("/api/archive").json()["rows"]] == [arc.name]
    assert c.get(url).json()["tabs"] == ["targets", "findings", "activity", "intel"]            # no run, pod or settings
    events = c.get(f"{url}/frags/events").json()
    assert "finding.add" in {e["kind"] for e in events["rows"]}
    activity = c.get(f"{url}/tabs/activity", params={"sub": "events"}).json()
    assert activity["subs"] == {"events": "Events"} and "finding.add" in activity["kinds"]
    (host,) = c.get(f"{url}/frags/host", params={"host": "10.0.0.5"}).json()["host"]["maps"]
    assert host["host"] == "10.0.0.5" and [(p["port"], p["proto"]) for p in host["ports"]] == [(22, "tcp")]
    assert c.get(f"{url}/tabs/intel", params={"sub": "notes"}).json()["a"] == {}
    assert watch.read_only()
    assert watch.unchanged()
