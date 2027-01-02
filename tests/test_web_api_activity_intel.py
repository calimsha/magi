"""The client's Activity lists and Intel tab (`web/api/reads.py` and the tab models they read): the pages and filters
of the views, the Intel sub-views and the commands the client runs, the chain, and the read-only guarantee of every
read."""
import hashlib
import json
import time

import pytest
from fixtures import ways
from fixtures.accounts import CredRig
from fixtures.engyaml import edit_doc, new_engagement, set_scope
from fixtures.fake_docker import FakeDocker
from fixtures.frozen import frozen_cfg
from fixtures.ledger_seed import as_worker, attempt, came_of, each_line, journal_of, on_a_line, seed, spawn
from fixtures.lifecycle import lifecycle
from fixtures.trufflehog import script_line, trufflehog_line
from fixtures.web import (
    ENG,
    HOSTILE_MARKUP,
    archived,
    command,
    pod_running,
    read_only_client,
    seed_engagement,
    seeded_client,
    signed_in,
)
from fixtures.worker import context_of, mcp_over, text_caller

from magi.commands import lifecycle as LC
from magi.engagement import artifacts as AF
from magi.engagement.loader import sync_ledger
from magi.engagement.render import Selection, render
from magi.ingest import bloodhound as BH
from magi.state import EventStore
from magi.state import access as AC
from magi.state.views import viewed
from magi.web.api.reads import ARCHIVED_FRAGMENTS, FRAGMENTS
from magi.web.tabs import SUBTABS


def _transcripts(d, n: int, path: str = "/workspace/jobs/j{i:02d}.out") -> None:
    """`n` exec transcripts (`cmd <i>`, the last the newest) in `d`'s ledger, each at `path` formatted
    with its `i`."""
    with EventStore(d) as st:
        for i in range(n):
            st.runs.record_transcript(ts=time.time() + i, worker_id="w", tool="exec", summary=f"cmd {i}", path=path.format(i=i),
                                      exit_code=0, duration_ms=1)


def test_jobs_and_transcripts_come_in_pages_newest_first(tmp_path, monkeypatch):
    c, _root, d = seeded_client(tmp_path, browser=True)
    pod_running(monkeypatch, jobs=[{"job_id": f"j{i:02d}", "status": "done", "exit_code": 0, "label": f"cmd {i}"}
                                   for i in range(35)])
    _transcripts(d, 35)
    for name in ("jobs", "transcripts"):
        pages = [c.get(f"{ENG}/frags/{name}", params={"page": n}).json() for n in (1, 2)]
        assert [(p["page"], p["pages"], p["total"], len(p["rows"])) for p in pages] == [(1, 2, 35, 30), (2, 2, 35, 5)], name
    first, second = (c.get(f"{ENG}/frags/transcripts", params={"page": n}).json()["rows"] for n in (1, 2))
    assert [r["summary"] for r in first[:2]] == ["cmd 34", "cmd 33"] and second[-1]["summary"] == "cmd 0"   # newest first
    assert first[0]["path"] == "/workspace/jobs/j34.out"
    assert first[0]["exit_code"] == 0


def test_the_transcripts_list_and_its_count_leave_the_issued_proof_markers_out(tmp_path):
    """A proof marker the harness issued is indexed beside the exec calls, yet the Activity transcripts list shows the
    calls alone: no marker row, and a page count of the calls."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    _transcripts(d, 30)
    with EventStore(d) as st:
        markers = {st.runs.issue_marker("w") for _ in range(3)}
        assert all(st.runs.marker_issued(m) for m in markers)
    page = c.get(f"{ENG}/frags/transcripts").json()
    assert (page["total"], page["pages"], len(page["rows"])) == (30, 1, 30)
    assert not {r["summary"] for r in page["rows"]} & markers


def test_each_intel_sub_view_holds_the_rows_it_shows_and_every_count(tmp_path):
    c, _root, _d = seeded_client(tmp_path, browser=True)
    base = {"type", "slug", "tab", "sub", "subs", "reads", "counts"}
    own = {"components": {"components"}, "artifacts": {"artifacts"},
           "chain": {"hops", "several", "path"},
           "creds": {"creds"}, "access": {"access"}, "ops": {"cleanup", "owed", "listeners", "guardrails", "a"},
           "notes": {"notes", "version", "a"}}
    assert set(own) == set(SUBTABS["intel"])
    models = {sub: c.get(f"{ENG}/tabs/intel", params={"sub": sub}).json() for sub in own}
    for sub, keys in own.items():
        assert set(models[sub]) == base | keys, sub
        notes = {"notes": len(models["notes"]["notes"])} if sub == "notes" else {}
        assert models[sub]["counts"] == {"components": 0, "artifacts": 0, "creds": 0, "access": 0, "ops": 1} | notes, sub
    assert list(models["ops"]["a"]) == ["cleanup-waive"] and list(models["notes"]["a"]) == ["note"]
    assert models["ops"]["a"]["cleanup-waive"]["choices"] == {"id": ["c1"]}


def test_cleanup_waive_and_a_note_run_through_the_registry_as_the_intel_views_send_them(tmp_path):
    """The views send `cleanup-waive` with the ids as a JSON list and its note, `note` with its text; the
    confirm-level waiver is refused without the confirmation and nothing is recorded."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    waive = {"id": ["c1"], "note": "the lab resets when stopped"}
    r = command(c, "cleanup-waive", **waive)
    assert r.status_code == 428 and EventStore(d).state["cleanup"][0]["status"] == "open"
    r = command(c, "cleanup-waive", **waive, confirm="yes")
    assert r.status_code == 200 and r.json()["ok"] is True
    ops = c.get(f"{ENG}/tabs/intel", params={"sub": "ops"}).json()
    assert [(x["id"], x["status"]) for x in ops["cleanup"]] == [("c1", "waived")]
    assert ops["a"]["cleanup-waive"]["available"] is False and ops["a"]["cleanup-waive"]["reason"]
    notes = c.get(f"{ENG}/tabs/intel", params={"sub": "notes"}).json()
    assert notes["a"]["note"]["available"] is True


def test_the_credentials_tab_and_the_notes_say_what_a_decision_did_to_a_credential(tmp_path):
    """A policy's denial leaves the key `pending`; the operator's decision reads `denied` or `approved`."""
    root = tmp_path / "engagements"
    (root / "client").mkdir(parents=True)
    rig = CredRig(root / "client", "auto", type_="client")
    key, other, base = "evidence/found/svc.key", "loot/other.key", "/api/e/client/e"
    c, call = signed_in(root), rig.tools()

    def shown() -> tuple[dict[str, str], str]:
        """Each credential's status in the tab, and the newest note of a decision."""
        creds = c.get(f"{base}/tabs/intel", params={"sub": "creds"}).json()["creds"]
        notes = c.get(f"{base}/frags/notes").json()["notes"]
        return {x["cred"]: x["status"] for x in creds}, next(n["text"] for n in notes if "cred-use gate on" in n["text"])

    def asks(ref: str) -> None:
        said = call("gate_request", kind="cred-use", cred=ref, next_step="log in as svc", finding=lead)
        assert said.startswith("parked: gate recorded"), said
    try:
        rig.store.apply({"kind": "finding.lead", "title": "a key leak", "scope_item": "10.0.0.5", "root_cause": "key-leak",
                         "lead_from": "labs/v1 F-007", "severity": "high"}, actor="operator")
        lead = rig.store.state["findings"][-1]["id"]
        for ref in (key, other):
            rig.record(call, ref)
        use = f"ssh -i {key} root@10.0.0.5 id"
        assert not rig.runs(call, use)
        rig.passes()
        for status in ("denied", None):                          # not told yet, then told by the next use and closed
            assert [g["status"] for g in rig.gates("cred-use")] == ([status] if status else [])
            creds, note = shown()
            assert creds == {key: "pending", other: "pending"}
            assert "gate policy" in note and f"{key} stays undecided" in note, note
            assert status is None or not rig.runs(call, use)
        for word, ref, status, did in (("deny", key, "denied", f"{key} is barred for every row"),
                                       ("approve", other, "approved", f"Every row may use {other}")):
            asks(ref)
            rig.decides(word, ref)
            creds, note = shown()
            assert creds[ref] == status and "gate policy" not in note and did in note, note
    finally:
        rig.close()


def test_an_archived_engagements_intel_offers_no_command(tmp_path):
    c, root, d = seeded_client(tmp_path, browser=True)
    arc = archived(root, d)
    for sub, rows in (("components", "components"), ("ops", "cleanup"), ("notes", "notes")):
        m = c.get(f"/api/e/labs/{arc.name}/tabs/intel", params={"sub": sub}).json()
        assert rows in m and m.get("a", {}) == {}, sub
        assert m.get("owed", ["c1"]) == ["c1"], sub                 # what it owes stays owed, though nothing can be waived


# ---------------------------------------------------------------- the lists: events, pages, fragments
def test_the_events_come_as_lines_a_page_before_a_position_at_a_time_under_their_filters_and_one_whole(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    tab = c.get(f"{ENG}/tabs/activity", params={"sub": "events", "kind": "gate.open", "scope_item": "10.0.0.5"}).json()
    assert tab["filters"] == {"kind": "gate.open", "scope_item": "10.0.0.5"}
    assert {"gate.open", "finding.add"} <= set(tab["kinds"])                       # every kind the ledger holds, not only the filtered
    with EventStore(d) as st:
        for i in range(120):
            st.apply({"kind": "steer", "scope_item": "10.0.0.5", "text": f"try {i}"})
        whole = [e["seq"] for e in reversed(st.log.events())]

    def page(**q) -> dict:
        return c.get(f"{ENG}/frags/events", params=q).json()

    def walked(**q) -> list[dict]:
        rows, more = [], True
        while more:
            got = page(**q, **({"before": rows[-1]["seq"]} if rows else {}))
            assert len(got["rows"]) == 50 or not got["more"]
            rows, more = rows + got["rows"], got["more"]
        return rows
    assert [e["seq"] for e in walked()] == whole                                   # newest first, none twice, none left out
    steers = walked(kind="steer")
    assert [e["summary"].split(",")[0] for e in steers] == [f"text=try {i}" for i in range(119, -1, -1)]
    assert [e["seq"] for e in walked(scope_item="try 1")] == [e["seq"] for e in steers if "try 1" in e["summary"]]    # by its text
    assert set(steers[0]) == {"seq", "ts", "kind", "actor", "scope_item", "summary"}                      # a line, no record
    assert page(kind="steer", before="x")["rows"] == page(kind="steer")["rows"]
    one = c.get(f"{ENG}/frags/event", params={"id": steers[0]["seq"]}).json()["event"]
    assert {k: one[k] for k in steers[0]} == steers[0]
    assert json.loads(one["payload"])["text"] == "try 119" and json.loads(one["payload"])["scope_item"] == "10.0.0.5"
    assert [c.get(f"{ENG}/frags/event", params={"id": x}).json()["event"] for x in ("", "x", "0", "999999")] == [None] * 4


def test_a_page_past_the_end_is_the_last_one_a_page_that_is_no_number_is_the_first_and_no_rows_is_one_page(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    empty = c.get(f"{ENG}/frags/transcripts", params={"page": 9}).json()
    assert (empty["rows"], empty["page"], empty["pages"], empty["total"]) == ([], 1, 1, 0)
    _transcripts(d, 65, path="/workspace/jobs/j{i}")

    def page(n) -> dict:
        return c.get(f"{ENG}/frags/transcripts", params={"page": n}).json()
    assert [(p["page"], p["pages"], len(p["rows"])) for p in map(page, (3, 9, 0, "x", -4))] == [
        (3, 3, 5), (3, 3, 5), (1, 3, 30), (1, 3, 30), (1, 3, 30)]
    assert page(3)["rows"][-1]["summary"] == "cmd 0" and page(0)["rows"][0]["summary"] == "cmd 64"


def test_the_jobs_list_says_why_it_is_empty_when_the_pod_cannot_be_read(tmp_path, monkeypatch):
    c, _root, _d = seeded_client(tmp_path, browser=True)

    def unreachable(*_a, **_k):
        raise RuntimeError("connection refused")
    monkeypatch.setattr("magi.web.tabs.activity.pod_jobs", unreachable)
    r = c.get(f"{ENG}/frags/jobs")
    assert r.status_code == 200 and r.json()["rows"] == [] and "connection refused" in r.json()["error"]


def test_only_the_pages_fragments_exist_and_an_archive_serves_the_four_its_ledger_fills(tmp_path, monkeypatch):
    c, root, d = seeded_client(tmp_path, browser=True)
    pod_running(monkeypatch, jobs=[])
    for gone in ("log", "coverage", "gates", "debrief", "console", "workers", "nope"):          # not fragments of the page
        assert c.get(f"{ENG}/frags/{gone}").status_code == 404, gone
    assert c.get(f"{ENG}/tabs/nope").status_code == 404
    arc = archived(root, d)
    base = f"/api/e/labs/{arc.name}"
    for name in FRAGMENTS:
        assert c.get(f"{base}/frags/{name}").status_code == (200 if name in ARCHIVED_FRAGMENTS else 404), name
    assert c.get(f"{base}/tabs/console").status_code == 404                                  # an archive has no run to show
    arch = c.get(f"{base}/tabs/activity", params={"sub": "live"}).json()
    assert arch["sub"] == "events" and "lines" not in arch and list(arch["subs"]) == ["events"]


def test_a_fragment_the_poll_already_shows_answers_204_by_its_version_and_an_unversioned_one_renders_every_poll(tmp_path, monkeypatch):
    c, root, d = seeded_client(tmp_path, browser=True)
    pod_running(monkeypatch, jobs=[])

    def poll(base: str, name: str, v: str) -> int:
        return c.get(f"{base}/frags/{name}", params={"v": v}).status_code
    versions = {name: c.get(f"{ENG}/frags/{name}").json()["version"] for name in ("notes", "hops")}
    for name, shown in versions.items():                                                   # versioned by what they read
        assert poll(ENG, name, shown) == 204 and poll(ENG, name, "stale") == 200, name
    for name in ("sessions", "transcripts", "coordinator", "jobs"):                          # no version: every poll renders
        assert c.get(f"{ENG}/frags/{name}").json()["version"] is None, name
        assert [poll(ENG, name, versions["hops"]) for _ in range(2)] == [200, 200], name
    events = c.get(f"{ENG}/frags/events", params={"kind": "finding.add"}).json()["version"]  # the filters it reads under count
    assert c.get(f"{ENG}/frags/events", params={"kind": "finding.add", "v": events}).status_code == 204
    assert c.get(f"{ENG}/frags/events", params={"kind": "gate.open", "v": events}).status_code == 200
    assert c.get(f"{ENG}/frags/events", params={"kind": "finding.add", "before": 5, "v": events}).status_code == 200
    assert c.get(f"{ENG}/tabs/intel", params={"sub": "notes"}).json()["version"] == versions["notes"]       # the page shows what its poll sends
    with EventStore(d) as st:
        st.apply({"kind": "journal", "category": "operator", "text": "a new note"})
    assert poll(ENG, "notes", versions["notes"]) == 200 and poll(ENG, "hops", versions["hops"]) == 204     # a note is no link
    versions = {name: c.get(f"{ENG}/frags/{name}").json()["version"] for name in ("notes", "hops")}
    arc = archived(root, d)
    base = f"/api/e/labs/{arc.name}"
    assert [poll(base, name, v) for name, v in versions.items()] == [204, 204] and poll(base, "events", "stale") == 200


# ---------------------------------------------------------------- Intel: components, ops, notes
def test_the_components_come_as_lines_a_page_at_a_time_and_one_whole_by_its_path(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as s:
        s.apply_many([{"kind": "map.upsert_component", "component": f"repo/c{n:02d}", "facts": [{"what": "sink", "value": "eval"}]}
                      for n in range(27)], actor="coordinator")

    def page(**q):
        m = c.get(f"{ENG}/tabs/intel", params={"sub": "components", **q}).json()
        assert m["counts"]["components"] == m["components"]["total"] == 27
        return m["components"]
    assert [x["path"] for x in page()["rows"]] == [f"repo/c{n:02d}" for n in range(25)]
    assert [x["path"] for x in page(page=2)["rows"]] == ["repo/c25", "repo/c26"] == [x["path"] for x in page(page=9)["rows"]]
    assert page()["rows"][0] == {"path": "repo/c00", "language": None, "kind": None, "entrypoints": 0, "facts": 1}
    one = c.get(f"{ENG}/frags/component", params={"id": "repo/c26"}).json()["component"]
    assert one["path"] == "repo/c26" and [(g["what"], g["facts"][0]["value"]) for g in one["fact_groups"]] == [("sink", "eval")]
    assert c.get(f"{ENG}/frags/component", params={"id": "repo/none"}).json()["component"] is None


def test_the_intel_counts_are_the_rows_shown_and_a_note_round_trips(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as s:
        s.apply({"kind": "deadend.add", "objective": "brute ssh", "failure_signature": "lockout", "target": "10.0.0.5",
                 "deadend_kind": "structural"})
    ops = c.get(f"{ENG}/tabs/intel", params={"sub": "ops"}).json()
    assert [(x["id"], x["what"], x["where"], x["status"]) for x in ops["cleanup"]] == [("c1", "marker file", "/tmp/x", "open")]
    counts = ops["counts"]
    assert (counts["ops"], counts["components"], counts["creds"]) == (1, 0, 0)                 # a dead end is on the Findings tab
    notes = c.get(f"{ENG}/tabs/intel", params={"sub": "notes"}).json()
    n0, v = len(notes["notes"]), notes["version"]
    assert notes["counts"]["notes"] == n0
    assert c.get(f"{ENG}/frags/notes", params={"v": v}).status_code == 204                 # unchanged ledger: the poll keeps its rows
    r = command(c, "note", text="check the backup share")
    assert r.status_code == 200 and r.json()["ok"] is True
    frag = c.get(f"{ENG}/frags/notes", params={"v": v})
    assert frag.status_code == 200 and frag.json()["notes"][0]["text"] == "operator: check the backup share"
    assert frag.json()["version"] != v
    assert c.get(f"{ENG}/tabs/intel", params={"sub": "notes"}).json()["counts"]["notes"] == n0 + 1
    assert [e["text"] for e in journal_of(d, "operator")] == ["check the backup share"]
    assert command(c, "note", text="").status_code == 400           # an empty note is refused
    assert len(c.get(f"{ENG}/frags/notes").json()["notes"]) == n0 + 1


def test_a_note_is_the_operators_by_its_category_never_its_text(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as s:
        s.apply({"kind": "journal", "category": "operator", "text": "check the backup share"})
        s.apply({"kind": "journal", "category": "run", "text": "operator: not the operator's"})
    for rows in (c.get(f"{ENG}/frags/notes").json()["notes"], c.get(f"{ENG}/tabs/intel", params={"sub": "notes"}).json()["notes"]):
        assert [(x["category"], x["text"]) for x in rows] == [("run", "run: operator: not the operator's"),
                                                                 ("operator", "operator: check the backup share")]   # newest first


CHAIN = "/api/e/labs/chainbox"


def chain_client(tmp_path, slug: str = "chainbox", *scope: str):
    """(client, engagement dir) of `labs/<slug>`: scope `scope` (default two hosts) and, for `chainbox`, the ledger of
    a small attack chain: two hosts, two findings, a hash found on one and valid on the other, three recorded hops."""
    root = tmp_path / "engagements"
    d = new_engagement(root / "labs" / slug, slug, "lab")
    set_scope(d, *(scope or ("10.0.0.5", "10.0.0.9")))
    if slug == "chainbox":
        with EventStore(d) as s:
            seed(s, "10.0.0.5", "10.0.0.9")
            s.apply({"kind": "map.upsert_host", "host": "10.0.0.5", "hostnames": ["web.corp.local"], "os": "linux",
                     "ports": ["80/tcp:http:nginx"]})
            s.apply({"kind": "map.upsert_host", "host": "10.0.0.9", "hostnames": ["dc.corp.local"], "os": "windows",
                     "ports": ["445/tcp:smb"]})
            s.apply({"kind": "map.upsert_host", "host": "10.0.0.20"})
            s.apply({"kind": "finding.add", "id": "F1", "title": "RCE in web app", "severity": "high",
                     "artifact": "findings/F1.md", "scope_item": "10.0.0.5"})
            s.apply({"kind": "finding.add", "id": "F2", "title": "Domain admin", "severity": "critical",
                     "artifact": "findings/F2.md", "scope_item": "10.0.0.9"})
            s.apply({"kind": "cred.set", "cred": "ref:adm-hash", "type": "hash", "username": "corp/admin",
                     "found_on": "10.0.0.5", "suspected_on": ["10.0.0.20"]})
            s.apply(came_of("ref:adm-hash", "10.0.0.9"))
            s.apply({"kind": "chainlink", "from": "internet", "to": "10.0.0.5", "via": "exploit F1 web"})
            s.apply({"kind": "chainlink", "from": "10.0.0.5", "to": "ref:adm-hash", "via": "lsass dump"})
            s.apply({"kind": "chainlink", "from": "ref:adm-hash", "to": "10.0.0.9", "via": "pass-the-hash"})
    return signed_in(root), d


def chain_of(c, base: str = CHAIN) -> dict:
    return c.get(f"{base}/tabs/intel", params={"sub": "chain"}).json()


# ---------------------------------------------------------------- Intel: the attack chain
def test_a_link_is_listed_once_by_its_status(tmp_path):
    c, d = chain_client(tmp_path)
    with EventStore(d) as s:
        s.apply({"kind": "finding.review", "id": "F1", "verdict": "accept"})
        s.apply({"kind": "chainlink", "from": "internet", "to": "10.0.0.5", "via": "exploit F1 web", "finding": "F1"})
        s.apply({"kind": "chainlink", "from": "10.0.0.5", "to": "ref:adm-hash", "via": "lsass dump", "status": "hypothesis"})
        s.apply({"kind": "chainlink", "from": "10.0.0.5", "to": "ref:adm-hash", "via": "lsass dump", "status": "confirmed"})
        s.apply({"kind": "chainlink", "from": "ref:adm-hash", "to": "10.0.0.9", "via": "pass-the-hash", "status": "failed"})
        s.apply({"kind": "chainlink", "from": "internet", "to": "10.0.0.9", "via": "phishing", "status": "hypothesis"})
    groups = {g["key"]: g["rows"] for g in c.get(f"{CHAIN}/frags/hops").json()["groups"]}
    assert {k: [h["status"] or "" for h in rows] for k, rows in groups.items()} == {
        "confirmed": ["confirmed"], "hypothesis": ["hypothesis"], "failed": ["failed"], "": [""]}
    hops = {h["via"]: (h["from"], h["to"], h["credential"], h["finding"], h["status"]) for rows in groups.values() for h in rows}
    assert chain_of(c)["hops"] == 4
    assert hops == {"exploit F1 web": ("internet", "10.0.0.5", None, "F1", None),
                    "lsass dump": ("10.0.0.5", "ref:adm-hash", None, None, "confirmed"),
                    "pass-the-hash": ("ref:adm-hash", "10.0.0.9", None, None, "failed"),
                    "phishing": ("internet", "10.0.0.9", None, None, "hypothesis")}


def test_the_chains_hops_are_listed_as_recorded_with_credentials_as_references_and_worker_text_as_text(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    assert c.get(f"{ENG}/tabs/intel", params={"sub": "chain"}).json()["hops"] == 0
    evil = HOSTILE_MARKUP
    with EventStore(d) as s:
        s.apply({"kind": "chainlink", "from": "internet", "to": "10.0.0.5", "via": "exploit F1 web"})
        s.apply({"kind": "chainlink", "from": "10.0.0.5", "to": "10.0.0.99", "via": "pass-the-hash", "credential": "ref:adm-hash"})
        s.apply({"kind": "chainlink", "from": evil, "to": "10.0.0.9", "via": f"<b>{evil}</b>"})
    tab = c.get(f"{ENG}/tabs/intel", params={"sub": "chain"}).json()
    [group] = c.get(f"{ENG}/frags/hops").json()["groups"]
    assert (tab["hops"], group["total"]) == (3, 3)
    recorded = [("internet", "10.0.0.5", "exploit F1 web", None), ("10.0.0.5", "10.0.0.99", "pass-the-hash", "ref:adm-hash"),
                (evil, "10.0.0.9", f"<b>{evil}</b>", None)]                                  # what workers wrote, verbatim
    assert [(h["from"], h["to"], h["via"], h["credential"]) for h in group["rows"]] == sorted(recorded)

    def hop(n) -> dict | None:
        return c.get(f"{ENG}/frags/hop", params={"id": n}).json()["hop"]
    assert [tuple((hop(n) or {})[k] for k in ("from", "to", "via", "credential")) for n in (1, 2, 3)] == recorded
    assert [hop(n) for n in (0, 4, "x")] == [None] * 3 and {h["id"] for h in group["rows"]} == {"1", "2", "3"}


# ---------------------------------------------------------------- Intel: the ways to the ends, and the hosts
def _ways(tmp_path):
    """A run on two hosts and a repository: an effect gave a password that opened the first host, and a tunnel there the second."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as s:
        for host in (DC, FS):
            s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": host, "source": "operator"})
        seed(s, DC, FS)
        spawn(s, FS, worker_id="worker:w1")
        read = ways.finding(s, "read", on=DC, severity="critical", title=HOSTILE_MARKUP, artifact="loot/svc.txt")
        used = ways.secret(s, "loot/svc.txt", "svc", DC)
        s.apply(came_of(used["credential"], DC, answer="runs", accounts=["svc"]))
        s.apply({"kind": "support.set", "id": "su-1", "job": "j1", "nets": {f"{FS}/32": "up"}, "ports": [], "stands_on": [DC], "state": "up"})
        s.apply({"kind": "map.upsert_host", "host": FS, "hostnames": ["files.corp.local"], "ports": ["445/tcp:smb"]}, actor="coordinator")
        ways.link(s, f"a share, {HOSTILE_MARKUP}", ways.at(FS, "reads", "445/tcp"))
    return c, d, read


def test_path_serves_the_steps_by_id_each_with_its_start_what_says_so_and_the_end_it_carries(tmp_path):
    c, d, read = _ways(tmp_path)
    tab = chain_of(c, ENG)
    steps = {x["id"]: x for x in tab["path"]["steps"]}
    assert [(k, x["start"], x["by"], x["how"]) for k, x in steps.items()] == [
        (read, None, "", ""), ("secret loot/svc.txt", read, "record", "found"), (f"runs {DC}", "secret loot/svc.txt", "record", "used"),
        (f"reads {FS} 445/tcp", f"runs {DC}", "support", "tunnel")]
    assert steps[read]["end"] == {"severity": "critical", "title": HOSTILE_MARKUP, "finding": read} and steps[read]["proof"] == "effect"
    shared = steps[f"reads {FS} 445/tcp"]
    assert (shared["via"], shared["claimed"], shared["proof"]) == (f"a share, {HOSTILE_MARKUP}", True, "word")        # as written, drawn as text
    assert (steps[f"runs {DC}"]["accounts"], steps["secret loot/svc.txt"]["type"], steps["secret loot/svc.txt"]["user"]) == (["svc"], "password", "svc")
    assert tab["path"]["goals"] == [] and tab["several"] and tab["hops"] == 0 and "map" not in tab
    with EventStore(d) as s:            # a goal met at the effect is the end, and the step keeps its mark
        lead = s.apply({"kind": "lead.add", "claim": "the file can be read", "saw": "it answered", "scope_item": DC}, actor="operator").split()[1]
        attempt(s, DC, lead, "achieved", actor=None, finding=read)
        s.apply({"kind": "goal.set", "goal_kind": "result", "text": "Read the file of the service"}, actor="operator")
        s.apply({"kind": "goal.met", "id": s.state["goals"][-1]["id"], "results": [{"row": DC, "facet": lead}]}, actor="planner")
    path = chain_of(c, ENG)["path"]
    assert [[r["step"] for r in g["reached"]] for g in path["goals"]] == [[read]] and {x["id"]: x["end"] for x in path["steps"]}[read] == steps[read]["end"]


def test_a_link_that_names_a_credential_nobody_recorded_is_drawn_with_it(tmp_path):
    c, d, _read = _ways(tmp_path)
    with EventStore(d) as s:
        ways.link(s, "a key of the backup", ways.at(DC, "reads", "443/tcp"), None, credential="loot/unrecorded.key")
    steps = {x["id"]: x for x in chain_of(c, ENG)["path"]["steps"]}
    key = steps["secret loot/unrecorded.key"]
    assert (key["ref"], key["user"], key["start"], steps[f"reads {DC} 443/tcp"]["start"]) == ("loot/unrecorded.key", None, None, key["id"])
    assert all(c.get(f"{ENG}/{at}").status_code == 200 for at in ("tabs/intel?sub=chain&view=hosts", "frags/accesses", f"frags/foothold?host={DC}"))


def test_hosts_serves_a_box_a_host_with_its_way_and_what_is_left_there(tmp_path):
    c, d, _read = _ways(tmp_path)
    lead = {"kind": "lead.add", "claim": "the share holds a backup", "saw": "a folder named so", "scope_item": FS}
    with EventStore(d) as s:
        s.apply(lead, actor="operator")
    got = c.get(f"{ENG}/tabs/intel", params={"sub": "chain", "view": "hosts"}).json()["map"]
    boxes = {h["key"]: h for h in got["hosts"]}
    assert [*boxes] == [DC, FS] and boxes[FS]["names"] == ["files.corp.local"]
    assert [(f["level"], f["service"], f["accounts"], f["claimed"]) for f in boxes[FS]["footholds"]] == [("reads", "445/tcp", [], True)]
    [share] = [got["steps"][n] for n in boxes[FS]["way"]]
    assert boxes[DC]["way"] == [] and not boxes[DC]["footholds"][0]["known"]           # nobody knows where the effect behind it starts
    assert (share["from"]["host"], share["to"]["host"], share["by"], share["how"]) == (DC, FS, "support", "tunnel")
    assert sum(n["held"] for n in got["networks"]) == 2 and all(h["network"] in {n["name"] for n in got["networks"]} for h in got["hosts"])
    left = c.get(f"{ENG}/frags/foothold", params={"host": FS}).json()["left"]
    assert left["open"] == ["The share holds a backup"] and boxes[FS]["open"] == 1
    assert left["untried"]["shown"] == [{"cred": "loot/svc.txt", "user": "svc"}] and c.get(f"{ENG}/frags/foothold", params={"host": "no such host"}).json()["left"]["open"] == []


# ---------------------------------------------------------------- Intel: the artifacts
TOKEN = "Zk3pQ9xV7mB2nL8wR5tY1uH6cD4"
PAGES = [f"https://www.acme.test/p/{i:03d}" for i in range(120)]
URLS = "\n".join([*PAGES, f"https://www.acme.test/reset?session={TOKEN}&a=b", "https://shop.acme.test/index.html",
                  "https://other.example.org/.env"]) + "\n"      # 122 URLs in scope of acme.test, one outside it


def artifact_lab(tmp_path, type_: str = "lab", scope: tuple[dict, ...] = ({"kind": "domain", "value": "acme.test"},)):
    """(client, base, engagement dir) of the engagement `<type_>/arts` scoping `scope`."""
    root = tmp_path / "engagements"
    folder = "labs" if type_ == "lab" else type_
    d = new_engagement(root / folder / "arts", "arts", type_)
    with edit_doc(d) as doc:
        doc["scope"] = {"in": list(scope)}
    return signed_in(root), f"/api/e/{folder}/arts", d


def record(d, text: str = URLS, *, kind: str = "url-list", covers=("acme.test",), name: str = "/workspace/recon/urls.txt",
           keep: bool = True) -> str:
    """The hash of `text` recorded in `d`'s ledger as an artifact of `kind`, as a worker's ingest records it, its file
    kept (`keep`) in the engagement directory."""
    if keep:
        digest = AF.copy_in(d, kind, [text.encode()]).hash
    else:
        digest = hashlib.sha256(text.encode()).hexdigest()
    with EventStore(d) as s:
        s.apply({"kind": "artifact.recorded", "hash": digest, "artifact_kind": kind, "size": len(text), "name": name,
                 "source": "job j1: gau acme.test", "covers": list(covers), "rules": 1, "count": text.count("\n")})
    return digest


def artifacts_of(c, base: str, **q) -> dict:
    return c.get(f"{base}/tabs/intel", params={"sub": "artifacts", **q}).json()["artifacts"]


def listed(artifacts: dict) -> list[str]:
    return [r["hash"] for g in artifacts["groups"] for r in g["rows"]]


def test_the_artifacts_are_listed_by_kind_newest_first_ten_and_then_fifty_at_a_time_under_a_cover(tmp_path):
    c, base, d = artifact_lab(tmp_path)
    urls = [record(d, f"https://h{i}.acme.test/\n") for i in range(24)]
    urls.append(record(d, "http://10.0.0.5/\n", covers=("10.0.0.5",)))
    fuzz = [record(d, f"fuzz {i}", kind="ffuf-json", covers=("other.test",), keep=False) for i in range(3)]
    whole = c.get(f"{base}/tabs/intel", params={"sub": "artifacts"}).json()
    assert whole["counts"]["artifacts"] == 28
    page = whole["artifacts"]
    assert (page["total"], page["of"], page["tally"], page["selected"]) == (28, 28, {"ffuf-json": 3, "url-list": 25}, None)
    assert [(g["key"], g["total"], g["left"]) for g in page["groups"]] == [("ffuf-json", 3, 0), ("url-list", 25, 15)]
    assert listed(page) == fuzz[::-1] + urls[::-1][:10]
    rest = artifacts_of(c, base, group="url-list", page=2)
    assert listed(rest) == urls[::-1][10:] and rest["groups"][0]["left"] == 0
    row = next(r for r in rest["groups"][0]["rows"] if r["hash"] == urls[4])
    assert (row["kind"], row["covers"], row["rules"], row["latest"], row["source"]) == (
        "url-list", ["acme.test"], 1, 1, "job j1: gau acme.test") and row["name"].endswith("/recon/urls.txt")
    assert row["size"] == len("https://h4.acme.test/\n") and row["count"] == 1 and row["recorded"]
    assert page["groups"][0]["rows"][0]["latest"] is None                              # ffuf-json: no kind of this build
    by_cover = artifacts_of(c, base, cover="www.acme.test")                # a name under a cover
    assert (by_cover["total"], by_cover["of"], [g["key"] for g in by_cover["groups"]]) == (24, 28, ["url-list"])
    assert listed(artifacts_of(c, base, cover="10.0.0.5")) == [urls[-1]] and artifacts_of(c, base, cover="nope.test")["groups"] == []


def test_an_artifacts_query_reads_through_its_kind_in_pages_and_filters_by_host_and_text(tmp_path):
    """A page holds 50 entries and `total` is known once a read reaches the end. A pattern that does not
    compile or repeats a repeated group is the `error`."""
    c, base, d = artifact_lab(tmp_path)
    digest = record(d)

    def read(**q) -> dict:
        sel = artifacts_of(c, base, artifact=digest, **q)["selected"]
        assert sel["artifact"]["hash"] == digest
        return sel["results"]
    first = read()
    assert (first["page"], first["size"], first["more"], first["total"], first["error"]) == (1, 50, True, None, None)
    assert [r["at"] for r in first["rows"]][:2] == ["line 1", "line 2"] and first["rows"][0]["host"] == "www.acme.test"
    assert first["rows"][0]["text"] == PAGES[0] and len(first["rows"]) == 50
    last = read(results_page=3)
    assert (last["page"], last["more"], last["total"], len(last["rows"])) == (3, False, 122, 22)
    assert last["rows"][-1]["text"] == "https://shop.acme.test/index.html"
    assert read(results_page=9)["page"] == 3 and read(results_page=9)["rows"] == last["rows"]
    assert read(results_page="x")["page"] == 1
    sel = artifacts_of(c, base, artifact=digest[:10], host="shop.acme.test", text="INDEX")["selected"]      # a prefix, a case
    assert sel["q"] == {"host": "shop.acme.test", "text": "INDEX", "regex": False}
    assert [r["text"] for r in sel["results"]["rows"]] == ["https://shop.acme.test/index.html"] and sel["results"]["total"] == 1
    assert read(host="acme.test", text="/p/00")["total"] == 10
    assert read(host="www.acme.test", text=r"/p/01[05]$", regex="1")["total"] == 2
    assert read(text="no such text")["rows"] == [] and read(text="no such text")["total"] == 0
    assert "does not compile" in read(text="(unclosed", regex="1")["error"]
    bad = read(text="(a+)+", regex="1")
    assert "repeat" in bad["error"] and bad["rows"] == [] and bad["total"] is None
    assert artifacts_of(c, base, artifact="0" * 64)["selected"] is None and artifacts_of(c, base, artifact=digest[:5])["selected"] is None
    assert listed(artifacts_of(c, base, artifact=digest)) == [digest]


def test_an_artifacts_query_drops_what_the_scope_does_not_hold_and_counts_it(tmp_path):
    """An entry on a host outside the engagement's scope is never sent (not in a page, not in a total), and the read
    says how many it withheld; the scope is the one engagement.yaml holds now, an exclusion of it included."""
    c, base, d = artifact_lab(tmp_path)
    digest = record(d)

    def read(**q) -> dict:
        return artifacts_of(c, base, artifact=digest, **q)["selected"]["results"]
    whole = read(results_page=3)
    assert whole["withheld"] == 1 and whole["total"] == 122 and "other.example.org" not in json.dumps(whole)
    other = read(host="other.example.org")
    assert (other["rows"], other["total"], other["withheld"]) == ([], 0, 1)
    set_scope(d, "www.acme.test")                                           # one host, not its domain
    narrow = read(results_page=3)
    assert (narrow["total"], narrow["withheld"]) == (121, 2)
    assert "shop.acme.test" not in json.dumps(narrow) and read(text="index")["withheld"] == 1
    with edit_doc(d) as doc:
        doc["scope"] = {"in": [{"kind": "domain", "value": "acme.test"}], "out": [{"kind": "host", "value": "shop.acme.test"}]}
    excluded = read(text="index")
    assert excluded["rows"] == [] and excluded["withheld"] == 1


def test_a_trufflehog_match_on_a_host_the_scope_no_longer_holds_is_withheld_by_the_worker_and_the_web_alike(tmp_path):
    """A match's entry belongs to the host or git server it came from. One on github.com is the platform's, which the
    scope check is not asked of."""
    c, base, d = artifact_lab(tmp_path)
    stored = "/workspace/pipelines/ext-js-acme.test-20261210T080000Z/responses"
    scan = record(d, "\n".join([script_line(False, "Stripe", f"{stored}/app.acme.test/{'a' * 40}.txt", 21, TOKEN),
                                script_line(True, "Slack", f"{stored}/old.acme.test_8443/{'b' * 40}.txt", 4, TOKEN)]) + "\n",
                  kind="trufflehog-json", covers=("app.acme.test", "old.acme.test"), name="/workspace/recon/trufflehog-js.json")
    repos = record(d, "\n".join([trufflehog_line(True, "Github", "acme/infra", "deploy/.env", 4, TOKEN),
                                 trufflehog_line(False, "AWS", "team/app", "ci/deploy.sh", 7, TOKEN,
                                                 host="git.acme.test")]) + "\n",
                   kind="trufflehog-json", covers=("git.acme.test/team", "github.com/acme"),
                   name="/workspace/recon/trufflehog.json")
    with EventStore(d) as st:
        worker = text_caller(mcp_over(context_of(d, "scout", "scout-1", store=st, scope_item=None)))
        for denied in ("old.acme.test", "git.acme.test"):
            st.apply({"kind": "scope.rule", "host": denied, "action": "deny"}, actor="operator")

        def read(digest: str, host: str = "") -> tuple[dict, list[str]]:
            """(Intel › Artifacts' results, the worker tool's lines) of the entries of artifact `digest` on `host`."""
            web = artifacts_of(c, base, artifact=digest, host=host)["selected"]["results"]
            return web, worker("artifact_query", artifact=digest[:12], host=host).splitlines()
        web, tool = read(scan)
        assert [(r["host"], r["at"]) for r in web["rows"]] == [("app.acme.test", "line 1")]
        assert (web["withheld"], web["total"]) == (1, 1) and "old.acme.test" not in json.dumps(web)
        assert each_line(tool, ("1 entry",), (f"{scan[:12]} line 1  {web['rows'][0]['text']}",))
        web, tool = read(scan, "old.acme.test")
        assert (web["rows"], web["total"], web["withheld"]) == ([], 0, 1)
        assert len(tool) == 1 and "withheld: 1 " in tool[0]
        web, tool = read(repos)
        assert [(r["host"], r["at"]) for r in web["rows"]] == [("github.com", "line 1")]
        assert (web["withheld"], web["total"]) == (1, 1) and "git.acme.test" not in json.dumps(web)
        assert each_line(tool, ("1 entry",), (f"{repos[:12]} line 1  {web['rows'][0]['text']}",))


def test_what_is_stored_of_a_host_closed_when_it_began_to_refuse_us_is_still_read(tmp_path):
    """A closed host is refused to every call and hidden from no reader, the worker's tool and Intel › Artifacts
    alike, while one the operator denied, or that he took out of the scope once it was closed, stays withheld."""
    c, base, d = artifact_lab(tmp_path)
    stored = "/workspace/pipelines/ext-js-acme.test-20261210T080000Z/responses"
    scan = record(d, "".join(script_line(False, "Stripe", f"{stored}/{h}.acme.test/{'a' * 40}.txt", 21, TOKEN) + "\n"
                             for h in ("app", "old", "dev")),
                  kind="trufflehog-json", covers=("app.acme.test", "old.acme.test", "dev.acme.test"),
                  name="/workspace/recon/trufflehog-js.json")
    set_scope(d, "app.acme.test", "old.acme.test")
    with EventStore(d) as st:
        for h in ("app.acme.test", "dev.acme.test"):
            st.apply({"kind": "scope.rule", "host": h, "action": "deny", "group": "app.acme.test"}, actor="coordinator")
        st.apply({"kind": "scope.rule", "host": "old.acme.test", "action": "deny"}, actor="operator")
        sync_ledger(d, st, cfg=frozen_cfg())
        worker = text_caller(mcp_over(context_of(d, "scout", "scout-1", store=st, scope_item=None)))
        web = artifacts_of(c, base, artifact=scan)["selected"]["results"]
        tool = worker("artifact_query", artifact=scan[:12]).splitlines()
    assert [r["host"] for r in web["rows"]] == ["app.acme.test"] and web["withheld"] == 2
    assert "2 entries" in tool[0] and "line 1" in tool[1]


def test_an_artifacts_query_shows_the_operator_what_the_tool_printed_and_the_list_of_artifacts_none_of_it(tmp_path):
    """A value the tool printed (a token in a query string) is on the operator's page of the artifact on a type that
    gates secrets too, and in no list of the artifacts."""
    client, base, d = artifact_lab(tmp_path, "client")
    digest = record(d)
    [row] = artifacts_of(client, base, artifact=digest, text="session")["selected"]["results"]["rows"]
    assert row == {"host": "www.acme.test", "at": "line 121", "text": f"https://www.acme.test/reset?session={TOKEN}&a=b"}
    assert TOKEN not in client.get(f"{base}/tabs/intel", params={"sub": "artifacts"}).text


@pytest.mark.security
@pytest.mark.parametrize("type_", ["client", "lab"])
def test_c3_an_entry_and_its_pointer_are_read_as_the_tool_printed_them(tmp_path, type_):
    """C3: a stored URL holds a session id, and a stored share a file whose name holds a key. On every type a session
    and the operator read one line, with the id, and with the key in the file's pointer."""
    c, base, d = artifact_lab(tmp_path, type_, ({"kind": "domain", "value": "acme.test"}, {"kind": "host", "value": "10.0.0.5"}))
    sid, key = "9f1c" + "0b7de24a" * 3 + "55e1", "AKIA" + "IOSFODNN7EXAMPLE"
    share = {"Files": {f"ops/{key}.txt": {"size": "1 B", "ctime_epoch": "x", "mtime_epoch": "y"}}}
    kept = [record(d, f"https://www.acme.test/?sid={sid}\n"),
            record(d, json.dumps(share), kind="spider-plus-json", covers=("10.0.0.5",), name="/workspace/recon/10.0.0.5.json")]
    with EventStore(d) as st:
        worker = text_caller(mcp_over(context_of(d, "scout", "scout-1", store=st, scope_item=None)))
        for digest, secret in zip(kept, (sid, key), strict=True):
            [row] = artifacts_of(c, base, artifact=digest)["selected"]["results"]["rows"]
            head, line = worker("artifact_query", artifact=digest[:12]).splitlines()
            assert head.startswith("1-1 ") and line == f"{digest[:12]} {row['at']}  {row['text']}" and secret in line


def test_an_artifact_whose_file_is_gone_reads_as_an_error_and_an_archived_engagement_still_reads_its_artifacts(tmp_path):
    c, base, d = artifact_lab(tmp_path)
    digest, orphan = record(d), record(d, "https://www.acme.test/x\n", keep=False)
    gone = artifacts_of(c, base, artifact=orphan)["selected"]["results"]
    assert "cannot be read" in gone["error"] and gone["rows"] == [] and gone["total"] is None
    assert artifacts_of(c, base)["purged"] is False
    arc = archived(tmp_path / "engagements", d)
    sel = artifacts_of(c, f"/api/e/labs/{arc.name}", artifact=digest, host="shop.acme.test")["selected"]
    assert [r["text"] for r in sel["results"]["rows"]] == ["https://shop.acme.test/index.html"]


def test_an_engagement_archived_with_its_evidence_purged_shows_its_artifacts_as_purged_and_not_as_an_error(tmp_path):
    """The rows stay listed and selectable with no result and no error, in the archive and once restored; an
    engagement that holds no artifact yet has none purged."""
    c, base, d = artifact_lab(tmp_path)
    fresh = artifacts_of(c, base)
    assert (fresh["of"], fresh["purged"]) == (0, False)
    digest = record(d)
    assert artifacts_of(c, base, artifact=digest)["purged"] is False
    root = tmp_path / "engagements"
    arc, _note = lifecycle(root, FakeDocker()).archive("labs", "arts", purge_evidence=True)

    def purged(at: str) -> None:
        got = artifacts_of(c, at, artifact=digest)
        assert (got["purged"], listed(got)) == (True, [digest])
        assert (got["selected"]["artifact"]["hash"], got["selected"]["results"]) == (digest, None)
    purged(f"/api/e/labs/{arc.name}")
    LC.restore(root, "labs", arc.name)
    purged(base)


def test_a_bloodhound_collection_is_listed_and_none_of_it_read(tmp_path):
    c, base, d = artifact_lab(tmp_path)
    digest = record(d, '{"data": [], "meta": {"type": "users", "version": 6}}', kind="bloodhound-zip")
    assert digest in listed(artifacts_of(c, base))
    refused = artifacts_of(c, base, artifact=digest)["selected"]["results"]
    assert refused["error"] == BH.NO_QUERY and refused["rows"] == [] and refused["total"] is None


DC, FS, APP = "10.0.0.5", "10.0.0.6", "10.0.0.7"
SECRET = "xK9mQ2vL8pR4tY7wN3bZ6cF1"


def _login(s: EventStore, job: str, realm: str, service: str = "smb", **answers: dict[str, list[str]]) -> None:
    s.apply({"kind": "login.seen", "job": job, "realm": realm, "service": service, "answers": answers})


def test_the_access_page_gives_each_account_its_hosts_by_answer_and_those_it_was_not_tried_on(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as s:
        seed(s, FS, APP)
        s.apply({"kind": "map.upsert_host", "host": FS, "hostnames": ["fs02.corp.lab"]})
        s.apply({"kind": "directory.upsert", "domain": "corp.lab", "netbios": "CORP", "hosts": [DC], "users": [{"name": "svc"}]})
        s.apply({"kind": "cred.set", "cred": "loot/svc.txt", "type": "password", "username": "CORP\\svc", "found_on": DC})
        for host in ("fs02.corp.lab", APP):                 # a use, whose answer is read for the first host alone
            s.apply({"kind": "cred.use", "cred": "loot/svc.txt", "scope_item": DC, "worker": "w1", "target": host})
        _login(s, "j1", "corp.lab", admin={FS: ["svc"]}, opened={DC: ["svc"]})
        _login(s, "j2", "corp.lab", refused={FS: ["svc"], DC: ["bob"]})
        s.apply({"kind": "cred.use", "cred": "loot/svc.txt", "scope_item": DC, "worker": "w2", "target": FS})      # tried again since
        for n, host in enumerate((DC, FS)):                 # one local name on two hosts
            _login(s, f"l{n}", host, "ssh", refused={host: ["root"]})
        s.apply({"kind": "login.seen", "basis": "database", "realm": APP, "service": "ssh", "answers": {"opened": {APP: ["deploy"]}}})

    def page(**q: str) -> dict:
        return c.get(f"{ENG}/tabs/intel", params={"sub": "access", **q}).json()["access"]

    def lines(p: dict) -> dict[str, dict]:
        return {f"{g['key']} {r['name']}": r for g in p["groups"] for r in g["rows"]}

    def account(name: str, **q: str) -> dict[str, dict[str, dict]]:
        line = next(r for r in lines(page()).values() if r["name"] == name)
        got = c.get(f"{ENG}/frags/account", params={"id": line["id"], **q}).json()["account"]
        return {g["key"]: {r["host"]: r for r in g["rows"]} for g in got["groups"]}
    whole = page()
    assert lines(whole).keys() == {"admin corp.lab\\svc", f"opened deploy on {APP}", "refused corp.lab\\bob", f"refused root on {DC}",
                                   f"refused root on {FS}"}
    svc = lines(whole)["admin corp.lab\\svc"]
    assert (svc["answers"], svc["was"], svc["untried"]) == ({"opened": 1, "refused": 1, "unseen": 2}, {}, 0)
    assert (svc["claimed"], svc["doubt"]) == (0, 1)
    assert [(r["realm"], r["accounts"], r["opened"]) for r in whole["realms"]] == [(".", 3, 1), ("corp.lab", 2, 1)]
    held = account("corp.lab\\svc")
    assert {k: list(at) for k, at in held.items()} == {"held": [FS], "opened": [DC], "refused": [FS], "unseen": [FS, APP]}
    assert (held["held"][FS]["right"], held["held"][FS]["refused"]["service"]) == ("admin", "smb")      # no recorded credential opened DC
    assert (held["refused"][FS]["was"], held["refused"][FS]["names"]) == ("", ["fs02.corp.lab"])
    assert account("corp.lab\\svc", service="smb")["untried"].keys() == {APP}
    deploy = account(f"deploy on {APP}")
    assert (deploy["opened"][APP]["count"], deploy["opened"][APP]["last"], lines(whole)[f"opened deploy on {APP}"]["last"]) == (0, "", "")
    assert "untried" not in deploy                                                     # it is no account of another host
    assert lines(page(realm=".")).keys() == {f"opened deploy on {APP}", f"refused root on {DC}", f"refused root on {FS}"}
    assert lines(page(answer="admin")).keys() == {"admin corp.lab\\svc"}              # what a refusal since has not undone
    assert lines(page(q="fs02")).keys() == {"admin corp.lab\\svc", f"refused root on {FS}"}


def test_the_access_page_shows_a_login_once_by_whatever_names_and_a_range_as_no_host(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as s:
        seed(s, "fs02.corp.lab", "10.0.0.0/24")
        s.apply({"kind": "map.upsert_host", "host": FS, "hostnames": ["fs02.corp.lab"]})
        s.apply({"kind": "directory.upsert", "domain": "corp.lab", "netbios": "CORP", "hosts": [DC], "users": [{"name": "svc"}]})
        s.apply({"kind": "cred.set", "cred": "loot/svc.txt", "type": "password", "username": "CORP\\svc", "found_on": DC})
        _login(s, "j1", "corp", admin={"fs02.corp.lab": ["svc"]})
        _login(s, "j2", "corp.lab", refused={FS: ["svc"]})
        s.apply({"kind": "login.seen", "basis": "database", "realm": "corp", "service": "smb", "answers": {"opened": {FS: ["svc"]}}})
        s.apply({"kind": "cred.use", "cred": "loot/svc.txt", "scope_item": DC, "worker": "w1", "target": "10.0.0.0/24"})
    page = c.get(f"{ENG}/tabs/intel", params={"sub": "access", "q": FS}).json()["access"]
    line = page["groups"][0]["rows"][0]
    assert (page["hosts"], line["answers"], line["was"], line["untried"]) == (1, {"refused": 1}, {}, 1)
    got = c.get(f"{ENG}/frags/account", params={"id": line["id"]}).json()["account"]["groups"]
    assert {g["key"]: [(r["host"], r.get("count")) for r in g["rows"]] for g in got} == {
        "held": [("fs02.corp.lab", None)], "refused": [("fs02.corp.lab", 2)], "unseen": [("10.0.0.0/24", 1)], "untried": [(DC, None)]}


def test_one_ledger_shows_each_right_once_with_its_place_a_doubt_and_a_claim_in_the_lenses_the_brief_and_the_access_page(tmp_path):
    """A shell that only a session claims, a login a refusal put in doubt, an application's administrator and a token of its
    API; and the ranking puts the hosts that hold a right first."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    none, shop, claim, doubt = "10.0.0.4", "shop.example", "runs, session says (a tool showed opened)", "opened, in doubt: refused at 10.0.0.7 smb, read "
    with EventStore(d) as s:
        for value in (none, FS, APP, shop):
            s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": value, "source": "operator"})
        seed(s, none, FS, APP, shop)
        for ref, user in (("loot/id_rsa", "deploy"), ("loot/svc.txt", "CORP\\svc"), ("ref:alice", "alice"), ("ref:ci-token", None)):
            s.apply({"kind": "cred.set", "cred": ref, "type": "password", "found_on": DC, **({"username": user} if user else {})})
        mine = next(h["worker_id"] for h in s.state["handlers"] if h["scope_item"] == DC)

        def told(basis: str, answer: str, host: str, *accounts: str, **fields) -> None:
            ev = {"kind": "login.seen", "basis": basis, "answers": {answer: {host: [*accounts]}}, **fields}
            as_worker(s, ev, mine) if basis == "word" else s.apply(ev)
        told("stdout", "opened", FS, "deploy", realm=FS, service="ssh", cred="loot/id_rsa")
        told("word", "runs", FS, service="ssh", cred="loot/id_rsa")
        for answer in ("opened", "refused"):
            told("stdout", answer, APP, "svc", realm="corp", service="smb", cred="loot/svc.txt")
        told("word", "admin", shop, service="443/tcp", place="service", cred="ref:alice")
        told("word", "opened", shop, service="api", place="service", cred="ref:ci-token")
        lens, planner, order = viewed(s, "access"), viewed(s, "planner-chain"), viewed(s, "next")
        briefs = {si: viewed(s, "spawn-brief", si) for si in (FS, APP, shop)}
        s.apply({"kind": "cred.set", "cred": "ref:spare", "type": "password", "found_on": DC})
        assert on_a_line(viewed(s, "brief"), "CREDS 5", "unproven=1") and on_a_line(viewed(s, "debrief"), "proven_on_a_host=4 unproven=1")
    alone = [f"{shop} 443/tcp alone: admin, session says", f"{shop} api alone: opened, session says"]
    for right, host in ((f"{FS}: {claim}", FS), (f"{APP}: {doubt}", APP), *((x, shop) for x in alone)):
        assert lens.count(f"holds {right}") == 1 and briefs[host].count(f"holds here {right}") == 1, right
    tries = planner.split("-- recorded login tries", 1)[1].split("\n--", 1)[0]
    assert on_a_line(tries, f"loot/svc.txt, user corp\\svc on {APP} smb: refused", f"; holds {doubt}")
    assert on_a_line(tries, f"loot/id_rsa, user deploy on {FS} ssh: runs", f"; holds {claim}")
    assert on_a_line(tries, f"ref:alice, user alice on {shop} 443/tcp alone: admin", "; holds admin, session says")
    assert "service not recorded" not in tries
    ranked = [x.split("]") for x in order.splitlines() if x[:1].isdigit()]
    assert [(why.split("[")[1].strip(), rest.split()[0]) for why, rest in ranked] == [
        ("first/held", FS), ("first/held", APP), ("first/held", shop), ("first/cold", none)]
    page = c.get(f"{ENG}/tabs/intel", params={"sub": "access"}).json()["access"]
    ids = [r["id"] for g in page["groups"] for r in g["rows"]]
    got = [r for i in ids for g in c.get(f"{ENG}/frags/account", params={"id": i}).json()["account"]["groups"] if g["key"] == "held" for r in g["rows"]]
    assert sorted((r["host"], r["service"], r["right"], r["shown"], r["claimed"], bool(r["refused"])) for r in got) == [
        (FS, "", "runs", "opened", True, False), (APP, "", "opened", "opened", False, True),
        (shop, "443/tcp", "admin", "", True, False), (shop, "api", "opened", "", True, False)]
    creds = {x["cred"]: x["holds"] for x in c.get(f"{ENG}/tabs/intel", params={"sub": "creds"}).json()["creds"]}
    assert {ref: [r["right"] for r in x["rights"]] for ref, x in creds.items()} == {"ref:spare": [],
        "loot/id_rsa": ["runs"], "loot/svc.txt": ["opened"], "ref:alice": ["admin"], "ref:ci-token": ["opened"]}


@pytest.mark.security
def test_c3_an_account_name_that_reads_as_a_secret_is_on_no_line_id_or_search_of_the_access_page_nor_in_its_lens(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as s:
        _login(s, "j1", "corp.lab", refused={DC: ["bob", SECRET]})
        lens = viewed(s, "access")
    whole = c.get(f"{ENG}/tabs/intel", params={"sub": "access"}).json()
    withheld = next(r for r in whole["access"]["groups"][0]["rows"] if r["name"] == AC.WITHHELD)
    one = c.get(f"{ENG}/frags/account", params={"id": withheld["id"]}).json()
    assert one["account"]["answers"] == {"refused": 1} and AC.WITHHELD in lens
    assert all(SECRET.lower() not in text.lower() for text in (json.dumps(whole), json.dumps(one), lens))
    assert c.get(f"{ENG}/tabs/intel", params={"sub": "access", "q": SECRET}).json()["access"]["groups"] == []


@pytest.mark.security
def test_c1_the_credentials_page_withholds_a_reference_and_an_account_name_that_read_as_a_secret(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as s:
        for ref, user in ((f"ref:{SECRET}", SECRET), (f"ref:{SECRET[::-1]}", "bob"), ("loot/svc.txt", "svc")):
            s.apply({"kind": "cred.set", "cred": ref, "type": "password", "username": user, "found_on": DC})
        s.apply({"kind": "cred.set", "cred": "loot/jar.txt", "type": "token", "found_on": DC, "derived_from": f"ref:{SECRET}"})
        other = f"ref:{SECRET[1:]}q"                                           # a link may name one nobody recorded
        for a, b, used in (("internet", f"ref:{SECRET}", None), (f"ref:{SECRET}", DC, f"ref:{SECRET[::-1]}"), (other, FS, other),
                           (DC, "loot/svc.txt", "loot/svc.txt")):
            s.apply({"kind": "chainlink", "from": a, "to": b, "via": "a login", **({"credential": used} if used else {})})
        for host in (DC, FS):
            s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": host, "source": "operator"})
        seed(s, DC, FS)
        spawn(s, FS, worker_id="worker:w1")
        ways.link(s, "read in a file", {"credential": f"ref:{SECRET}"}, "outside")                 # … and name its ends by their fields
        ways.link(s, "read beside it", {"credential": f"ref:{SECRET[::-1]}"}, {"credential": f"ref:{SECRET}"})
        ways.link(s, "read with it", ways.at(FS, "reads", "445/tcp"), None, credential=other)
        ways.link(s, "a login", ways.at(FS, "runs", account=SECRET), "outside", credential=f"ref:{SECRET}")
        ways.link(s, "a login", ways.at("git.example/app", "logs-in", account=SECRET), "outside")
        for n in (6, 8):                                                       # the page lists what was taken back
            x = s.state["attack_chain"][n - 1]
            s.apply({"kind": "chainlink", **{k: x[k] for k in ("from", "to", "via")}, "status": "failed"})
        told = [viewed(s, "debrief").split("\nCHAIN ")[1].split("\n")[0], viewed(s, "chain").split("-- attack chain links")[1].split("\n-- ")[0],
                *(x.text.split("## Attack chain")[1].split("\n## ")[0] for x in render(s, Selection(audience="internal")) if "## Attack chain" in x.text)]
        assert len(told) == 3 and all("credential (reference withheld)" in x for x in told)
        assert not [x for x in told for y in (SECRET, SECRET[::-1], SECRET[1:]) if y.lower() in x.lower()]
    r = c.get(f"{ENG}/tabs/intel", params={"sub": "creds"})
    pages = [r, *(c.get(f"{ENG}/tabs/intel", params={"sub": "chain", "view": v}) for v in ("", "hosts")), c.get(f"{ENG}/frags/accesses"),
             c.get(f"{ENG}/frags/foothold", params={"host": DC}), c.get(f"{ENG}/frags/hops"), *(c.get(f"{ENG}/frags/hop", params={"id": n}) for n in range(1, 10))]
    for page in pages:
        assert page.status_code == 200 and not [x for x in (SECRET, SECRET[::-1], SECRET[1:]) if x.lower() in page.text.lower()]
    one, two, svc, jar = r.json()["creds"]
    assert one["cred"] == two["cred"] != svc["cred"] and len({x["id"] for x in (one, two, svc, jar)}) == 4
    assert (one["username"], two["username"], jar["username"]) == (AC.WITHHELD, "bob", None)
    assert (svc["id"], svc["cred"], svc["username"], svc["type"]) == ("loot/svc.txt", "loot/svc.txt", "svc", "password")


def test_the_access_page_gives_a_spray_a_page_at_a_time(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as s:
        _login(s, "spray", "corp.lab", refused={DC: [f"user{i:03}" for i in range(100)]})
    pages = [c.get(f"{ENG}/tabs/intel", params={"sub": "access", "group": "refused", "page": n}).json()["access"] for n in (1, 2, 3)]
    rows = [[r["name"] for r in p["groups"][0]["rows"]] for p in pages]
    assert [len(r) for r in rows] == [10, 50, 40] and [p["groups"][0]["left"] for p in pages] == [90, 40, 0]
    assert sorted(n for r in rows for n in r) == [f"corp.lab\\user{i:03}" for i in range(100)]


def _reads(base: str, *, live: bool) -> list[str]:
    """The Activity and Intel read URLs of an engagement at `base`."""
    out = [base, f"{base}/tabs/activity?sub=events", f"{base}/tabs/intel",
           *(f"{base}/tabs/intel?sub={sub}" for sub in SUBTABS["intel"]), f"{base}/tabs/targets", f"{base}/frags/host?host=10.0.0.5",
           *(f"{base}/frags/{name}" for name in ("events", "event?id=1", "hops", "hop?id=1", "component?id=x", "account?id=x",
                                                 "notes"))]
    if live:
        out += [f"{base}/tabs/activity", *(f"{base}/tabs/activity?sub={sub}" for sub in SUBTABS["activity"]),
                f"{base}/coordinator", f"{base}/file?path=/workspace/x.txt", f"{base}/actions",
                *(f"{base}/frags/{name}" for name in ("sessions", "transcripts", "coordinator", "jobs"))]
    return out


def test_every_activity_and_intel_read_renders_from_a_read_only_engagement_and_archive(tmp_path, monkeypatch):
    root, d = seed_engagement(tmp_path)
    pod_running(monkeypatch, jobs=[])
    with read_only_client(root, d) as c:
        for url in (*_reads("/api/e/labs/ro", live=True), *_reads("/api/e/labs/box1@20261010T000000Z", live=False)):
            r = c.get(url)
            assert r.status_code == 200, (url, r.status_code)


def test_a_waiting_link_is_listed_and_its_review_invalidates_the_list_and_the_link(tmp_path):
    c, d = chain_client(tmp_path)
    with EventStore(d) as s:
        s.apply({"kind": "finding.add", "title": "A leaked deployment key", "severity": "low",
                 "artifact": "findings/key.md", "scope_item": "10.0.0.5"})
        fid = s.state["findings"][-1]["id"]
        s.apply({"kind": "chainlink", "from": "10.0.0.5", "to": "deployment account", "via": "a deployment key",
                 "finding": fid, "status": "confirmed"})
    url = f"{CHAIN}/frags/hops"
    before = c.get(url).json()
    waiting = next(g for g in before["groups"] if g["key"] == "waiting")
    assert [(h["id"], h["status"]) for h in waiting["rows"]] == [("4", "waiting")]
    assert chain_of(c)["hops"] == 4
    with EventStore(d) as s:
        s.apply({"kind": "finding.review", "id": fid, "verdict": "accept"})
    accepted = c.get(url, params={"v": before["version"]})
    assert accepted.status_code == 200 and chain_of(c)["hops"] == 4
    one = c.get(f"{CHAIN}/frags/hop", params={"id": "4"}).json()
    assert one["hop"]["status"] == "confirmed"
    with EventStore(d) as s:
        s.apply({"kind": "finding.review", "id": fid, "verdict": "reject"})
    removed = c.get(f"{CHAIN}/frags/hop", params={"id": "4", "v": one["version"]})
    assert removed.status_code == 200 and removed.json()["hop"] is None and chain_of(c)["hops"] == 3
