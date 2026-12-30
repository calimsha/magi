"""The `spider-plus-json` artifact kind (ADR-0033): NetExec's `spider_plus` per-host JSON kept whole, its selection
rules (`ingest/spiderplus.py`), the auto-ingest of a run that wrote it under `recon/`, and the `artifact_query`
tool."""
import hashlib
import json

import pytest
from fixtures.autoingest import Worker, last_line
from fixtures.ledger_seed import seeded_store

from magi.engagement import artifacts as AF
from magi.ingest import artifacts as AK
from magi.ingest import spiderplus as SP
from magi.state import EventStore
from magi.state import rows as RW

TOKEN = "Zk3pQ9xV7mB2nL8wR5tY1uH6cD4"
HOST = "10.0.0.5"
POD = f"/workspace/recon/{HOST}.json"
GPP = "acme.lab/Policies/{6AC1786C-016F-11D2-945F-00C04FB984F9}/Machine/Preferences/Groups/Groups.xml"
DRIVES = "acme.lab/Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}/User/Preferences/Drives/Drives.xml"
STARTUP = "acme.lab/Policies/{6AC1786C-016F-11D2-945F-00C04FB984F9}/Machine/Scripts/Startup/cleanup.ps1"


def e(size: str, mtime: str = "2026-11-30 08:00:00") -> dict:
    """One file's metadata as `spider_plus` writes it (`human_size` and `human_time` strings)."""
    return {"size": size, "ctime_epoch": "2026-01-01 00:00:00", "mtime_epoch": mtime, "atime_epoch": "2026-12-01 00:00:00"}


DOC = {
    "SYSVOL": {
        GPP: e("1.50 KB", "2026-12-01 10:00:00"),
        STARTUP: e("2.00 KB"),
        DRIVES: e("3.25 KB"),
        "acme.lab/DfsrPrivate/ConflictAndDeleted/whatever.xml": e("10.00 KB"),
    },
    "NETLOGON": {
        "logon.bat": e("512 B"),
        "Reset-Password.vbs": e("1.00 KB", "2026-12-02 09:30:00"),
        "readme.txt": e("100 B"),
    },
    "Files": {
        "IT/backup/keepass.kdbx": e("45.00 KB"),
        "IT/backup/ntbackup.bak": e("1.20 GB"),
        "wwwroot/web.config": e("4.00 KB"),
        "wwwroot/appsettings.json": e("2.00 KB"),
        "wwwroot/appsettings.Production.json": e("2.50 KB"),
        "ssh/id_rsa": e("1.70 KB"),
        "vpn/roadwarrior.ovpn": e("3.00 KB"),
        "rdp/dc01.rdp": e("1.00 KB"),
        "creds/passwords.txt": e("8.00 KB"),
        "creds/motdepasse.txt": e("8.00 KB"),
        "db/NTDS.dit": e("8.00 GB"),
        "docs/report.docx": e("2.00 MB"),
        "images/logo.png": e("50.00 KB"),
        "unattend.xml": e("5.00 KB"),
        ".git-credentials": e("300 B"),
        "old/server.pfx": e("3.00 KB"),
        "vnc/host.vnc": e("1.00 KB"),
        "db/backup.sql": e("10.00 MB"),
        "vm/disk.vhdx": e("20.00 GB"),
        "hives/SAM": e("64.00 MB"),
        "hives/SYSTEM": e("12.00 MB"),
    },
    "ADMIN$": {"Users/admin/Desktop/notes.txt": e("1.00 KB")},
}
HEAD = json.dumps(DOC, indent=4, sort_keys=True)          # as the module writes it: indent=4, sort_keys=True
SHA = hashlib.sha256(HEAD.encode()).hexdigest()
N_FILES = sum(len(v) for v in DOC.values())               # 29
N_SELECTED = 24


def put(tmp_path, text: str = HEAD) -> AF.Stored:
    return AF.copy_in(tmp_path, "spider-plus-json", [text.encode()])


def context(artifact: str, *, gated: bool = False, scope: set[str] | None = None) -> AK.Context:
    held = {HOST} if scope is None else scope
    return AK.Context(artifact=artifact, source="s", in_scope=lambda h: h in held, known_names=lambda names: set(),
                      cover_of=lambda h: "10.0.0.0/24", gated=gated)


def select(tmp_path, text: str = HEAD, pod: str = POD, **kw) -> SP.Selection:
    stored = put(tmp_path, text)
    return SP.select(AF.Artifact(stored.path, pod), context(stored.hash, **kw))


def query(tmp_path, **kw) -> AK.Page:
    stored = put(tmp_path)
    allowed = kw.pop("allowed", lambda h: h == HOST)
    return SP.query(AF.Artifact(stored.path, POD), AK.Query(allowed, **kw))


def file_facts(ev: dict) -> dict[str, dict]:
    """The event's selected-file facts, by `what` (a file fact's `what` is its pointer's `at`)."""
    return {f["what"]: f for f in ev["facts"] if f["what"] == f["pointer"]["at"]}


# ------------------------------------------------------------------------------------------------------ the sniff

def test_the_sniff_takes_spider_plus_json_and_nothing_else():
    assert SP.sniff(HEAD.encode())
    assert SP.sniff(json.dumps({"S": {"p": {"size": "1 B", "ctime_epoch": "x", "mtime_epoch": "y"}}}).encode())
    assert not SP.sniff(b"{}")
    assert not SP.sniff(b'{"SHARE": {}}')
    assert not SP.sniff(b'{"S": {"p": {"size": "1 B"}}}')            # no *_epoch key
    assert not SP.sniff(b'{"a": 1}')
    assert not SP.sniff(b"https://a.test/x\nhttps://b.test/y\n")
    assert AK.sniff(HEAD.encode()) == "spider-plus-json"
    assert AK.sniff(b"https://a.test/x\n") == "url-list"


# ---------------------------------------------------------------------------------------------- the selection rules

def test_each_rule_selects_its_files_with_a_pointer_to_the_share_path(tmp_path):
    sel = select(tmp_path)
    assert sel.count == N_FILES and sel.covers == ["10.0.0.0/24"] and sel.dropped == []
    (ev,) = sel.events
    assert ev["kind"] == "map.upsert_host" and ev["host"] == HOST and ev["source"] == "s" and ev["confidence"] == "low"
    assert {w: f["value"] for w, f in file_facts(ev).items()} == {
        f"SYSVOL/{GPP}": "gpp-xml (1.50 KB)",
        f"SYSVOL/{DRIVES}": "gpp-xml (3.25 KB)",
        f"SYSVOL/{STARTUP}": "logon-script (2.00 KB)",
        "NETLOGON/logon.bat": "logon-script (512 B)",
        "NETLOGON/Reset-Password.vbs": "logon-script, credential-name (1.00 KB)",
        "Files/IT/backup/keepass.kdbx": "keepass, credential-name (45.00 KB)",
        "Files/IT/backup/ntbackup.bak": "backup-image (1.20 GB)",
        "Files/wwwroot/web.config": "config (4.00 KB)",
        "Files/wwwroot/appsettings.json": "config (2.00 KB)",
        "Files/wwwroot/appsettings.Production.json": "config (2.50 KB)",
        "Files/ssh/id_rsa": "key-material (1.70 KB)",
        "Files/vpn/roadwarrior.ovpn": "ovpn (3.00 KB)",
        "Files/rdp/dc01.rdp": "rdp (1.00 KB)",
        "Files/creds/passwords.txt": "credential-name (8.00 KB)",
        "Files/creds/motdepasse.txt": "credential-name (8.00 KB)",
        "Files/db/NTDS.dit": "backup-image (8.00 GB)",
        "Files/unattend.xml": "unattend (5.00 KB)",
        "Files/.git-credentials": "git-credentials, credential-name (300 B)",
        "Files/old/server.pfx": "key-material (3.00 KB)",
        "Files/vnc/host.vnc": "vnc (1.00 KB)",
        "Files/db/backup.sql": "backup-image (10.00 MB)",
        "Files/vm/disk.vhdx": "backup-image (20.00 GB)",
        "Files/hives/SAM": "backup-image (64.00 MB)",
        "Files/hives/SYSTEM": "backup-image (12.00 MB)",
    }
    assert all(f["method"] == "spider_plus" and f["pointer"]["artifact"] == SHA for f in ev["facts"])
    for noise in ("Files/docs/report.docx", "Files/images/logo.png", "NETLOGON/readme.txt",
                  "SYSVOL/acme.lab/DfsrPrivate/ConflictAndDeleted/whatever.xml", "ADMIN$/Users/admin/Desktop/notes.txt"):
        assert noise not in file_facts(ev)


def test_per_share_counts_and_the_host_counts_fact(tmp_path):
    (ev,) = select(tmp_path).events
    facts = {f["what"]: f for f in ev["facts"]}
    assert facts["spider-share-sysvol"]["value"] == "4 file(s), 17152 bytes, newest 2026-12-01 10:00:00"
    assert facts["spider-share-sysvol"]["pointer"] == {"artifact": SHA, "at": "share SYSVOL"}
    assert facts["spider-share-netlogon"]["value"] == "3 file(s), 1636 bytes, newest 2026-12-02 09:30:00"
    assert facts["spider-files"]["value"] == f"{N_FILES} file(s) on 4 share(s), {N_SELECTED} selected, {N_FILES - N_SELECTED} not kept"
    assert facts["spider-files"]["pointer"]["at"] == f"host {HOST}"


def test_the_host_cap_keeps_the_best_files_and_counts_the_rest(tmp_path, monkeypatch):
    monkeypatch.setattr(SP, "HOST_CAP", 3)
    (ev,) = select(tmp_path).events
    assert [f["what"] for f in file_facts(ev).values()] == [f"SYSVOL/{DRIVES}", f"SYSVOL/{GPP}", "Files/unattend.xml"]
    facts = {f["what"]: f for f in ev["facts"]}
    assert facts["spider-files"]["value"] == f"{N_FILES} file(s) on 4 share(s), 3 selected, {N_FILES - 3} not kept"


def test_an_out_of_scope_host_is_dropped_and_counted(tmp_path):
    sel = select(tmp_path, scope=set())
    assert sel.events == [] and sel.covers == [] and sel.count == N_FILES
    assert sel.dropped == [("out-of-scope host", HOST, N_FILES)]


def test_a_file_whose_name_is_no_host_is_dropped(tmp_path):
    sel = select(tmp_path, pod="/workspace/recon/spider output.json")
    assert sel.events == [] and sel.dropped == [("no host in the pod file name", "spider output.json", N_FILES)]


def test_on_a_secret_gated_type_a_secret_looking_path_is_dropped_alone(tmp_path):
    doc = json.loads(HEAD)
    doc["Files"][f"creds/pass-{TOKEN}.txt"] = e("1.00 KB")
    sel = select(tmp_path, json.dumps(doc, indent=4, sort_keys=True), gated=True)
    (ev,) = sel.events
    assert sel.dropped == [("secret-looking path", HOST, 1)]
    assert len(file_facts(ev)) == N_SELECTED and TOKEN not in json.dumps(sel.events)


def test_the_selected_pointers_survive_the_fold_and_a_reopen(tmp_path):
    from magi.state import Refused
    st = seeded_store(tmp_path, (HOST,))
    sel = select(tmp_path)
    (ev,) = sel.events
    with pytest.raises(Refused, match="does not hold"):
        st.apply(ev)
    st.apply({"kind": "artifact.recorded", "hash": SHA, "artifact_kind": "spider-plus-json", "size": len(HEAD),
              "name": POD, "source": "ingest_file", "covers": ["10.0.0.0/24"], "rules": SP.RULES_VERSION,
              "count": sel.count})
    st.apply(ev)
    again = EventStore(tmp_path)
    (host,) = RW.hosts(again.map)
    assert host["host"] == HOST
    by_what = {f["what"]: f.get("pointer") for f in host["facts"]}
    assert by_what[f"SYSVOL/{GPP}"] == {"artifact": SHA, "at": f"SYSVOL/{GPP}"}
    assert by_what["spider-share-sysvol"] == {"artifact": SHA, "at": "share SYSVOL"}
    (row,) = again.state["artifacts"]
    assert row["kind"] == "spider-plus-json" and row["covers"] == ["10.0.0.0/24"] and row["count"] == N_FILES
    assert again.verify()


# -------------------------------------------------------------------------------------------------------- the query

def test_query_filters_by_text_host_and_pages(tmp_path):
    page = query(tmp_path, text=".kdbx")
    assert [(e.host, e.at) for e in page.entries] == [(HOST, "Files/IT/backup/keepass.kdbx")]
    assert page.entries[0].text == "Files/IT/backup/keepass.kdbx | 45.00 KB | 2026-11-30 08:00:00"
    assert not page.more and page.matched == 1
    page = query(tmp_path, text=r"\.(pfx|kdbx|rdp) \|", regex=True)
    assert [e.at for e in page.entries] == ["Files/IT/backup/keepass.kdbx", "Files/old/server.pfx", "Files/rdp/dc01.rdp"]
    assert query(tmp_path, host="10.0.0.0/24").matched == N_FILES
    far = query(tmp_path, host="10.0.1.0/24")
    assert far.entries == [] and far.matched == 0
    page = query(tmp_path, limit=10)
    assert len(page.entries) == 10 and page.more
    page = query(tmp_path, limit=10, offset=20)
    assert len(page.entries) == 9 and not page.more and page.matched == N_FILES
    withheld = query(tmp_path, text=".kdbx", allowed=lambda h: False)
    assert withheld.entries == [] and withheld.withheld == 1 and withheld.matched == 0
    with pytest.raises(AK.QueryError):
        query(tmp_path, text="(a+)+$", regex=True)
    with pytest.raises(AK.QueryError):
        query(tmp_path, text="x" * 500)
    with pytest.raises(AK.QueryError):                     # no pod path: no host to scope-check
        SP.query(AF.Artifact(put(tmp_path).path), AK.Query(lambda h: True))


# ------------------------------------------------------------------------------------- the auto-ingest and the query tool


def scout(tmp_path, monkeypatch) -> Worker:
    return Worker(tmp_path, monkeypatch, role="scout", scope=("cidr 10.0.0.0/24",))


def spider(w: Worker, text: str = HEAD, host: str = HOST) -> str:
    w.tool("nxc", f"cat {w.fixture('spider.json', text)} > recon/{host}.json\n")
    return w.call("exec", command=f"nxc smb {host} -M spider_plus -o OUTPUT_FOLDER=recon")


def test_a_job_writing_spider_plus_json_is_copied_out_and_what_the_rules_select_is_recorded(tmp_path, monkeypatch):
    w = scout(tmp_path, monkeypatch)
    out = spider(w)
    n_facts = N_SELECTED + len(DOC) + 1
    assert f"spider-plus-json 1 artifact 1 host {n_facts} facts" in last_line(out), out
    (art,) = w.st.state["artifacts"]
    assert (art["hash"], art["kind"], art["size"], art["rules"], art["count"]) == (SHA, "spider-plus-json", len(HEAD), 1, N_FILES)
    assert art["name"].endswith(f"/recon/{HOST}.json") and art["covers"] == ["10.0.0.0/24"]
    assert (w.st.dir / "artifacts" / f"{SHA}.spider-plus-json.zst").is_file()
    (host,) = RW.hosts(w.st.map)
    assert host["host"] == HOST and len(file_facts(host)) == N_SELECTED
    assert all(f["pointer"]["artifact"] == SHA for f in host["facts"])
    assert w.st.verify()


def test_artifact_query_reads_the_kept_artifact_for_the_scout(tmp_path, monkeypatch):
    w = scout(tmp_path, monkeypatch)
    spider(w)
    out = w.call("artifact_query", kind="spider-plus-json", q="kdbx")
    assert "1-1" in out and "Files/IT/backup/keepass.kdbx" in out and "45.00 KB" in out
    out = w.call("artifact_query", kind="spider-plus-json", q=".pfx |")
    assert "Files/old/server.pfx" in out
    assert "no entry matches" in w.call("artifact_query", kind="spider-plus-json", host="10.0.1.0/24")
