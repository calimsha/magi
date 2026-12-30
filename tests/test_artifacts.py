"""Artifacts (ADR-0033): bulk tool output kept whole and recorded by its hash, the `url-list` selection rules
(`ingest.urllist`), the copy out of the pod and the `artifact_query` tool."""
import hashlib
import json
import os
import re
import stat

import pytest
import requests
from fixtures.autoingest import ROW, Worker, last_line, received
from fixtures.ledger_seed import on_a_line, seeded_store
from fixtures.scope import scope_check
from fixtures.worker import caller, mcp_over, refused_text, worker_ctx

from magi.addresses import host_matches
from magi.engagement import artifacts as AF
from magi.exec import service as S
from magi.ingest import artifacts as AK
from magi.ingest import urllist as UL
from magi.mcp import artifacts as MA
from magi.mcp import autoingest as AI
from magi.state import artifacts as SA
from magi.state import rows as RW

TOKEN = "Zk3pQ9xV7mB2nL8wR5tY1uH6cD4"
LIST = [
    "https://www.acme.test/.env",                                 # sensitive-extension
    "https://www.acme.test/files/db.zip",                         # sensitive-extension
    "https://www.acme.test/.git/config",                          # sensitive-extension (a /.git/ directory)
    "https://www.acme.test/swagger/index.html",                   # api-doc
    "https://www.acme.test/api/v2/users",                         # api-surface
    "https://www.acme.test/admin/login",                          # admin-debug
    "https://www.acme.test/phpinfo.php",                          # admin-debug
    "https://www.acme.test/wp-admin/admin-ajax.php",              # none: admin is not a segment of its own
    "https://www.acme.test/go?redirect=/home&x=1",                # interesting-parameter
    f"https://www.acme.test/reset?session={TOKEN}&a=b",           # token-in-query
    "https://www.acme.test/static/app.js",                        # js-file
    "https://www.acme.test/about",                                # none
    "https://www.acme.test/.well-known/security.txt",             # left out whole
    "https://other.example.org/.env",                             # out of scope
    "https://shop.acme.test/index.html",                          # a name for the inventory, nothing selected
    "not a url",                                                  # no URL
]
HEAD = "\n".join(LIST) + "\n"
SHA = hashlib.sha256(HEAD.encode()).hexdigest()


def put(tmp_path, text: str | bytes = HEAD, kind: str = "url-list") -> AF.Stored:
    return AF.copy_in(tmp_path, kind, [text.encode() if isinstance(text, str) else text])


def context(artifact: str, *, gated: bool = False, known=()) -> AK.Context:
    scope = {"www.acme.test", "shop.acme.test"}
    return AK.Context(artifact=artifact, source="s", in_scope=lambda h: h in scope, known_names=lambda names: {
        n for n in names if n in known}, cover_of=lambda h: "acme.test", gated=gated)


# ------------------------------------------------------------------------------------------------- the file store

def test_an_artifact_is_kept_under_its_hash_private_and_reads_back_whole(tmp_path):
    stored = AF.copy_in(tmp_path, "url-list", [HEAD[:40].encode(), HEAD[40:].encode()])
    assert (stored.hash, stored.size) == (SHA, len(HEAD))
    assert stored.path == tmp_path / "artifacts" / f"{SHA}.url-list.zst"
    assert stat.S_IMODE(os.stat(stored.path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(tmp_path / "artifacts").st_mode) == 0o700
    art = AF.open_artifact(tmp_path, SHA, "url-list")
    assert art is not None and art.read() == HEAD.encode() and art.head(10) == HEAD.encode()[:10]
    assert [n for n, _ in art.lines()] == list(range(1, len(LIST) + 1))
    assert sorted(os.listdir(tmp_path / "artifacts")) == [f"{SHA}.url-list.zst"]
    assert AF.open_artifact(tmp_path, "0" * 64, "url-list") is None


def test_the_same_content_stored_twice_is_one_file(tmp_path):
    a, b = put(tmp_path), put(tmp_path)
    assert a == b and len(os.listdir(tmp_path / "artifacts")) == 1


def test_a_line_over_the_line_cap_is_skipped_and_still_numbered(tmp_path):
    put(tmp_path, b"a\n" + b"x" * (AF.LINE_MAX + 5) + b"\nlast\n", "url-list")
    digest = hashlib.sha256(b"a\n" + b"x" * (AF.LINE_MAX + 5) + b"\nlast\n").hexdigest()
    art = AF.open_artifact(tmp_path, digest, "url-list")
    assert art is not None and list(art.lines()) == [(1, "a"), (3, "last")]


def test_a_file_exactly_at_the_cap_is_kept_and_one_byte_over_leaves_nothing(tmp_path):
    data = b"u" * 1000
    assert AF.copy_in(tmp_path, "url-list", [data[:600], data[600:]], cap=1000).size == 1000
    other = tmp_path / "over"
    with pytest.raises(AF.TooLarge) as e:
        AF.copy_in(other, "url-list", [data[:600], b"v" * 401], cap=1000)
    assert e.value.seen == 1001 and os.listdir(other / "artifacts") == []


def test_a_source_that_fails_midway_leaves_no_file_and_the_error_reaches_the_caller(tmp_path):
    def chunks():
        yield b"half a file"
        raise ConnectionError("the pod went away")
    with pytest.raises(ConnectionError):
        AF.copy_in(tmp_path, "url-list", chunks())
    assert os.listdir(tmp_path / "artifacts") == []


def test_an_artifacts_name_never_leaves_the_directory(tmp_path):
    with pytest.raises(ValueError):
        AF.path_of(tmp_path, "../../etc/passwd" + "0" * 64, "url-list")
    with pytest.raises(ValueError):
        AF.copy_in(tmp_path, "../x", [b"a"])


# ----------------------------------------------------------------------------------------------- the ledger rows

def record(**kw):
    return {"kind": "artifact.recorded", "hash": SHA, "artifact_kind": "url-list", "size": len(HEAD), "name": "/workspace/recon/u.txt",
            "source": "ingest_file", "covers": ["acme.test"], "rules": 1, "count": 12, **kw}


def test_recording_the_same_hash_again_changes_nothing_and_a_newer_rule_version_updates_the_row(tmp_path):
    st = seeded_store(tmp_path)
    st.apply(record())
    before = st.state["artifacts"]
    st.apply(record(count=99, covers=["x.test"]))
    assert st.state["artifacts"] == before
    st.apply(record(rules=2, count=14, covers=["x.test"]))
    (row,) = st.state["artifacts"]
    assert (row["rules"], row["count"], row["covers"], row["name"]) == (2, 14, ["acme.test", "x.test"], "/workspace/recon/u.txt")
    assert SA.find(st.state, SHA[:12]) == row and SA.find(st.state, SHA[:4]) is None
    assert [a["hash"] for a in SA.listing(st.state, kind="url-list", cover="www.acme.test")] == [SHA]
    assert SA.listing(st.state, kind="ffuf-json") == [] and SA.listing(st.state, cover="other.test") == []
    assert st.verify()


def test_an_artifact_is_one_kind_for_its_hash(tmp_path):
    st = seeded_store(tmp_path)
    st.apply(record())
    from magi.state import Refused
    with pytest.raises(Refused, match="held as url-list"):
        st.apply(record(artifact_kind="ffuf-json"))


def test_a_worker_cannot_record_a_pointer_of_its_own(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    call = caller(mcp_over(ctx))
    fact = {"what": "x", "value": "y", "pointer": {"artifact": SHA, "at": "line 1"}}
    assert "harness's" in refused_text(call("record_map", hosts=[{"host": "h1", "facts": [fact]}]))
    assert "pointer" in refused_text(call("record_inventory", entries=[{"asset": "h1.test", "pointer": {"artifact": SHA, "at": "l"}}]))


@pytest.mark.security
def test_a_worker_cannot_record_as_a_pipelines_run(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    call = caller(mcp_over(ctx))
    assert "run" in refused_text(call("record_map", hosts=[{"host": "h1", "ports": ["80/tcp:http"], "run": "ext-web"}]))
    assert "run" in refused_text(call("record_inventory", entries=[{"asset": "h1.test", "run": "ext-web"}]))
    assert not ctx.store.log.events(kinds=("map.upsert_host", "inventory.upsert"))


# ------------------------------------------------------------------------------------------ the url-list rules

def test_the_scope_check_names_the_entry_that_covers_a_host_and_an_artifact_covers_the_names_under_its_covers():
    from fixtures.scope import scope_check
    sc = scope_check("domain *.acme.test", "domain *.eu.acme.test", "cidr 10.0.0.0/24", "host box.corp.test")
    assert [sc.entry_for(h) for h in ("WWW.acme.test.", "a.eu.acme.test", "10.0.0.7", "box.corp.test", "x.other.test", "10.9.0.1")] == [
        "acme.test", "eu.acme.test", "10.0.0.0/24", "box.corp.test", None, None]
    assert sc.holds("www.acme.test") and not sc.holds("x.other.test")
    row = {"covers": ["Acme.Test"], "hash": SHA, "kind": "url-list"}
    assert SA.covers(row, "a.b.acme.test.") and SA.covers(row, "acme.test") and not SA.covers(row, "notacme.test")


def test_the_sniff_takes_lists_of_urls_and_nothing_else():
    assert UL.sniff(HEAD.encode()) and UL.sniff(b"https://a.test/x") and UL.sniff(b"http://a.test/x\nhttp://b.test/y?z=1\n")
    for no in (b"", b"www.acme.test\napp.acme.test\n", b'{"url":"https://a.test"}\n', b"see https://a.test/x\nand more\n",
               b"<html>https://a.test</html>", b"https://a.test/x\nnot\nnot\nnot\nnot\nnot\nnot\nnot\nnot\nnot\n"):
        assert not UL.sniff(no), no
    assert AI.sniff(HEAD.encode()) == "url-list" and AI.sniff(b"www.acme.test\n") is None


def select(tmp_path, **kw):
    stored = put(tmp_path)
    art = AF.Artifact(stored.path)
    return UL.select(art, context(SHA, **kw))


def hosts_of(sel):
    return {e["host"]: e for e in sel.events if e["kind"] == "map.upsert_host"}


def test_each_reason_selects_its_urls_with_a_pointer_to_the_line(tmp_path):
    sel = select(tmp_path)
    facts = {f["what"]: f for f in hosts_of(sel)["www.acme.test"]["facts"]}
    got = {k.replace("%3D", "="): (f["value"], f["pointer"]["at"]) for k, f in facts.items()}
    assert got == {
        "https://www.acme.test/.env": ("archived sensitive-extension", "line 1"),
        "https://www.acme.test/files/db.zip": ("archived sensitive-extension", "line 2"),
        "https://www.acme.test/.git/config": ("archived sensitive-extension", "line 3"),
        "https://www.acme.test/swagger/index.html": ("archived api-doc", "line 4"),
        "https://www.acme.test/api/v2/users": ("archived api-surface", "line 5"),
        "https://www.acme.test/admin/login": ("archived admin-debug", "line 6"),
        "https://www.acme.test/phpinfo.php": ("archived admin-debug", "line 7"),
        "https://www.acme.test/go?redirect=/home&x=1": ("archived interesting-parameter", "line 9"),
        "https://www.acme.test/reset?session=REDACTED&a=b": ("archived token-in-query", "line 10"),
        "https://www.acme.test/static/app.js": ("archived js-file", "line 11"),
        "archived-urls": ("12 in the artifact, 10 kept, 2 not kept", "host www.acme.test")}
    assert {f["method"] for f in facts.values()} == {"archive"}
    assert all(f["pointer"]["artifact"] == SHA for f in facts.values())
    assert sel.count == 14 and sel.covers == ["acme.test"]


def test_a_url_with_no_reason_a_security_txt_and_a_line_that_is_no_url_are_not_selected(tmp_path):
    sel = select(tmp_path)
    whats = [f["what"] for f in hosts_of(sel)["www.acme.test"]["facts"]]
    assert not any(w.endswith(("/about", "admin-ajax.php", "security.txt")) for w in whats)
    assert "shop.acme.test" not in hosts_of(sel)                  # in scope, nothing worth a fact


def test_a_token_in_a_query_string_is_recorded_as_that_one_exists_and_never_its_value(tmp_path):
    sel = select(tmp_path)
    assert TOKEN not in json.dumps(sel.events)
    fact = next(f for f in hosts_of(sel)["www.acme.test"]["facts"] if "token-in-query" in f["value"])
    assert "session" in fact["what"] and "REDACTED" in fact["what"]


def test_a_host_out_of_scope_is_dropped_and_counted_and_a_name_in_scope_reaches_the_inventory(tmp_path):
    sel = select(tmp_path, known={"www.acme.test"})
    assert "other.example.org" not in hosts_of(sel)
    assert ("out-of-scope host", "other.example.org", 1) in sel.dropped
    names = [e for e in sel.events if e["kind"] == "inventory.upsert"]
    assert [(e["asset"], e["sources"], e["pointer"]) for e in names] == [
        ("shop.acme.test", ["archive"], {"artifact": SHA, "at": "line 15"})]


def test_a_host_keeps_its_best_urls_up_to_the_cap_and_counts_the_rest(tmp_path, monkeypatch):
    many = [f"https://www.acme.test/backup/{n}.bak" for n in range(80)] + ["https://www.acme.test/admin/"] * 3 \
        + [f"https://www.acme.test/js/{n}.js" for n in range(30)] + ["https://www.acme.test/plain"] * 5
    stored = put(tmp_path, "\n".join(many) + "\n")
    sel = UL.select(AF.Artifact(stored.path), context(stored.hash))
    facts = hosts_of(sel)["www.acme.test"]["facts"]
    urls = [f for f in facts if f["method"] == "archive" and f["what"].startswith("http")]
    assert len(urls) == UL.HOST_CAP
    assert [f["value"] for f in urls[:1]] == ["archived sensitive-extension"]
    assert not any("admin" in f["what"] for f in urls) and not any(f["what"].endswith(".js") for f in urls)
    counts = next(f for f in facts if f["what"] == "archived-urls")
    assert re.findall(r"\d+", counts["value"]) == ["118", str(UL.HOST_CAP), str(118 - UL.HOST_CAP)]


def test_javascript_files_are_capped_per_host_below_the_host_cap(tmp_path):
    js = [f"https://www.acme.test/js/{n}.js" for n in range(30)]
    stored = put(tmp_path, "\n".join(js) + "\n")
    facts = hosts_of(UL.select(AF.Artifact(stored.path), context(stored.hash)))["www.acme.test"]["facts"]
    assert len([f for f in facts if f["what"].endswith(".js")]) == UL.JS_CAP


def test_on_a_secret_gated_type_a_url_the_gate_would_refuse_is_dropped_alone(tmp_path):
    secret_path = f"https://www.acme.test/{TOKEN}/backup.bak"
    stored = put(tmp_path, f"{secret_path}\nhttps://www.acme.test/ok.bak\n")
    sel = UL.select(AF.Artifact(stored.path), context(stored.hash, gated=True))
    whats = [f["what"] for f in hosts_of(sel)["www.acme.test"]["facts"]]
    assert any(w.endswith("/ok.bak") for w in whats) and not any(TOKEN in w for w in whats)
    assert "https://www.acme.test/left%20out:%20reads%20as%20a%20secret/backup.bak" in whats      # the segment alone


def test_query_filters_by_host_text_and_pages(tmp_path):
    stored = put(tmp_path)
    art = AF.Artifact(stored.path)
    ok = lambda h: h != "other.example.org"
    page = UL.query(art, AK.Query(ok, host="acme.test", limit=4))
    assert [e.at for e in page.entries] == ["line 1", "line 2", "line 3", "line 4"] and page.more
    page = UL.query(art, AK.Query(ok, host="acme.test", limit=4, offset=13))
    assert [e.at for e in page.entries] == ["line 15"] and not page.more and page.matched == 14
    assert [e.at for e in UL.query(art, AK.Query(ok, text="SWAGGER")).entries] == ["line 4"]
    assert [e.at for e in UL.query(art, AK.Query(ok, text=r"\.(zip|env)$", regex=True)).entries] == ["line 1", "line 2"]
    withheld = UL.query(art, AK.Query(ok, host="other.example.org"))
    assert withheld.entries == [] and withheld.withheld == 1
    with pytest.raises(AK.QueryError):
        UL.query(art, AK.Query(ok, text="(a+)+$", regex=True))
    with pytest.raises(AK.QueryError):
        UL.query(art, AK.Query(ok, text="x" * 500))
    assert host_matches("10.0.0.7", "10.0.0.0/24") and not host_matches("10.0.1.7", "10.0.0.0/24")
    assert host_matches("a.b.acme.test", "ACME.test") and not host_matches("notacme.test", "acme.test")


# ------------------------------------------------------------------- the copy out of the pod and the two ingests

def scout(tmp_path, monkeypatch, **kw) -> Worker:
    return Worker(tmp_path, monkeypatch, role="scout", scope=("domain *.acme.test",), **kw)


def gau(w: Worker, text: str = HEAD, name: str = "urls.txt") -> str:
    w.tool("gau", f"cat {w.fixture('gau.txt', text)}\n")
    return w.call("exec", command=f"gau acme.test > recon/{name}")


def test_a_job_writing_a_url_list_is_copied_out_whole_and_recorded_with_what_the_rules_select(tmp_path, monkeypatch):
    w = scout(tmp_path, monkeypatch)
    out = gau(w)
    assert received(last_line(out), "url-list", artifact=1, host=1, fact=11, asset=2), out
    (art,) = w.st.state["artifacts"]
    assert (art["hash"], art["kind"], art["size"], art["rules"], art["count"]) == (SHA, "url-list", len(HEAD), 1, 14)
    assert art["name"].endswith("/recon/urls.txt") and art["source"].startswith("job ") and "gau acme.test" in art["source"]
    assert (w.st.dir / "artifacts" / f"{SHA}.url-list.zst").is_file()
    (host,) = RW.hosts(w.st.map)
    assert host["host"] == "www.acme.test" and all(f["pointer"]["artifact"] == SHA for f in host["facts"])
    events = w.st.log.events(kinds=("artifact.recorded", "map.upsert_host", "inventory.upsert"))
    assert {e["actor"] for e in events} == {"worker:scout-1"} and events[0]["kind"] == "artifact.recorded"
    assert TOKEN not in json.dumps(w.st.log.events())
    assert w.st.verify()


def test_the_same_file_again_records_nothing_and_a_newer_rule_version_selects_it_again(tmp_path, monkeypatch):
    w = scout(tmp_path, monkeypatch)
    gau(w)
    events = w.st.log.events()
    assert last_line(gau(w)) == "ingested: url-list read, nothing new"
    assert w.st.log.events()[len(events):] == []
    from magi.ingest import artifacts as ak
    kind = ak.kinds()["url-list"]
    monkeypatch.setitem(ak.kinds(), "url-list", ak.Kind(kind.name, 2, kind.description, kind.sniff, kind.select, kind.query))
    again = gau(w)
    assert "url-list" in last_line(again)
    (row,) = w.st.state["artifacts"]
    assert row["rules"] == 2 and len(w.st.log.events(kinds=("artifact.recorded",))) == 2


def test_a_file_over_the_cap_is_refused_at_the_stream_whatever_the_survey_reported_and_journaled(tmp_path, monkeypatch):
    monkeypatch.setattr(AF, "CAP", len(HEAD) - 1)
    w = scout(tmp_path, monkeypatch)
    sh = w.ctx.exec.sh

    def lying(script, *, args=(), stdin=None):                    # the survey reports every file as 10 bytes
        code, out, err = sh(script, args=args, stdin=stdin)
        if script == AI._SURVEY:
            out = "\n".join("\t".join([*(ln.split("\t")[:2]), "10", *(ln.split("\t")[3:])]) for ln in out.splitlines())
        return code, out, err
    monkeypatch.setattr(w.ctx.exec, "sh", lying)
    out = gau(w)
    assert "url-list recon/urls.txt not parsed" in last_line(out)
    assert w.st.state.get("artifacts") is None and not w.st.log.events(kinds=("artifact.recorded", "map.upsert_host"))
    assert not (w.st.dir / "artifacts").exists() or os.listdir(w.st.dir / "artifacts") == []
    (entry,) = [t for t in w.journal() if t.startswith("auto-ingest of job ")]
    assert f"larger than {(len(HEAD) - 1) >> 20} MiB" in entry and f"{len(HEAD) - 1 + 1} bytes had arrived" in entry
    assert "split the run" in entry


def test_a_file_exactly_at_the_cap_is_copied_out_whole(tmp_path, monkeypatch):
    monkeypatch.setattr(AF, "CAP", len(HEAD))
    w = scout(tmp_path, monkeypatch)
    assert "url-list 1 artifact" in last_line(gau(w))
    assert [a["size"] for a in w.st.state["artifacts"]] == [len(HEAD)]


@pytest.mark.parametrize("fail", [None, requests.exceptions.ChunkedEncodingError("connection broken")],
                         ids=["ends-short", "connection-drops"])
def test_a_transfer_cut_short_leaves_no_file_and_no_event_and_is_journaled(tmp_path, monkeypatch, fail):
    w = scout(tmp_path, monkeypatch)
    w.pod.cut, w.pod.fail = 300, fail                                 # a part of the file arrives, then the stream ends
    out = gau(w)
    assert "url-list recon/urls.txt not parsed" in last_line(out)
    assert w.st.state.get("artifacts") is None and not w.st.log.events(kinds=("artifact.recorded", "map.upsert_host"))
    assert os.listdir(w.st.dir / "artifacts") == []
    (entry,) = [t for t in w.journal() if t.startswith("auto-ingest of job ")]
    assert "not copied, nothing kept" in entry and ("stream" in entry or "connection broken" in entry)


def test_a_parsed_format_over_its_cap_is_refused_at_the_one_stream_reader_whatever_the_survey_reported(tmp_path, monkeypatch):
    from fixtures.autoingest import nmap_xml
    monkeypatch.setattr(AI, "MAX_BYTES", 200)
    w = scout(tmp_path, monkeypatch)
    sh = w.ctx.exec.sh

    def lying(script, *, args=(), stdin=None):
        code, out, err = sh(script, args=args, stdin=stdin)
        if script == AI._SURVEY:
            out = "\n".join("\t".join([*(ln.split("\t")[:2]), "10", *(ln.split("\t")[3:])]) for ln in out.splitlines())
        return code, out, err
    monkeypatch.setattr(w.ctx.exec, "sh", lying)
    out = w.call("exec", command=f"cp {w.fixture('x.xml', nmap_xml(ROW))} recon/x.xml")
    assert "nmap-xml recon/x.xml not parsed" in out and not RW.hosts(w.st.map)
    assert any("larger than 0 MiB: not read" in t for t in w.journal())
    assert MA.read_bytes(w.ctx.exec, "recon/x.xml", 10_000) == nmap_xml(ROW).encode()
    assert MA.read_bytes(w.ctx.exec, "recon/missing.xml", 10_000) is None
    with pytest.raises(S.OverCap):
        MA.read_bytes(w.ctx.exec, "recon/x.xml", 100)


def test_a_pod_file_streams_intact_and_stops_one_chunk_past_the_limit(tmp_path, monkeypatch):
    w = scout(tmp_path, monkeypatch)
    data = os.urandom(3_000_000)
    (w.ws / "recon").joinpath("big.bin").write_bytes(data)
    assert b"".join(w.ctx.exec.stream_file("recon/big.bin", limit=10_000_000)) == data
    assert b"".join(w.ctx.exec.stream_file("/workspace/recon/big.bin".replace("/workspace", w.pod.workspace), limit=3_000_000)) == data
    seen = b"".join(w.ctx.exec.stream_file("recon/big.bin", limit=1000))
    assert len(seen) == 1001 and seen == data[:1001]               # the program stops at limit + 1


def test_ingest_file_keeps_a_url_list_whole_and_records_the_same_selection(tmp_path, monkeypatch):
    w = scout(tmp_path, monkeypatch)
    (w.ws / "recon" / "u.txt").write_text(HEAD)
    out = w.call("ingest_file", path="recon/u.txt", format="url-list")
    assert received(out, artifact=1, host=1, fact=11, asset=2)
    (row,) = w.st.state["artifacts"]
    assert row["source"] == "ingest_file" and row["name"].endswith("/recon/u.txt") and row["hash"] == SHA
    head = w.st.state["last_seq"]
    again = w.call("ingest_file", path="recon/u.txt", format="url-list")
    assert again.startswith(f"nothing new in recon/u.txt (artifact {SHA[:12]}") and w.st.log.events(head) == []
    (w.ws / "recon" / "n.txt").write_text("www.acme.test\n")
    assert "is no url-list" in refused_text(w._call("ingest_file", path="recon/n.txt", format="url-list"))


def test_a_url_list_filed_again_records_the_hosts_the_scope_took_in_since_and_no_url_the_map_holds(tmp_path, monkeypatch):
    """The scope is widened between the calls; a URL the map has a later fact of keeps that one."""
    w = scout(tmp_path, monkeypatch)
    (w.ws / "recon" / "u.txt").write_text(HEAD)
    w.call("ingest_file", path="recon/u.txt", format="url-list")
    env = "https://www.acme.test/.env"
    w.st.apply({"kind": "map.upsert_host", "host": "www.acme.test", "facts": [{"what": env, "value": "404 now"}]})
    w.ctx.scope = scope_check("domain *.acme.test", "host other.example.org", rules=w.st)
    head = w.st.state["last_seq"]
    out = w.call("ingest_file", path="recon/u.txt", format="url-list")
    assert received(out, host=1, fact=2, asset=1), out
    assert [(e["kind"], e.get("host") or e["asset"]) for e in w.st.log.events(head)] == [
        ("map.upsert_host", "other.example.org"), ("inventory.upsert", "other.example.org")]
    hosts = {h["host"]: h for h in RW.hosts(w.st.map)}
    assert [f["value"] for f in hosts["www.acme.test"]["facts"] if f["what"] == env][-1] == "404 now"
    assert all(f["pointer"]["artifact"] == SHA for f in hosts["other.example.org"]["facts"])
    assert len(w.st.state["artifacts"]) == 1 and w.st.verify()


def test_ingest_file_over_the_cap_keeps_nothing_and_journals_it(tmp_path, monkeypatch):
    monkeypatch.setattr(AF, "CAP", 100)
    w = scout(tmp_path, monkeypatch)
    (w.ws / "recon" / "u.txt").write_text(HEAD)
    text = refused_text(w._call("ingest_file", path="recon/u.txt", format="url-list"))
    assert "split the run" in text and w.st.state.get("artifacts") is None
    assert any("ingest_file" in t and "url-list recon/u.txt" in t for t in w.journal())


# ----------------------------------------------------------------------------------------------- the query tool

def query(w: Worker, **kw) -> str:
    return w.call("artifact_query", **kw)


def test_artifact_query_lists_the_artifacts_and_pages_through_the_entries_of_one(tmp_path, monkeypatch):
    w = scout(tmp_path, monkeypatch)
    gau(w)
    listed = query(w)
    assert listed.startswith("1 artifact(s):") and SHA[:16] in listed and "url-list 14 items" in listed and "covers acme.test" in listed
    assert query(w, host="other.test").startswith("no artifacts")
    first = query(w, artifact=SHA[:12], host="acme.test").splitlines()
    assert first[0].startswith("1-14 (the last page)") and "1 entry on hosts outside" not in first[0]
    assert first[1].endswith("https://www.acme.test/.env") and first[1].startswith(f"{SHA[:12]} line 1")
    swagger = query(w, kind="url-list", q="swagger")
    assert "line 4" in swagger and len(swagger.splitlines()) == 2


def test_artifact_query_drops_what_the_scope_does_not_hold_and_says_how_many(tmp_path, monkeypatch):
    w = scout(tmp_path, monkeypatch)
    gau(w)
    out = query(w, artifact=SHA[:12], host="example.org")
    assert "line " not in out and on_a_line(out, "withheld: 1 ")
    everything = query(w, kind="url-list")
    assert "other.example.org" not in everything and on_a_line(everything, "1 entry", "withheld")


def test_artifact_query_says_a_purged_artifact_is_purged_and_refuses_one_whose_file_alone_is_missing(tmp_path, monkeypatch):
    w = scout(tmp_path, monkeypatch)
    gau(w)
    AF.path_of(w.st.dir, SHA, "url-list").unlink()
    assert "cannot be read" in refused_text(w._call("artifact_query", artifact=SHA[:12]))
    assert "purged" not in query(w)
    AF.directory(w.st.dir).rmdir()
    listed = query(w)
    assert SHA[:16] in listed and "purged" in listed
    assert "purged" in query(w, artifact=SHA[:12]) and "purged" in query(w, kind="url-list")


def test_artifact_query_pages_fifty_entries_at_a_time(tmp_path, monkeypatch):
    many = "".join(f"https://www.acme.test/a/{n}\n" for n in range(120))
    w = scout(tmp_path, monkeypatch)
    w.tool("gau", f"cat {w.fixture('many.txt', many)}\n")
    w.call("exec", command="gau acme.test > recon/many.txt")
    page1, page3 = query(w, kind="url-list").splitlines(), query(w, kind="url-list", page=3).splitlines()
    assert page1[0] == "1-50 (more: the next page)" and len(page1) == 51
    assert page3[0] == "101-120 (the last page)" and page3[1].endswith("/a/100") and len(page3) == 21
    assert "no entry matches" in query(w, kind="url-list", page=4)
    assert "page starts at 1" in refused_text(w._call("artifact_query", kind="url-list", page=0))


@pytest.mark.security
def test_i5_a_workers_query_of_an_artifact_is_a_substring_and_never_a_pattern(tmp_path, monkeypatch):
    """I5: a worker's regular expression run over a line a target wrote could keep the harness's process busy for
    ever."""
    w = scout(tmp_path, monkeypatch)
    gau(w)
    assert "unknown argument(s) regex" in refused_text(
        w._call("artifact_query", kind="url-list", q="((a+))+$", regex=True))
    assert query(w, kind="url-list", q="((a+))+$") == query(w, kind="url-list", q=".*") == "no entry matches"
    assert "line 9" in query(w, kind="url-list", q="go?redirect=/home&x=1")


def test_a_stored_output_is_read_as_the_tool_printed_it_by_a_handler_and_a_scout_alone(tmp_path, monkeypatch):
    """On a type that gates secrets too, a query of a URL list and one of a table show the token the tool printed. The
    query is served to a handler and a scout, and to no other role."""
    client = Worker(tmp_path / "client", monkeypatch, role="scout", scope=("domain *.acme.test",), type_="client")
    gau(client)
    assert TOKEN in query(client, artifact=SHA[:12], q="session")
    (client.ws / "scripts").write_text(f"host\tto\tmethod\tpath\tparams\nwww.acme.test\twww.acme.test\tGET\t/a/{TOKEN}/b\tid\n")
    client.call("exec", command="cp scripts recon/scripts.tsv")         # what `ext-js` lists of a host's scripts
    out = query(client, kind="table", host="www.acme.test")
    assert "line 2" in out and "params: id" in out and TOKEN in out
    from magi.mcp import registry
    assert {r for r in ("handler", "scout", "planner", "generator", "reviewer", "reporter", "screen", "cve")
            if "artifact_query" in registry.served(r)} == {"handler", "scout"}


def test_artifact_query_of_a_session_with_no_scope_check_reads_nothing(tmp_path):
    ctx = worker_ctx(tmp_path, "scout")
    ctx.scope = None
    assert "no scope check" in refused_text(caller(mcp_over(ctx))("artifact_query"))


def test_the_planner_cannot_read_the_artifacts_directory_through_its_file_tools(tmp_path):
    from magi.mcp.refusal import ToolRefused
    from magi.mcp.tools_console import confined, listing
    put(tmp_path)
    (tmp_path / "x").write_text("y")
    with pytest.raises(ToolRefused, match="artifact_query"):
        confined(tmp_path, f"artifacts/{SHA}.url-list.zst")
    assert "artifacts/ (bulk tool output: not readable here)" in listing(tmp_path, "")
