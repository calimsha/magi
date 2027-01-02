"""Auto-ingest (`mcp.autoingest`): what a handler's or scout's ended job leaves in a shell pod of stand-in tools
reaches the ledger as the session's actor, with no ingest_file call and no counted tool call. A job of another role
or another worker is never read."""
import json
from pathlib import Path

import pytest
from fixtures.autoingest import (
    DOMAIN,
    DOMAIN_SID,
    LDAP,
    LDIF,
    ROW,
    Worker,
    bloodhound_zip,
    counted,
    last_line,
    ldapsearch,
    nmap,
    nmap_xml,
    receipt,
    received,
)
from fixtures.pod import needs
from fixtures.worker import watch_progress

from magi.ingest import bloodhound as BH
from magi.mcp.autoingest import sniff
from magi.state import rows as RW


# ---------------------------------------------------------------- what is recorded, and what it costs
def test_a_job_writing_ldif_under_recon_records_the_domain_without_an_ingest_file_call_or_a_counted_call(tmp_path,
                                                                                                        monkeypatch):
    w = Worker(tmp_path, monkeypatch)
    ldapsearch(w)
    marked = watch_progress(w.ctx)
    w.call("exec", command=LDAP)
    assert w.ctx.budget.calls == 1                                  # the exec alone: the ingest is free
    (domain,) = w.st.state["directory"]
    assert domain["domain"] == DOMAIN and domain["hosts"] == [ROW] and domain["sid"] == DOMAIN_SID
    users = {u["name"].lower(): u for u in domain["users"]}
    assert users.keys() == {"administrator", "svc_sql"}
    assert users["svc_sql"]["has_spn"] and users["svc_sql"]["no_preauth"] and users["administrator"]["admincount"]
    events = w.st.log.events(kinds=("directory.upsert",))
    assert [e["actor"] for e in events] == ["worker:w1"]
    assert "Summer2024!" not in json.dumps(events) and "Built-in account" not in json.dumps(events)
    assert marked()
    assert any(t.startswith("auto-ingest of job ") and "ldif recon/dc01-ldap.ldif" in t for t in w.journal())


def test_the_same_output_twice_records_nothing_and_journals_nothing(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch)
    ldapsearch(w)
    w.call("exec", command=LDAP)
    before, events, entries = w.st.evidence(), w.st.log.events(), w.journal()
    marked = watch_progress(w.ctx)
    again = w.call("exec", command=LDAP)
    assert last_line(again) == "ingested: ldif read, nothing new", again
    assert w.st.log.events()[len(events):] == [] and w.journal() == entries
    assert w.st.evidence() == before and w.ctx.budget.calls == 1 and not marked()
    assert len(w.st.state["directory"]) == 1 and w.st.verify()


def test_a_handlers_nmap_of_several_hosts_records_its_row_and_journals_the_dropped_rest(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch, scope=("cidr 10.0.0.0/24",))
    nmap(w, ROW, "10.0.0.6", "10.0.0.7")
    out = w.call("exec", command="nmap -sS -p 22,80 -oX recon/sweep.xml 10.0.0.0/24")
    assert receipt(last_line(out)) == ("nmap-xml", {"host": 1, "port": 2, "out-of-row": 2}), out
    assert [h["host"] for h in RW.hosts(w.st.map)] == [ROW]
    (entry,) = [t for t in w.journal() if t.startswith("auto-ingest of job ")]
    assert "dropped 2 out-of-row hosts (10.0.0.6; 10.0.0.7)" in entry and "nmap-xml recon/sweep.xml" in entry


def test_a_handlers_nmap_of_an_address_its_host_holds_is_recorded_and_a_neighbours_is_dropped(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch, scope=("cidr 10.0.0.0/24",))
    w.st.apply({"kind": "map.upsert_host", "host": ROW, "addresses": ["10.0.0.6"]}, actor="coordinator")
    nmap(w, "10.0.0.6", "10.0.0.7")
    out = w.call("exec", command="nmap -sS -p 22,80 -oX recon/sweep.xml 10.0.0.0/24")
    assert receipt(last_line(out)) == ("nmap-xml", {"host": 1, "port": 2, "out-of-row": 1}), out
    assert [h["host"] for h in RW.hosts(w.st.map)] == [ROW, "10.0.0.6"]


def test_a_scouts_sweep_records_every_host(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch, "scout", scope=("cidr 10.0.0.0/24",))
    nmap(w, ROW, "10.0.0.6", "10.0.0.7")
    w.call("exec", command="nmap -sS -p 22,80 -oX recon/sweep.xml 10.0.0.0/24")
    assert sorted(h["host"] for h in RW.hosts(w.st.map)) == [ROW, "10.0.0.6", "10.0.0.7"]
    assert {e["actor"] for e in w.st.log.events(kinds=("map.upsert_host",))} == {"worker:scout-1"}
    assert w.st.state.get("artifacts") is None                      # a small file is parsed, never copied out


def test_a_word_of_the_system_that_says_less_or_is_nmaps_guess_does_not_take_the_place_of_the_one_the_map_holds(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch, "scout")

    def scanned(system: str, guess: str = "") -> str:
        (w.ws / "recon").mkdir(exist_ok=True)
        (w.home / "n.xml").write_text(nmap_xml(ROW).replace('name="ssh"', f'name="ssh" ostype="{system}"').replace(
            "</ports>", f'</ports><os><osmatch name="{guess}" accuracy="97"/></os>' if guess else "</ports>"))
        w.call("exec", command=f"cat {w.home}/n.xml")
        (host,) = RW.hosts(w.st.map)
        return host["os"]
    assert scanned("Unix", "Linux 5.0 - 6.2") == "Linux 5.0 - 6.2"
    assert scanned("Windows", "Linux 5.0 - 6.2") == "Windows"
    w.st.apply({"kind": "map.upsert_host", "host": ROW, "os": "Windows Server 2022 Build 20348"}, actor="coordinator")
    assert scanned("Windows") == "Windows Server 2022 Build 20348"
    assert scanned("FreeBSD") == "FreeBSD"
    w.st.apply({"kind": "map.upsert_host", "host": ROW, "os": "Ubuntu 22.04.3 LTS"}, actor="coordinator")
    assert scanned("Linux") == scanned("Unix", "Linux 5.0 - 6.2") == "Ubuntu 22.04.3 LTS"


def test_nmap_xml_on_stdout_is_read_whole_and_job_wait_carries_the_line(tmp_path, monkeypatch):
    """With `-oX -` the whole `.out` is read, past the 64 KB a result shows."""
    w = Worker(tmp_path, monkeypatch)
    pad = "".join(f"<!-- {'x' * 1000} -->\n" for _ in range(80))           # an XML comment run past MAX_CAPTURE
    xml = w.fixture("stdout.xml", nmap_xml(ROW).replace("<host>", pad + "<host>", 1))
    w.tool("nmap", f"cat {xml}\n")
    jid = w.call("job_start", command=f"nmap -sV -oX - {ROW}").strip()
    out = w.call("job_wait", job_id=jid, max_seconds=30)
    assert out.startswith(f"[job {jid} done exit=0]") and last_line(out).startswith("ingested:"), out
    assert [p["port"] for p in RW.hosts(w.st.map)[0]["ports"]] == [22, 80]
    assert "ingested:" not in w.call("job_wait", job_id=jid)


def test_a_nuclei_file_under_recon_and_httpx_lines_on_stdout_are_recorded_at_a_jobs_end(tmp_path, monkeypatch):
    """What nuclei extracted is never recorded."""
    w = Worker(tmp_path, monkeypatch)
    match = {"template-id": "tech-detect", "info": {"name": "Wappalyzer Technology Detection", "severity": "info"},
             "matcher-name": "nginx", "type": "http", "host": ROW, "port": "80", "scheme": "http",
             "url": f"http://{ROW}", "matched-at": f"http://{ROW}", "extracted-results": ["token=s3cr3tvalue"],
             "ip": ROW, "timestamp": "2026-11-17T10:06:08Z", "matcher-status": True}
    probe = {"timestamp": "2026-11-17T10:05:31Z", "port": "80", "url": f"http://{ROW}/login", "input": ROW,
             "title": "Login", "status_code": 200, "content_length": 12, "failed": False}
    found = w.fixture("nuclei.jsonl", json.dumps(match) + "\n")
    w.tool("nuclei", f'o=; while [ $# -gt 0 ]; do [ "$1" = -o ] && o=$2; shift; done; cp {found} "$o"\n')
    w.tool("httpx", f"cat {w.fixture('httpx.jsonl', json.dumps(probe) + chr(10))}\n")
    out = w.call("exec", command=f"nuclei -u http://{ROW} -jsonl -o recon/nuclei.jsonl")
    assert receipt(last_line(out)) == ("nuclei-jsonl", {"host": 1, "port": 1, "fact": 1}), out
    out = w.call("exec", command=f"httpx -u {ROW} -json -title")
    assert receipt(last_line(out)) == ("httpx-json", {"host": 1, "port": 1, "fact": 1}), out
    assert [(f["what"], f["method"]) for f in RW.hosts(w.st.map)[0]["facts"]] == [
        (f"nuclei:tech-detect http://{ROW}", "nuclei"), (f"http://{ROW}/login", "httpx")]
    assert "s3cr3tvalue" not in json.dumps(w.st.log.events())


def test_feroxbuster_and_katana_files_and_naabu_lines_on_stdout_are_recorded_at_a_jobs_end(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch)
    ferox = [{"type": "configuration", "wordlist": "/opt/lists/common.txt", "target_url": f"http://{ROW}/"},
             {"type": "response", "url": f"http://{ROW}/admin", "original_url": f"http://{ROW}/", "path": "/admin",
              "wildcard": False, "status": 301, "method": "GET", "content_length": 0, "line_count": 0,
              "word_count": 0, "headers": {"location": "/admin/"}}]
    crawl = {"timestamp": "2026-11-17T10:37:17Z", "request": {"method": "GET", "endpoint": f"http://{ROW}/api",
                                                              "raw": "GET /api HTTP/1.1"},
             "response": {"status_code": 401, "content_length": 12, "body": "token=s3cr3tvalue"}}
    port = {"ip": ROW, "timestamp": "2026-11-17T10:37:40Z", "port": 22, "protocol": "tcp", "tls": False}
    for tool, docs in (("feroxbuster", ferox), ("katana", [crawl])):
        found = w.fixture(f"{tool}.json", "".join(json.dumps(d, separators=(",", ":")) + "\n" for d in docs))
        w.tool(tool, f'o=; while [ $# -gt 0 ]; do [ "$1" = -o ] && o=$2; shift; done; cp {found} "$o"\n')
    w.tool("naabu", f"cat {w.fixture('naabu.json', json.dumps(port, separators=(',', ':')) + chr(10))}\n")
    out = w.call("exec", command=f"feroxbuster -u http://{ROW} --json -o recon/ferox.json")
    assert receipt(last_line(out)) == ("feroxbuster-json", {"host": 1, "port": 1, "fact": 1}), out
    out = w.call("exec", command=f"katana -u http://{ROW} -jsonl -o recon/katana.jsonl")
    assert receipt(last_line(out)) == ("katana-jsonl", {"host": 1, "port": 1, "fact": 1}), out
    out = w.call("exec", command=f"naabu -host {ROW} -p 22 -json")
    assert receipt(last_line(out)) == ("naabu-json", {"host": 1, "port": 1}), out
    (host,) = RW.hosts(w.st.map)
    assert [f["method"] for f in host["facts"]] == ["feroxbuster", "katana"] and [p["port"] for p in host["ports"]] == [
        80, 22]
    assert "s3cr3tvalue" not in json.dumps(w.st.log.events())


def test_tls_and_ssh_scanner_output_is_recognised_by_its_first_bytes_and_recorded_at_a_jobs_end(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch)
    tlsx = {"timestamp": "2026-12-07T10:15:31Z", "host": ROW, "ip": ROW, "port": "443", "probe_status": True,
            "tls_version": "tls12", "subject_cn": "vpn.acme.test", "subject_an": ["vpn.acme.test", "mail.acme.test"],
            "issuer_cn": "R11", "self_signed": False}
    ssh = {"banner": {"raw": "SSH-2.0-OpenSSH_8.9p1", "software": "OpenSSH_8.9p1"}, "compression": ["none"],
           "cves": [], "kex": [{"algorithm": "dh-sha1", "notes": {"fail": ["broken SHA-1"]}}], "target": f"{ROW}:22"}
    testssl = ('[\n  {\n    "id"           : "TLS1",\n    "ip"           : "' + ROW + '/' + ROW + '",\n'
               '    "port"         : "443",\n    "severity"     : "LOW",\n    "finding"      : "offered"\n  }\n]\n')
    w.tool("tlsx", f"cat {w.fixture('tlsx.jsonl', json.dumps(tlsx) + chr(10))}\n")
    w.tool("ssh-audit", f"cat {w.fixture('ssh.json', json.dumps(ssh, sort_keys=True) + chr(10))}\n")
    found = w.fixture("testssl.json", testssl)
    w.tool("testssl", f'o=; while [ $# -gt 0 ]; do [ "$1" = --jsonfile ] && o=$2; shift; done; cp {found} "$o"\n')
    assert receipt(last_line(w.call("exec", command=f"tlsx -u {ROW}:443 -json"))) == ("tlsx-json", {"host": 1, "port": 1, "fact": 1, "asset": 2}), "tlsx"
    assert receipt(last_line(w.call("exec", command=f"ssh-audit -j {ROW}"))) == ("ssh-audit-json", {"host": 1, "port": 1, "fact": 1})
    assert receipt(last_line(w.call("exec", command=f"testssl --jsonfile recon/testssl.json {ROW}:443"))) == ("testssl-json", {"host": 1, "port": 1, "fact": 1})
    (host,) = RW.hosts(w.st.map)
    assert [(f["what"], f["method"]) for f in host["facts"]] == [
        ("tls:443", "tlsx"), ("ssh-audit:22", "ssh-audit"), ("testssl:443 TLS1", "testssl")]
    assert sorted(e["asset"] for e in w.st.inventory.entries()) == ["mail.acme.test", "vpn.acme.test"]


_TLSX_HEAD = ('{"timestamp":"2026-12-07T10:15:31.123456789Z","host":"www.acme.test","ip":"198.51.100.7","port":"443",'
              '"probe_status":true,"tls_version":"tls13","cipher":"TLS_AES_128_GCM_SHA256"')
_SSH_HEAD = '{"banner": {"comments": "Ubuntu", "protocol": "2.0", "raw": "SSH-2.0-OpenSSH_8.9p1", "software": "x"}, "compression": ["none"]'
_TESTSSL_HEAD = '[\n          {\n                    "id"           : "service",\n                    "ip"           : "a/b",\n'


@pytest.mark.parametrize(("head", "fmt"), [
    (_TLSX_HEAD, "tlsx-json"),
    (_TLSX_HEAD.replace('{"timestamp":"2026-12-07T10:15:31.123456789Z",', "{"), "tlsx-json"),
    (_SSH_HEAD, "ssh-audit-json"),
    (_SSH_HEAD.replace(", ", ",\n    "), "ssh-audit-json"),
    ((_TESTSSL_HEAD + '                    "port"         : "443",\n                    "severity"     : "INFO",\n'
      '                    "finding"      : "HTTP"\n          },'), "testssl-json"),
    (('{"timestamp":"2026-12-07T10:15:31Z","url":"https://a/","input":"a","status_code":200,"failed":false,'
      '"tls":{"host":"a","port":"443","probe_status":true}}'), "httpx-json"),
    ('{"ip":"10.0.0.5","port":22,"protocol":"tcp"}', "naabu-json"),
    ('[\n  {"id": "x"}\n]', None),
    ('{"banner": {"raw": "x"}}', None),
    ('{"host":"a","probe_status":true}', None)])
def test_a_tls_or_ssh_scanners_file_is_recognised_by_its_first_bytes_and_no_other_file_is_taken_for_one(head, fmt):
    assert sniff(head.encode()) == fmt


def test_a_certipy_file_under_recon_records_the_forests_ad_cs_served_by_the_dc_it_queried(tmp_path, monkeypatch):
    """CAs and templates are recorded with their escalation ids, never their text."""
    w = Worker(tmp_path, monkeypatch)
    doc = (Path(__file__).parent / "fixtures" / "ingest" / "certipy.json").read_text()
    found = w.fixture("certipy.json", doc)
    w.tool("certipy", f'o=; while [ $# -gt 0 ]; do [ "$1" = -output ] && o=$2; shift; done; cp {found} "${{o}}_Certipy.json"\n')
    out = w.call("exec", command=f"certipy find -u svc_backup -p x -dc-ip {ROW} -json -output recon/dc01")
    assert receipt(last_line(out)) == ("certipy-json", {"CA": 1, "template": 3}), out
    (d,) = w.st.state["directory"]
    assert (d["domain"], d["hosts"]) == ("acme.lab", [ROW])
    assert [(t["name"], t["vulnerabilities"]) for t in d["templates"]] == [
        ("User", []), ("WebLogin", ["ESC1", "ESC4"]), ("OldVPN", ["ESC2"])]
    assert "Summer2024!" not in json.dumps(w.st.log.events())


def test_a_host_the_command_only_mentions_serves_no_domain(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch, scope=("cidr 10.0.0.0/24",))
    ldapsearch(w)
    nmap(w, ROW)
    w.call("exec", command=f"nmap -sn --exclude 10.0.0.9 -oX recon/up.xml {ROW}; {LDAP}")
    (domain,) = w.st.state["directory"]
    assert domain["domain"] == DOMAIN and domain["hosts"] == [ROW]


def test_a_job_with_nothing_recognised_says_nothing_and_journals_nothing(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch)
    out = w.call("exec", command="echo hello > recon/notes.txt; echo hello")
    assert "ingested" not in out and w.journal() == [] and RW.hosts(w.st.map) == []


def test_a_malformed_file_journals_and_the_call_still_succeeds(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch)
    out = w.call("exec", command=f"printf '<nmaprun><host><address addr=\"{ROW}\"' > recon/broken.xml; echo written")
    assert out.startswith("[job ") and "written" in out, out
    assert last_line(out) == "ingested: nmap-xml recon/broken.xml not parsed", out
    assert RW.hosts(w.st.map) == []
    (entry,) = w.journal()
    assert "nmap-xml recon/broken.xml not parsed: not nmap XML" in entry


@pytest.mark.parametrize(("type_", "kept"), [("client", False), ("lab", True)])
def test_the_journal_of_an_auto_ingest_hides_a_secret_in_a_file_name_on_a_secret_gated_type_only(tmp_path, monkeypatch,
                                                                                                  type_, kept):
    """A file named for a hash, which the ingest cannot read, is journaled by that name as written on an ungated type
    and without it on a secret-gated one, the rest of the entry as it was."""
    w = Worker(tmp_path, monkeypatch, type_=type_, mode="supervised")
    secret = "5f4dcc3b5aa765d6" + "1d8327deb882cf99"
    out = w.call("exec", command=f"printf '<nmaprun><host><address addr=\"{ROW}\"' > recon/{secret}.xml; echo written")
    assert last_line(out).startswith("ingested: nmap-xml ") and last_line(out).endswith(" not parsed"), out
    (entry,) = w.journal()
    assert entry.startswith("auto-ingest of job ") and "nmap-xml " in entry and " not parsed: not nmap XML" in entry
    assert (secret in entry) is kept


LEFT_OUT = (f"dropped 1 refused domain ({DOMAIN}: no host of a scope entry served it: ingest_file host=<its controller>, or "
            f"the operator's `magi scope add in {DOMAIN} --kind ad_domain`")


@pytest.mark.parametrize("type_", ["lab", "client"])
@pytest.mark.parametrize("fmt", ["ldif", "bloodhound-zip"])
def test_a_domain_no_host_in_scope_served_is_named_with_what_to_do_in_the_call_and_the_journal(tmp_path, monkeypatch,
                                                                                             fmt, type_):
    """A command that names no host the scope reaches leaves its file served by none: the store's refusal of an LDIF
    and the selection's of a collection read the same, on a secret-gated engagement too, and the call answers."""
    w = Worker(tmp_path, monkeypatch, type_=type_, mode="supervised", scope=("host 10.0.0.9",))
    if fmt == "ldif":
        ldapsearch(w)
        out = w.call("exec", command="ldapsearch -LLL -x -b DC=acme,DC=lab > recon/dc01-ldap.ldif")
    else:
        w.tool("bloodhound-python", f"cp {bloodhound_zip(w.home / 'c.zip')} recon/c.zip\n")
        out = w.call("exec", command="bloodhound-python -c DCOnly --zip")
    assert last_line(out).endswith(f"; {LEFT_OUT})") and last_line(out).startswith(f"ingested: {fmt} "), out
    assert not w.st.state.get("directory")
    assert any(LEFT_OUT in t for t in w.journal())


def test_a_session_records_the_domain_its_row_served_when_a_rule_alone_puts_the_row_in_scope(tmp_path, monkeypatch):
    """No scope entry names the row: an operator rule lets the command reach it, and the domain is recorded with
    nothing brought into scope."""
    w = Worker(tmp_path, monkeypatch, scope=("host 10.0.0.9",))
    w.st.apply({"kind": "scope.rule", "host": ROW, "action": "allow"}, actor="operator")
    scope = w.st.state["scope"]
    ldapsearch(w)
    out = w.call("exec", command=LDAP)
    assert received(last_line(out), "ldif", DOMAIN, user=2), out
    (domain,) = w.st.state["directory"]
    assert (domain["domain"], domain["hosts"]) == (DOMAIN, [ROW]) and w.st.state["scope"] == scope


def test_a_collection_is_selected_while_another_session_writes_the_ledger(tmp_path, monkeypatch):
    """A record of another session lands between the start of the selection and its question of the domain, which only
    the session's own row, brought in by a rule, answers for."""
    w = Worker(tmp_path, monkeypatch, scope=("host 10.0.0.9",))
    w.st.apply({"kind": "scope.rule", "host": ROW, "action": "allow"}, actor="operator")
    (w.ws / "recon" / "c.zip").write_bytes(bloodhound_zip(w.home / "c.zip").read_bytes())
    read = BH._model

    def slow(artifact, wanted):
        w.st.apply({"kind": "journal", "category": "run", "text": "meanwhile"}, actor="coordinator")
        return read(artifact, wanted)
    monkeypatch.setattr(BH, "_model", slow)
    out = w.call("ingest_file", path="recon/c.zip", format="bloodhound-zip", host=ROW)
    assert received(out, artifact=1, user=1), out


def test_a_pentest_scoped_to_a_range_records_a_collection_its_controller_served_with_no_gate_and_no_scope_change(
        tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch, type_="client", mode="supervised", scope=("cidr 10.0.0.0/24",))
    scope = w.st.state["scope"]
    w.tool("nxc", f"cp {bloodhound_zip(w.home / 'c.zip')} recon/c.zip\n")
    out = w.call("exec", command="nxc ldap 10.0.0.7 -u svc_sql -p x --bloodhound -c DCOnly --dns-server 10.0.0.7")
    assert f"bloodhound-zip 1 artifact {DOMAIN} 1 user 1 group 1 membership" in last_line(out), out
    (domain,) = w.st.state["directory"]
    assert (domain["domain"], domain["hosts"]) == (DOMAIN, ["10.0.0.7"])
    assert w.st.state["scope"] == scope and not w.st.log.events(kinds=("gate.open",))


def test_a_directory_under_an_ad_domain_entry_is_recorded_at_once_whatever_host_served_it(tmp_path, monkeypatch):
    """An LDIF and a certipy JSON whose command names no host in scope: the domain's own entry admits both."""
    w = Worker(tmp_path, monkeypatch, scope=("host 10.0.0.9", f"ad_domain {DOMAIN}"))
    ldapsearch(w)
    out = w.call("exec", command="ldapsearch -LLL -x -b DC=acme,DC=lab > recon/dc01-ldap.ldif")
    assert received(last_line(out), "ldif", DOMAIN, user=2, group=1, computer=1), out
    found = w.fixture("adcs.json", (Path(__file__).parent / "fixtures" / "ingest" / "certipy.json").read_text())
    w.tool("certipy", f"cp {found} recon/adcs.json\n")
    out = w.call("exec", command="certipy find -json -output recon/adcs")
    assert received(last_line(out), "certipy-json", DOMAIN, CA=1), out
    (domain,) = w.st.state["directory"]
    assert (domain["domain"], domain["hosts"], len(domain["users"]), len(domain["cas"])) == (DOMAIN, [], 2, 1)


def test_the_auto_ingest_passes_as_a_domains_hosts_only_destinations_the_scope_check_passed(tmp_path, monkeypatch):
    """An enum4linux-ng file names its own target (10.129.231.15, no scope entry) as the host that served the domain:
    the domain is recorded served by the host the command contacted and the scope reaches, never by that one."""
    w = Worker(tmp_path, monkeypatch)
    e4l = w.fixture("e4l.json", (Path(__file__).parent / "fixtures" / "ingest" / "dc01-e4l.json").read_text())
    w.tool("enum4linux-ng", f'o=; while [ $# -gt 0 ]; do [ "$1" = -oJ ] && o=$2; shift; done; cp {e4l} "$o.json"\n')
    w.call("exec", command=f"enum4linux-ng -A -oJ recon/e4l {ROW}")
    (domain,) = w.st.state["directory"]
    assert (domain["domain"], domain["hosts"]) == (DOMAIN, [ROW])


def test_a_domain_served_only_by_an_operator_allowed_host_is_refused_by_the_ledger_and_journaled(tmp_path, monkeypatch):
    """The scope check passes the host on the operator's rule, but the ledger reads no operator rule, so the domain it
    served is refused."""
    w = Worker(tmp_path, monkeypatch)
    w.st.apply({"kind": "scope.rule", "host": "10.0.0.9", "action": "allow"}, actor="operator")
    ldapsearch(w)
    out = w.call("exec", command="ldapsearch -LLL -H ldap://10.0.0.9 -x -b DC=acme,DC=lab > recon/dc01-ldap.ldif")
    assert last_line(out) == f"ingested: ldif nothing recorded; {LEFT_OUT}; hosts given: 10.0.0.9)", out
    assert not w.st.state.get("directory")
    (entry,) = w.journal()
    assert f"{LEFT_OUT}; hosts given: 10.0.0.9)" in entry


def test_a_job_of_any_other_role_is_never_read(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch, "generator")
    ldapsearch(w)
    assert "ingested" not in w.call("exec", command=LDAP)
    jid = w.ctx.exec.job_start(LDAP, cwd=w.pod.workspace, worker_id=w.ctx.worker_id)
    assert w.ctx.exec.job_wait(jid, 30).note == ""
    assert not w.st.state.get("directory") and w.journal() == []


@needs("flock")
def test_a_job_a_take_over_hands_to_the_rows_next_session_is_read_by_it_and_no_longer_by_its_starter(tmp_path,
                                                                                                    monkeypatch):
    w = Worker(tmp_path, monkeypatch)
    ldapsearch(w)
    jid = w.call("job_start", command=f"for i in $(seq 300); do [ -e go ] && break; sleep 0.1; done; {LDAP}").strip()
    nxt = w.successor("w2")
    assert nxt.ctx.exec.take_over([w.ctx.worker_id], nxt.ctx.worker_id) == [(f"job {jid}", w.ctx.worker_id)]
    (w.ws / "go").touch()
    out = w.call("job_wait", job_id=jid, max_seconds=30)
    assert out.startswith(f"[job {jid} done exit=0]") and "ingested" not in out, out
    assert not w.st.state.get("directory") and w.journal() == []
    assert received(last_line(nxt.call("job_wait", job_id=jid, max_seconds=30)), "ldif", DOMAIN, user=2)
    assert [e["actor"] for e in w.st.log.events(kinds=("directory.upsert",))] == ["worker:w2"]


# ---------------------------------------------------------------- the explicit call
def test_ingest_file_takes_ldif_with_the_host_that_served_it_and_refuses_a_parse_it_cannot_record_whole(tmp_path,
                                                                                                       monkeypatch):
    w = Worker(tmp_path, monkeypatch)
    (w.ws / "recon" / "dc.ldif").write_text(LDIF)
    refused = w.call("ingest_file", path="recon/dc.ldif", format="ldif", host="10.0.0.9")    # not in scope
    assert refused.startswith("REFUSED: ") and DOMAIN in refused, refused
    assert not w.st.state.get("directory")
    out = w.call("ingest_file", path="recon/dc.ldif", format="ldif", host=ROW)
    assert counted(out.splitlines()[0]) == {"user": 2, "group": 1, "computer": 1, "membership": 1}, out
    assert w.st.state["directory"][0]["hosts"] == [ROW]


def test_ingest_file_records_of_a_domain_only_what_the_ledger_lacks(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch)
    (w.ws / "recon" / "dc.ldif").write_text(LDIF)
    w.call("ingest_file", path="recon/dc.ldif", format="ldif", host=ROW)
    first = w.st.log.events(kinds=("directory.upsert",))
    w.call("ingest_file", path="recon/dc.ldif", format="ldif", host=ROW)
    assert w.st.log.events(kinds=("directory.upsert",)) == first and len(first) == 1


def test_ingest_file_names_each_nxc_database_the_query_could_not_read(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch)
    (w.ws / "recon" / "nxc.json").write_text(json.dumps([
        {"workspace": "default", "protocol": "smb", "error": "file is not a database"},
        {"workspace": "default", "protocol": "ldap", "hosts": [{"id": 1, "ip": ROW, "hostname": "WEB01"}]}]))
    out = w.call("ingest_file", path="recon/nxc.json", format="nxc-db").splitlines()
    assert "nxc-db ~/.nxc/workspaces/default/smb.db not parsed: file is not a database" in out, out
    assert [h["host"] for h in RW.hosts(w.st.map)] == [ROW]


@pytest.mark.parametrize(("type_", "kept"), [("client", False), ("lab", True)])
def test_ingest_file_hides_a_secret_in_an_unread_nxc_databases_name_or_error_on_a_secret_gated_type_only(
        tmp_path, monkeypatch, type_, kept):
    """The hash in the error sits where the 300-character cut falls inside it."""
    w = Worker(tmp_path, monkeypatch, type_=type_, mode="supervised")
    secret = "5f4dcc3b5aa765d6" + "1d8327deb882cf99"
    (w.ws / "recon" / "nxc.json").write_text(json.dumps([
        {"workspace": secret, "protocol": "smb", "error": "e" * 290 + " " + secret}]))
    out = w.call("ingest_file", path="recon/nxc.json", format="nxc-db")
    assert "\nnxc-db ~/." in out and ".db not parsed: " + "e" * 290 + " " in out, out
    assert (f"/{secret}/smb.db" in out) is kept, out
    assert (secret[:9] in out.rsplit("e" * 290, 1)[1]) is kept, out


def test_the_error_of_an_unread_nxc_database_reaches_the_journal_on_one_line():
    """SQLite's error can quote a name out of the database: a line break in it is shown, never written."""
    from magi.ingest.nxc import unread
    [(_, why)] = unread(json.dumps([{"workspace": "default", "protocol": "smb",
                                      "error": "malformed database schema (a\njournal: forged) - x"}]))
    assert "\n" not in why and "a\\njournal: forged" in why
