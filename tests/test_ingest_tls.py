"""The TLS and SSH scanners' parsers (`magi.ingest`: tlsx JSON lines, ssh-audit JSON, testssl.sh flat JSON): each
yields one map host record per host and port with one fact in the spelling its readers take (`state/replies.py`), a
file not of its format is refused whole, and tlsx's certificate names reach the inventory, never the map. The lines
are shaped as tlsx 1.2 writes `-json`, ssh-audit 3 `-j` (keys sorted) and testssl.sh 3.2 `--jsonfile`."""
import json
import re

import pytest
from fixtures.autoingest import counted
from fixtures.engyaml import engagement_model
from fixtures.pod import MemoryPod
from fixtures.worker import helper_ctx, mcp_over, text_caller

from magi.exec.scope import ScopeCheck
from magi.ingest import ingest
from magi.state import rows as RW

PATH = "recon/tls.json"
ROW = "*.acme.test"


def _lines(*objs: dict) -> str:
    return "".join(json.dumps(o, separators=(",", ":")) + "\n" for o in objs)


def _tlsx(host: str, port: str = "443", ip: str = "198.51.100.7", **extra) -> dict:
    """One handshake as `tlsx -json` writes it, the leaf certificate's fields inline."""
    return {"timestamp": "2026-12-07T10:15:31.123456789Z", "host": host, "ip": ip, "port": port, "probe_status": True,
            "tls_version": "tls13", "cipher": "TLS_AES_128_GCM_SHA256", "not_before": "2026-10-01T00:00:00Z",
            "not_after": "2027-01-01T23:59:59Z", "subject_dn": f"CN={host}", "subject_cn": host,
            "subject_an": [host], "serial": "03ab", "issuer_dn": "CN=R11, O=Let's Encrypt, C=US", "issuer_cn": "R11",
            "issuer_org": ["Let's Encrypt"], "fingerprint_hash": {"md5": "d41d8cd9", "sha1": "da39a3ee"},
            "tls_connection": "ctls", "sni": host, **extra}


TLSX = _lines(
    _tlsx("www.acme.test", subject_an=["www.acme.test", "ACME.test.", "*.dev.acme.test", "10.0.0.5", "other.cust.test"]),
    _tlsx("www.acme.test", issuer_cn="Another CA", subject_cn="decoy"),
    _tlsx("10.0.0.9", "8443", ip="10.0.0.9", tls_version="tls12", subject_cn="localhost", subject_an=["localhost"],
          issuer_dn="CN=localhost", issuer_cn="", issuer_org=[], not_after="2020-01-01T00:00:00Z", self_signed=True,
          expired=True, mismatched=True),
    {"timestamp": "2026-12-07T10:15:32Z", "host": "down.acme.test", "ip": "198.51.100.9", "port": "443",
     "probe_status": False, "error": "dial tcp 198.51.100.9:443: i/o timeout"})


def test_a_tlsx_run_yields_one_fact_per_host_and_port_and_the_certificates_names_as_assets():
    """The first line of a host and port wins and a failed handshake is nothing; a certificate's hostnames become
    inventory assets, never map hosts, and its wildcards and addresses neither."""
    events = ingest(TLSX, "tlsx-json", source="w1")
    assert [(e["kind"], e.get("host") or e["asset"]) for e in events] == [
        ("map.upsert_host", "www.acme.test"), ("map.upsert_host", "10.0.0.9"), ("inventory.upsert", "www.acme.test"),
        ("inventory.upsert", "acme.test"), ("inventory.upsert", "other.cust.test"), ("inventory.upsert", "localhost")]
    www, ip, *assets = events
    assert www["ports"] == [{"port": 443, "proto": "tcp", "state": "open"}]
    assert www["facts"] == [("tls:443=issuer R11, subject-cn www.acme.test, san www.acme.test;ACME.test.;*.dev.acme.test;"
                             "10.0.0.5;other.cust.test, not-after 2027-01-01T23:59:59Z, version tls13|tlsx")]
    assert (www["source"], www["confidence"]) == ("w1", "high")
    assert ip["ports"] == [{"port": 8443, "proto": "tcp", "state": "open"}]
    assert ip["facts"] == [("tls:8443=issuer CN=localhost, subject-cn localhost, san localhost, not-after "
                            "2020-01-01T00:00:00Z, version tls12, self-signed, expired, mismatched|tlsx")]
    assert [(a["sources"], a["resolves_to"], a["confidence"]) for a in assets] == [(["tlsx"], [], "medium")] * 4


def test_a_certificates_names_are_capped_in_the_fact_and_in_the_inventory():
    sans = [f"h{n}.acme.test" for n in range(130)] + ["semi;colon.test"]
    www, *assets = ingest(_lines(_tlsx("www.acme.test", subject_an=sans)), "tlsx-json")
    (fact,) = www["facts"]
    assert (m := re.search(r"san ([^,]+)", fact)) is not None and len(m[1].split(";")) == 20
    assert [a["asset"] for a in assets] == [f"h{n}.acme.test" for n in range(100)]


def test_a_tlsx_port_written_as_an_integer_and_a_handshake_without_a_certificate_are_read():
    line = {"host": "10.0.0.7", "port": 993, "probe_status": True, "tls_version": "tls12"}
    (event,) = ingest(_lines(line), "tlsx-json")
    assert event["ports"] == [{"port": 993, "proto": "tcp", "state": "open"}] and event["facts"] == [
        "tls:993=version tls12|tlsx"]
    (bare,) = ingest(_lines({"host": "10.0.0.7", "port": "993", "probe_status": True}), "tlsx-json")
    assert bare["ports"] and bare["facts"] == []


def test_a_file_with_no_answered_handshake_is_no_observation():
    assert ingest(TLSX.splitlines()[-1], "tlsx-json") == [] and ingest("", "tlsx-json") == []


SSH = {"banner": {"comments": "Ubuntu-3ubuntu0.7", "protocol": "2.0", "raw": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.7",
                  "software": "OpenSSH_8.9p1"},
       "compression": ["none", "zlib@openssh.com"], "cves": [],
       "enc": [{"algorithm": "chacha20-poly1305@openssh.com", "notes": {"info": ["available since OpenSSH 6.5"]}}],
       "fingerprints": [{"hash": "mHoRf3V/hprQ", "hash_alg": "SHA256", "hostkey": "ssh-ed25519"}],
       "kex": [{"algorithm": "curve25519-sha256", "notes": {"info": ["available since OpenSSH 7.4"]}},
               {"algorithm": "diffie-hellman-group14-sha1", "notes": {
                   "fail": ["using broken SHA-1 hash algorithm"], "warn": ["2048-bit modulus is weak"],
                   "info": ["available since OpenSSH 3.9"]}},
               {"algorithm": "ecdh-sha2-nistp256", "notes": {"fail": ["using suspected backdoored curves"]}}],
       "key": [{"algorithm": "ssh-rsa", "keysize": 3072, "notes": {"fail": ["using broken SHA-1 hash algorithm"]}},
               {"algorithm": "ssh-ed25519", "notes": {"info": ["available since OpenSSH 6.5"]}}],
       "mac": [{"algorithm": "umac-64-etm@openssh.com", "notes": {"warn": ["using small 64-bit tag size"]}}],
       "recommendations": {"critical": {"del": {"kex": [{"name": "ecdh-sha2-nistp256", "notes": ""}]}}},
       "target": "198.51.100.7:22"}
SSH_OLD = {"banner": {"comments": None, "protocol": "2.0", "raw": "SSH-2.0-dropbear_2019.78",
                      "software": "dropbear_2019.78"}, "compression": ["none"],
           "cves": [{"cvssv2": 7.5, "description": "x", "name": "CVE-2020-36254"},
                    {"cvssv2": 5.0, "description": "y", "name": "CVE-2019-12953"}], "target": "10.0.0.5:2222"}
SSH_CLIENT = {"banner": {"comments": None, "protocol": "2.0", "raw": "SSH-2.0-OpenSSH_9.6", "software": "OpenSSH_9.6"},
              "client_ip": "10.0.0.8", "kex": [], "key": [], "enc": [], "mac": []}


def _ssh(*docs: dict, indent: int | None = None) -> str:
    return "".join(json.dumps(d, sort_keys=True, indent=indent) + "\n" for d in docs)


@pytest.mark.parametrize("indent", [None, 4])
def test_ssh_audit_json_of_one_or_several_targets_yields_the_banner_the_weak_algorithms_and_the_cves(indent):
    """The fact counts the algorithms with a fail and a warn note, not info notes; a client audit is no observation,
    and a target audited twice is one fact."""
    events = ingest(_ssh(SSH, SSH_OLD, SSH_CLIENT, SSH, indent=indent), "ssh-audit-json", source="w1")
    assert [e["host"] for e in events] == ["198.51.100.7", "10.0.0.5"]
    assert events[0]["ports"] == [{"port": 22, "proto": "tcp", "state": "open", "service": "ssh", "product": "OpenSSH",
                                   "version": "8.9p1"}]
    assert events[0]["facts"] == [
        "ssh-audit:22=banner SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.7, fail 3, warn 2|ssh-audit"]
    assert events[1]["ports"] == [{"port": 2222, "proto": "tcp", "state": "open", "service": "ssh",
                                   "product": "dropbear", "version": "2019.78"}]
    assert events[1]["facts"] == [("ssh-audit:2222=banner SSH-2.0-dropbear_2019.78, cve CVE-2020-36254;CVE-2019-12953"
                                   "|ssh-audit")]
    assert {(e["source"], e["confidence"]) for e in events} == {("w1", "high")}


def test_an_ssh_audit_target_may_be_a_name_or_an_ipv6_address_and_a_software_without_a_version_is_a_product():
    named = {**SSH, "banner": {**SSH["banner"], "software": "ROSSSH"}, "target": "Jump.Acme.test:2200"}
    v6 = {**SSH_OLD, "target": "2001:db8::22:22"}
    events = ingest(_ssh(named, v6), "ssh-audit-json")
    assert [e["host"] for e in events] == ["jump.acme.test", "2001:db8::22"]
    assert events[0]["ports"][0] | {"port": 2200} == {"port": 2200, "proto": "tcp", "state": "open", "service": "ssh",
                                                      "product": "ROSSSH"}
    assert events[1]["ports"][0]["port"] == 22


@pytest.mark.parametrize(("text", "said"), [
    (_ssh(SSH)[:60], "not ssh-audit JSON:"),
    ("[1]\n", "not ssh-audit JSON: a document is one JSON object"),
    (_ssh({**SSH, "target": "198.51.100.7"}), "target '198.51.100.7' is not host:port"),
    (_ssh({**SSH, "target": "198.51.100.7:70000"}), "is not host:port"),
    (_ssh({**SSH, "target": "bad host!:22"}), "is neither an IP address nor a hostname"),
    (_ssh({**SSH, "target": 22}), "document 1: target is not a string"),
    (_ssh({**SSH, "kex": ["curve25519"]}), "kex is not a list of objects"),
    (_ssh({**SSH, "kex": [{"algorithm": "x", "notes": {"fail": "bad"}}]}), "fail is not a list"),
    (_ssh({"target": "10.0.0.5:22"}), "banner missing"),
    (_ssh({**SSH, "cves": [{"description": "no name"}]}), "name missing")])
def test_an_ssh_audit_file_that_is_not_of_its_format_is_refused_whole(text, said):
    with pytest.raises(ValueError, match=re.escape(said)):
        ingest(text, "ssh-audit-json")


def test_an_empty_ssh_audit_file_is_no_observation():
    assert ingest("\n", "ssh-audit-json") == []


def _finding(check: str, severity: str, finding: str, ip: str = "www.acme.test/198.51.100.7", port: str | int = "443",
             **extra) -> dict:
    return {"id": check, "ip": ip, "port": port, "severity": severity, "finding": finding, **extra}


def _flat(*entries: dict) -> str:
    """The array as testssl.sh writes it: one key per line, the values aligned."""
    body = ",\n".join("          {\n" + ",\n".join(f'                    "{k}"{" " * (14 - len(k))}: {json.dumps(v)}'
                                                    for k, v in e.items()) + "\n          }" for e in entries)
    return f"[\n{body}\n]\n"


TESTSSL = _flat(
    _finding("service", "INFO", "HTTP"),
    _finding("SSLv3", "OK", "not offered"),
    _finding("TLS1", "LOW", "offered"),
    _finding("cert_chain_of_trust", "HIGH", "self signed certificate"),
    _finding("BEAST", "LOW", "TLS1: ECDHE-RSA-AES128-SHA | AES128-SHA " + "x" * 300, cve="CVE-2011-3389",
             cwe="CWE-20"),
    _finding("heartbleed", "CRITICAL", "VULNERABLE -- but also depends on exploitability", ip="10.0.0.9/10.0.0.9",
             port="8443"),
    _finding("scanProblem", "FATAL", "connect problem", ip="10.0.0.12/10.0.0.12", port="25"),
    _finding("service", "INFO", "SMTP", ip="10.0.0.20/10.0.0.20", port="25"))


def test_a_testssl_run_yields_a_fact_per_finding_from_low_up_and_nothing_of_the_rest():
    events = ingest(TESTSSL, "testssl-json", source="w1")
    assert [e["host"] for e in events] == ["www.acme.test", "10.0.0.9"]
    www, ip = events
    assert www["ports"] == [{"port": 443, "proto": "tcp", "state": "open"}]
    assert www["facts"][:2] == ["testssl:443 TLS1=low offered|testssl",
                                "testssl:443 cert_chain_of_trust=high self signed certificate|testssl"]
    beast = www["facts"][2]
    assert beast.startswith("testssl:443 BEAST=low TLS1: ECDHE-RSA-AES128-SHA %7C AES128-SHA xxx")
    assert beast.endswith("|testssl") and len(beast) == len("testssl:443 BEAST=low ") + 200 + len("|testssl") + 2
    assert len(www["facts"]) == 3
    assert ip["facts"] == ["testssl:8443 heartbleed=critical VULNERABLE -- but also depends on exploitability|testssl"]
    assert "CVE-2011-3389" not in json.dumps(events)
    assert (www["source"], www["confidence"]) == ("w1", "medium")


def test_a_testssl_file_with_nothing_from_low_up_is_no_observation():
    assert ingest(_flat(_finding("service", "INFO", "HTTP")), "testssl-json") == [] and ingest("[]", "testssl-json") == []


def test_a_testssl_host_is_the_name_testssl_was_given_else_the_address_and_a_port_may_be_an_integer():
    events = ingest(_flat(_finding("TLS1", "low", "offered", ip="/10.0.0.30", port=8443),
                          _finding("TLS1", "low", "offered", ip="Mail.Acme.test/198.51.100.30")), "testssl-json")
    assert [(e["host"], e["ports"][0]["port"]) for e in events] == [("10.0.0.30", 8443), ("mail.acme.test", 443)]


@pytest.mark.parametrize(("text", "said"), [
    (TESTSSL[:90], "not testssl JSON:"),
    ('{"scanResult": []}', "the file is one array of objects"),
    ("[1, 2]", "the file is one array of objects"),
    (_flat({"id": "TLS1", "ip": "a/10.0.0.1", "port": "443", "finding": "offered"}), "entry 1: severity missing"),
    (_flat(_finding("TLS1", "LOW", "offered", port="https")), "entry 1: port is not a port number"),
    (_flat(_finding("TLS1", "LOW", "offered", port="70000")), "entry 1: port is not a port number"),
    (_flat(_finding("TLS1", "LOW", "offered", ip="bad host!/10.0.0.1")), "is neither an IP address nor a hostname"),
    (_flat({"id": "TLS1", "ip": "a/10.0.0.1", "port": "443", "severity": "LOW"}), "finding missing"),
    (_flat(_finding("", "LOW", "offered")), "id is empty"),
    (_flat(_finding("TLS1", "OK", "x"), {"id": "x", "severity": 3}), "entry 2: severity is not a string")])
def test_a_testssl_file_that_is_not_of_its_format_is_refused_whole(text, said):
    with pytest.raises(ValueError, match=re.escape(said)):
        ingest(text, "testssl-json")


def test_a_testssl_id_never_splits_into_another_what_or_value():
    (event,) = ingest(_flat(_finding("a b=c|d", "HIGH", "x=y | z")), "testssl-json")
    assert event["facts"] == ["testssl:443 a%20b%3Dc%7Cd=high x=y %7C z|testssl"]


def _scout(tmp_path):
    """A scout session on the row `*.acme.test` of a client engagement."""
    ctx = helper_ctx(tmp_path, "scout", ROW, type_="client", mode="supervised")
    eng = engagement_model("client", "c", scope={"in": [{"kind": "domain", "value": ROW}]})
    ctx.scope = ScopeCheck.from_engagement(eng, rules=ctx.store)
    return ctx


def test_an_ingested_tlsx_file_records_the_certificates_names_as_unknown_assets_and_leaves_them_off_the_map(tmp_path):
    ctx = _scout(tmp_path)
    st = ctx.store
    coverage = json.dumps(st.state["coverage"])
    out = text_caller(mcp_over(ctx, MemoryPod({PATH: TLSX})))("ingest_file", path=PATH, format="tlsx-json")
    assert counted(out.splitlines()[0]) == {"port": 2, "fact": 2, "asset": 4}, out
    assert {h["host"] for h in RW.hosts(st.map)} == {"www.acme.test", "10.0.0.9"}
    found = {e["asset"]: e for e in st.inventory.entries()}
    assert sorted(found) == ["acme.test", "localhost", "other.cust.test", "www.acme.test"]
    assert {(tuple(e["sources"]), e["cls"], e["scope_item"]) for e in found.values()} == {(("tlsx",), "unknown", ROW)}
    assert json.dumps(st.state["coverage"]) == coverage
