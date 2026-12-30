"""What the scans recorded, told from what a session did (`state/scanned.py`)."""
import json

import pytest
from fixtures.autoingest import LDIF, ROW, Worker, nmap_xml
from fixtures.engyaml import engagement_model
from fixtures.profiles import sides
from fixtures.projections import holds
from fixtures.scope import scope_check
from fixtures.scope_verdicts import CFG

from magi.engagement.render import inventory as INV
from magi.exec.pipelines import load_pipelines, resolve_seed, run_input
from magi.exec.scope import ScopeCheck
from magi.state import rows as RW
from magi.state import scanned as SC
from magi.state import triggers as TG

HIT = {"what": f"nuclei:exposed-panel http://{ROW}", "value": "severity high", "method": "nuclei"}
ANSWER = {"what": f"http://{ROW}", "value": "status 200, tech Jenkins", "method": "httpx"}


def _known(w: Worker) -> tuple:
    """What the scans say, what the pipelines that read them alone are given of ROW and the domains ROW controls."""
    check, st, inputs = scope_check(f"host {ROW}", "domain *.acme.test"), w.st, []
    for name, on in (("ext-detect", ROW), ("int-default-login", ROW), ("ext-archive-check", "*.acme.test")):
        p, seed = load_pipelines()[name], resolve_seed(check, on)
        inputs.append(run_input(st, check, p, seed, on).items)
    mp = st.map
    return SC.facts(mp), SC.ports(mp), SC.addresses(mp), inputs, \
        TG.controlled(st.state, {ROW}, SC.hosts(mp, RW.hosts(mp)))


def _run(w: Worker, command: str, out: str) -> str:
    """`command` as the job of a run of `int-ports` that writes under `out`, waited to its end."""
    jid = w.call("job_start", command=command).strip()
    w.st.apply({"kind": "pipeline.run", "scope_item": w.row, "pipeline": "int-ports", "seed": w.row, "status": "started",
                "job": jid, "path": f"{w.ws}/recon/{out}"})
    return w.call("job_wait", job_id=jid)


@pytest.mark.security
def test_a_sessions_record_is_no_scans_and_a_pipelines_ended_job_is_whoever_said_the_same_first(tmp_path, monkeypatch):
    """What a session records moves no scan reading, even if the pipeline's job later finds the same;
    a file the job left outside its run's directory does not count."""
    w = Worker(tmp_path, monkeypatch, role="scout")
    before = _known(w)
    w.call("record_map", hosts=[{"host": ROW, "ports": ["22/tcp:ssh:OpenSSH", "88/tcp:kerberos-sec", "389/tcp:ldap"], "facts": [
        HIT, ANSWER, "domain=acme.lab"]}])
    w.call("record_map", hosts=[{"host": "docs.acme.test", "facts": [
        {"what": "https://docs.acme.test/.env", "value": "archived secret", "method": "archive"}]}])
    w.call("record_inventory", entries=[{"asset": "www.acme.test", "resolves_to": [ROW]}])
    assert [len(h["facts"]) for h in RW.hosts(w.st.map)] == [3, 1] and _known(w) == before == ({}, {}, {}, [(), (), ()], [])
    naabu = w.fixture("naabu.json", f'{{"ip": "{ROW}", "port": 22, "protocol": "tcp"}}\n')
    xml, web = w.fixture("nmap.xml", nmap_xml(ROW)), w.fixture(
        "httpx.json", f'{{"url": "http://{ROW}", "input": "{ROW}", "status_code": 200, "failed": false, "tech": ["Jenkins"]}}\n')
    own = w.fixture("own.xml", nmap_xml(ROW).replace('"80"', '"8443"'))
    said = _run(w, f"mkdir -p recon/r1; cp {naabu} recon/r1/a.json; sleep 1.1; cp {xml} recon/r1/b.xml; "
                   f"cp {web} recon/r1/c.json; cp {own} recon/own.xml", "r1")
    assert "ingested:" in said
    facts, ports, _, inputs, _ = _known(w)
    assert [(f["run"], f["what"], f["value"]) for f in facts[ROW]] == [("int-ports", f"http://{ROW}", ANSWER["value"])]
    assert {p["port"]: p["product"] for p in ports[ROW]} == {22: "OpenSSH", 80: ""}
    assert {p["port"] for p in RW.hosts(w.st.map)[0]["ports"]} == {22, 80, 88, 389, 8443}
    assert inputs == [(f"{ROW}:22", f"http://{ROW}"), (), ()]
    w.call("record_map", hosts=[{"host": ROW, "facts": [
        {"what": f"default-login {ROW}:22", "value": "none tried, product openssh, to-try openssh", "method": "nuclei"}]}])
    assert _known(w)[3] == inputs
    ships = w.fixture("logins.json", f'{{"default-logins":["openssh"], "to-try": ["openssh"], "endpoint": "{ROW}:22"}}\n')
    _run(w, f"mkdir -p recon/r2; cp {ships} recon/r2/default-logins.json", "r2")
    assert _known(w)[3][1] == (f"{ROW}:22",)
    holds(w.st)
    assert w.st.verify()


GIVEN, FOUND = "sso.acme.test", "login.acme.test"       # the host nuclei is given, and another the scope holds
TENANT = "11111111-2222-3333-4444-555555555555"
# template, its file, its tags and where it matched: at the host given, at another the scope holds, at two it does not
MATCHES = {
    "git-config": ("http/exposures/configs", "config,git,exposure,vuln", f"https://{GIVEN}/.git/config"),
    "authentik-panel": ("http/exposed-panels", "authentik,sso,mfa,panel,detect,discovery", f"https://{FOUND}:8443/if/flow/"),
    "azure-domain-tenant": ("http/exposures/configs", "azure,microsoft,cloud,exposure,entra,tenant,appproxy",
                            "https://login.microsoftonline.com:443/acme.test/v2.0/.well-known/openid-configuration"),
    "slack-bot-token": ("http/exposures/tokens/slack", "exposure,token,slack,vuln", "https://slack.com:443/api/auth.test")}


def _matched(template: str) -> str:
    """The line nuclei 3.11.1 writes of a match of `template` scanning GIVEN:
    `host` and `url` name the target, `matched-at` and `ip` the address asked."""
    directory, tags, at = MATCHES[template]
    return json.dumps({
        "template": f"{directory}/{template}.yaml", "template-id": template,
        "template-path": f"/root/nuclei-templates/{directory}/{template}.yaml",
        "info": {"name": template, "author": ["x"], "tags": tags.split(","), "severity": "info"}, "type": "http",
        "host": GIVEN, "port": "443", "scheme": "https", "url": f"https://{GIVEN}", "matched-at": at,
        "extracted-results": [TENANT], "ip": "198.51.100.7", "timestamp": "2026-12-27T12:15:46.488325655Z",
        "matcher-status": True}, separators=(",", ":")) + "\n"


@pytest.mark.security
@pytest.mark.parametrize(("way", "found"), [
    ("a run", FOUND), ("a scout's job", FOUND), ("a handler's job", GIVEN), ("a handler's ingest_file", FOUND)])
def test_a_match_at_another_host_is_that_hosts_where_the_scope_holds_it_and_else_the_given_hosts(
        tmp_path, monkeypatch, way, found):
    """No match is lost and no host outside the scope reaches the map, inventory or list;
    the given host takes no port of another's."""
    w = Worker(tmp_path, monkeypatch, "handler" if "handler" in way else "scout", scope=("domain *.acme.test",), row=GIVEN)
    lines = w.fixture("nuclei.jsonl", "".join(map(_matched, MATCHES)))
    w.tool("nuclei", f"cat {lines}\n")
    if way == "a run":
        said = _run(w, f"mkdir -p recon/r1; cp {lines} recon/r1/nuclei.jsonl", "r1")
    elif way.endswith("job"):
        said = w.call("exec", command=f"nuclei -u https://{GIVEN} -jsonl")
    else:
        (w.ws / "recon" / "n.jsonl").write_text(lines.read_text())
        said = w.call("ingest_file", path="recon/n.jsonl", format="nuclei-jsonl")
    assert "4 fact" in said and "dropped" not in said, said
    at = {t: found if t == "authentik-panel" else GIVEN for t in MATCHES}
    hosts = {h["host"]: h for h in RW.hosts(w.st.map)}
    assert {h: [f["what"] for f in row["facts"]] for h, row in hosts.items()} == {
        h: [f"nuclei:{t} {MATCHES[t][2]}" for t in MATCHES if at[t] == h] for h in dict.fromkeys(at.values())}
    assert all(f["value"].split(", class ")[1].startswith(MATCHES[f["what"].split()[0][7:]][0])
               for row in hosts.values() for f in row["facts"])
    assert {h: [p["port"] for p in row["ports"]] for h, row in hosts.items()} == {
        GIVEN: [443], **({FOUND: [8443]} if found == FOUND else {})}
    assert not w.st.inventory.seen() and TENANT not in json.dumps(w.st.log.events())
    if way == "a run":
        assert {h.host: [s.id for s in h.signals] for h in w.st.ranking().hosts} == {
            GIVEN: ["exposed-file", "secret"], FOUND: ["panel"]}
        w.st.apply({"kind": "inventory.upsert", "asset": GIVEN, "run": "ext-resolve"})
        text = INV.document(w.st).text  # type: ignore[union-attr]
        assert "login.microsoftonline.com" in text.partition("## Hosts\n")[2]
        assert "login.microsoftonline.com" not in text.partition("## Hosts\n")[0]
    holds(w.st)
    assert w.st.verify()


@pytest.mark.security
def test_a_host_a_session_reaches_for_its_tools_alone_is_none_of_the_scopes_at_a_record(tmp_path, monkeypatch):
    """A command reaches egress-profile and `pod.extra_allow` hosts,
    but only a host the operator allowed or a scope entry covers is recorded or shown."""
    reached, held = ("github.com", "mirror.tools.test", "203.0.113.9"), ("found.partner.test", FOUND)
    w = Worker(tmp_path, monkeypatch, "scout", scope=("domain *.acme.test", "domain *.acme.lab"), row=GIVEN)
    w.st.apply({"kind": "scope.rule", "host": held[0], "action": "allow"}, actor="operator")
    w.ctx.scope = ScopeCheck.from_engagement(
        engagement_model("lab", "e", scope={"in": [{"kind": "domain", "value": "*.acme.test"}]},
                         pod={"extra_allow": [*reached[1:]]}), *sides("lab"), CFG["pods"], rules=w.st)
    assert w.ctx.scope is not None and all(w.ctx.scope.verdict(f"curl https://{h}/") is None for h in (*reached, *held))
    match = json.loads(_matched("git-config"))
    for name, lines in (("n.jsonl", [json.dumps({**match, "matched-at": f"https://{h}/.git/config"}, separators=(",", ":"))
                                     for h in (*reached, *held)]),
                        ("u.txt", [f"https://{h}/backup.sql" for h in (*reached, *held)]), ("d.ldif", [LDIF])):
        (w.ws / "recon" / name).write_text("\n".join(lines) + "\n")

    w.call("ingest_file", path="recon/n.jsonl", format="nuclei-jsonl")
    hosts = {h["host"]: h for h in RW.hosts(w.st.map)}
    assert {h: [p["port"] for p in row["ports"]] for h, row in hosts.items()} == {GIVEN: [], **{h: [443] for h in held}}
    assert [f["what"] for f in hosts[GIVEN]["facts"]] == [f"nuclei:git-config https://{h}/.git/config" for h in reached]

    assert "left out 3 out-of-scope host" in w.call("ingest_file", path="recon/u.txt", format="url-list")
    assert {h["host"] for h in RW.hosts(w.st.map)} == {GIVEN, *held}
    assert {e["asset"] for e in w.st.log.events(kinds=("inventory.upsert",))} == set(held)
    shown = w.call("artifact_query", kind="url-list")
    assert "3 entries on hosts outside the scope withheld" in shown and not any(h in shown for h in reached)

    for h in (*reached, *held):
        w.call("ingest_file", path="recon/d.ldif", format="ldif", host=h)
    assert sorted(w.st.state["directory"][0]["hosts"]) == sorted(held)
    holds(w.st)
    assert w.st.verify()


def test_a_runs_newer_record_of_a_name_stands_in_place_of_its_older_and_beside_another_runs(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch)
    secret = lambda *values: [{"what": "leaked secret", "value": v, "method": "jsluice"} for v in values]
    for run, ports, facts, to in (("ext-js", ["80/tcp:http:nginx:1"], secret("a", "b"), ["10.0.0.1"]),
                                  ("ext-web", ["80/tcp"], secret("z"), ["10.0.0.2"]),
                                  ("ext-js", ["80/tcp:http:apache"], secret("b", "c"), ["10.0.0.3", "cdn.acme.test"])):
        w.st.apply({"kind": "map.upsert_host", "host": ROW, "ports": ports, "facts": facts, "run": run})
        w.st.apply({"kind": "inventory.upsert", "asset": "www.acme.test", "resolves_to": to, "run": run})
    mp = w.st.map
    assert [(f["run"], f["value"]) for f in SC.facts(mp, [ROW])[ROW]] == [("ext-web", "z"), ("ext-js", "b"), ("ext-js", "c")]
    (port,) = SC.ports(mp, [ROW])[ROW]
    assert (port["product"], port["version"]) == ("apache", "") and SC.ports(mp, ["10.9.9.9"]) == {}
    assert SC.addresses(mp) == {"www.acme.test": ["10.0.0.2", "10.0.0.3"]}
    holds(w.st)
