"""ingest_file over the web and port scanners' JSON lines (`magi.ingest`: httpx, nuclei, feroxbuster, katana, naabu),
through the worker MCP into a real ledger: per host one map record of the ports its probes, matches or responses were
on and one fact per endpoint (per template and endpoint for nuclei, at low confidence); a probe that failed, a match
that did not match or a wildcard response records nothing; what a target answered (a nuclei extraction, request,
response or curl command, katana's bodies and raw exchanges, feroxbuster's run configuration, httpx's resolved
addresses) never reaches the ledger; a template named for a CVE is recorded as a nuclei fact, never read as a CVE fact;
a file that is not of its format refused whole. The lines are shaped as httpx v1.9, nuclei v3, feroxbuster 2.13,
katana 1.6 and naabu 2.6 wrote them in the Exegol image, their fields in their order."""
import json
import re

import pytest
from fixtures.autoingest import ROW, Worker, counted, last_line, receipt
from fixtures.pod import MemoryPod
from fixtures.scope import scope_check
from fixtures.worker import mcp_over, text_caller, worker_ctx

from magi.ingest import ingest
from magi.state import families
from magi.state import rows as RW

PATH = "recon/h1-scan.jsonl"
_SECRET = "API_KEY=abcd1234secret"
_COOKIE = "session=7d1e0c5a"


def _calls(ctx, text: str):
    return text_caller(mcp_over(ctx, MemoryPod({PATH: text})))


def _lines(*objs: dict) -> str:
    return "".join(json.dumps(o, separators=(",", ":")) + "\n" for o in objs)


def _probe(url: str, status: int = 200, length: int = 71, *, title: str = "Test | Page", tech=("Python:3.11.15",),
           ip: str = "10.0.0.9", **extra) -> dict:
    """One answered probe as `httpx -json -td -title -sc -cl -ct -server -ip -cname` writes it."""
    host = url.split("//", 1)[1].split("/", 1)[0].rsplit(":", 1)[0]
    return {"timestamp": "2026-11-17T10:05:31.45850892Z", "port": "8080", "url": url, "input": f"{host}:8080",
            "title": title, "scheme": url.split(":", 1)[0], "webserver": "SimpleHTTP/0.6 Python/3.11.15",
            "content_type": "text/html", "method": "GET", "host": host, "host_ip": ip, "path": "/",
            "time": "9.56ms", "a": [ip], "tech": list(tech), "words": 3, "lines": 1, "status_code": status,
            "content_length": length, "failed": False, "knowledgebase": {"pHash": 0}, **extra}


_FAILED = {"timestamp": "2026-11-17T10:05:31.91Z", "url": "http://h1:9", "input": "http://h1:9",
           "error": "9 chain=\"connection refused\"", "words": 0, "lines": 0, "status_code": 0, "content_length": 0,
           "failed": True}


def test_an_httpx_run_maps_each_answered_probe_as_one_fact_of_its_endpoint_and_nothing_of_a_failed_one(tmp_path):
    """One record per host, the same reply twice one fact; no resolved address becomes a host, and no input, final
    URL's host or URL userinfo reaches the ledger as one."""
    ctx = worker_ctx(tmp_path, "handler")
    call = _calls(ctx, _lines(
        _probe("http://h1:8080"), _probe("http://h1:8080"), _FAILED,
        _probe("https://admin:Winter2026!@h1/login", 302, 0, title="", tech=(), location="https://sso.corp.test/x",
               final_url="https://sso.corp.test/x"),
        _probe("http://dev.box.htb:8080/", tech=("Nginx:1.24", "PHP"), ip="10.0.0.7")))
    seq = ctx.store.state["last_seq"]
    assert counted(call("ingest_file", path=PATH, format="httpx-json").splitlines()[0]) == {"port": 3, "fact": 3}
    assert [(e["kind"], e["host"]) for e in ctx.store.log.events(after_seq=seq)] == [
        ("map.upsert_host", "h1"), ("map.upsert_host", "dev.box.htb")]
    hosts = {h["host"]: h for h in RW.hosts(ctx.store.map)}
    assert [(p["port"], p["service"]) for p in hosts["h1"]["ports"]] == [(8080, "http"), (443, "https")]
    assert [(f["what"], f["value"], f["method"], f["confidence"]) for f in hosts["h1"]["facts"]] == [
        ("http://h1:8080", ("status 200, length 71, words 3, lines 1, content-type text/html, title Test %7C Page, "
                            "server SimpleHTTP/0.6 Python/3.11.15, tech Python:3.11.15"), "httpx", "medium"),
        ("https://h1/login", ("status 302, length 0, words 3, lines 1, content-type text/html, server SimpleHTTP/0.6 "
                              "Python/3.11.15, redirect https://sso.corp.test/x, final-url https://sso.corp.test/x"),
         "httpx", "medium")]
    assert [f["value"].rsplit(", ", 1)[1] for f in hosts["dev.box.htb"]["facts"]] == ["tech Nginx:1.24;PHP"]
    assert set(hosts) == {"h1", "dev.box.htb"}                  # no 10.0.0.9, 10.0.0.7 or sso.corp.test
    assert "Winter2026!" not in json.dumps(ctx.store.log.events())


def test_an_httpx_run_with_favicon_tls_and_cdn_probes_adds_their_parts_to_the_endpoints_fact(tmp_path):
    """SANs are twenty at most; `cloud` stands in for `cdn` where the provider is no CDN and no WAF, and an issuer
    falls back to its DN."""
    tls = {"host": "h1", "port": "443", "probe_status": True, "tls_version": "tls13", "subject_cn": "h1",
           "subject_an": ["h1", "www.h1", "a;b.h1", *(f"n{i}.h1" for i in range(30))], "issuer_dn": "CN=R11,O=LE",
           "issuer_cn": "R11", "not_after": "2027-01-01T23:59:59Z"}
    ctx = worker_ctx(tmp_path, "handler")
    call = _calls(ctx, _lines(
        _probe("https://h1/", favicon="-1234567890", tls=tls, cdn=True, cdn_name="cloudflare", cdn_type="waf"),
        _probe("https://h1:8443/", favicon=99, tls={**tls, "issuer_cn": "", "subject_an": []}),
        _probe("http://h1:8080"), _probe("http://h1:8081", cdn=False, cdn_name="azure", cdn_type="cloud")))
    call("ingest_file", path=PATH, format="httpx-json")
    values = {f["what"]: f["value"] for h in RW.hosts(ctx.store.map) for f in h["facts"]}
    assert values["http://h1:8081"].endswith("tech Python:3.11.15, cloud azure")
    sans = ";".join(["h1", "www.h1", "a%3Bb.h1", *(f"n{i}.h1" for i in range(17))])
    assert values["https://h1/"].endswith(
        f"tech Python:3.11.15, favicon -1234567890, cert-issuer R11, cert-san {sans}, cdn cloudflare")
    assert values["https://h1:8443/"].endswith("tech Python:3.11.15, favicon 99, cert-issuer CN=R11,O=LE")
    assert values["http://h1:8080"].endswith("tech Python:3.11.15")
    assert "2027-01-01" not in json.dumps(values) and "waf" not in json.dumps(values)


@pytest.mark.parametrize(("extra", "said"), [
    ({"favicon": "abc"}, "probe 1: favicon is not an integer hash"),
    ({"favicon": 1.5}, "probe 1: favicon is not an integer hash"),
    ({"tls": "yes"}, "probe 1: tls is not an object"),
    ({"tls": {"subject_an": "h1"}}, "probe 1: tls: subject_an is not a list"),
    ({"cdn_name": 7}, "probe 1: cdn_name is not a string")])
def test_an_httpx_probe_with_a_malformed_favicon_tls_or_cdn_field_refuses_the_whole_file(extra, said):
    with pytest.raises(ValueError, match=re.escape(said)):
        ingest(_lines(_probe("http://h1:8080", **extra)), "httpx-json")


def _match(template: str, at: str, /, *, matcher: str | None = None, kind: str = "http", severity: str = "info",
           name: str = "Wappalyzer Technology Detection", classification: dict | None = None,
           tags: tuple[str, ...] | None = ("tech",), **extra) -> dict:
    """One match as `nuclei -jsonl -o` writes it, with the request, response and curl command `-omit-raw` drops."""
    info = {"name": name, "author": ["magi"], "tags": tags, "severity": severity, "metadata": {"max-request": 1}}
    if classification is not None:
        info["classification"] = classification
    r = {"template": f"http/{template}.yaml", "template-id": template, "template-path": f"/root/t/{template}.yaml",
         "info": info, "type": kind, "host": "h1", "port": "8080", "scheme": "http", "url": "http://h1:8080",
         "matched-at": at, "request": f"GET / HTTP/1.1\r\nHost: h1\r\nCookie: {_COOKIE}\r\n\r\n",
         "response": f"HTTP/1.0 200 OK\r\n\r\n{_SECRET}", "ip": "10.0.0.9", "timestamp": "2026-11-17T10:06:08Z",
         "curl-command": f"curl -X 'GET' -H 'Cookie: {_COOKIE}' 'http://h1:8080'", "matcher-status": True, **extra}
    if matcher is not None:
        r["matcher-name"] = matcher
    return r


_CVE = {**_match("CVE-2099-0001", "http://h1:8080/.env", severity="critical", name="Fake | exposure",
                 classification={"cve-id": ["cve-2099-0001"], "cwe-id": ["cwe-200"], "cvss-score": 9.8},
                 template="http/cves/2099/CVE-2099-0001.yaml", tags=("cve", "cve2099")),
        "extractor-name": "key", "extracted-results": [_SECRET], "matched-line": [_SECRET]}
_TCP = {**_match("net-banner", "h1:22", kind="tcp", severity="low", name="SSH banner", url="h1:22", port="22",
                 template="../../workspace/net-banner.yaml"),
        "extracted-results": ["SSH-2.0-OpenSSH_9.6"]}
_SSL = {k: v for k, v in _match("ssl-dns-names", "h1:8443", kind="ssl", name="SSL DNS Names", port="8443",
                                       template="ssl/ssl-dns-names.yaml", tags=None).items()
        if k not in ("url", "scheme")}
_DNS = {k: v for k, v in _match("dns-txt", "corp.test", kind="dns", host="corp.test").items()
        if k not in ("url", "scheme", "port")}
_QUESTION = {**_DNS, "template-id": "dmarc-detect", "matched-at": "_dmarc.corp.test"}
_ELSEWHERE = (_match("own-address", "https://api.provider.example:443/v1"),
              _match("own-port", "mail.provider.example:465", kind="tcp", url="h1:22", port="22"))
_NOT_MATCHED = {**_match("CVE-2099-0002", "http://h1:8080/x"), "matcher-status": False}
_FILE = {**_match("aws-keys", "/workspace/loot/a.txt", kind="file"), "host": "/workspace/loot/a.txt"}


def test_a_nuclei_run_records_one_low_confidence_fact_per_template_and_endpoint_and_never_what_the_target_answered(
        tmp_path):
    """With no scope check, a match at another host than the one given is the given host's, with no port. A CVE
    template's match stays a nuclei fact, never a CVE fact."""
    ctx = worker_ctx(tmp_path, "handler")
    call = _calls(ctx, _lines(
        _match("tech-detect", "http://h1:8080", matcher="python"),
        _match("tech-detect", "http://h1:8080", matcher="nginx"),
        _CVE, _TCP, _SSL, _DNS, _QUESTION, *_ELSEWHERE, _NOT_MATCHED, _FILE))
    reply = call("ingest_file", path=PATH, format="nuclei-jsonl")
    assert counted(reply.splitlines()[0]) == {"port": 3, "fact": 8}, reply
    hosts = {h["host"]: h for h in RW.hosts(ctx.store.map)}
    assert [(p["port"], p["service"]) for p in hosts["h1"]["ports"]] == [(8080, "http"), (22, None), (8443, None)]
    assert [(f["what"], f["value"], f["method"], f["confidence"]) for f in hosts["h1"]["facts"]] == [
        ("nuclei:tech-detect http://h1:8080",
         "severity info, name Wappalyzer Technology Detection, matchers nginx;python, class http, tags tech",
         "nuclei", "low"),
        ("nuclei:CVE-2099-0001 http://h1:8080/.env",
         "severity critical, name Fake %7C exposure, cve CVE-2099-0001, cwe CWE-200, class http/cves/2099, tags cve;cve2099",
         "nuclei", "low"),
        ("nuclei:net-banner h1:22", "severity low, name SSH banner, tags tech", "nuclei", "low"),
        ("nuclei:ssl-dns-names h1:8443", "severity info, name SSL DNS Names, class ssl", "nuclei", "low"),
        *((f"nuclei:{r['template-id']} {r['matched-at']}",
           "severity info, name Wappalyzer Technology Detection, class http, tags tech", "nuclei", "low") for r in _ELSEWHERE)]
    assert hosts["corp.test"]["ports"] == [] and [f["what"] for f in hosts["corp.test"]["facts"]] == [
        "nuclei:dns-txt corp.test", "nuclei:dmarc-detect _dmarc.corp.test"]
    assert set(hosts) == {"h1", "corp.test"}                    # no 10.0.0.9 from `ip`
    ledger = json.dumps(ctx.store.log.events())
    assert "abcd1234secret" not in ledger and _COOKIE not in ledger and "OpenSSH_9.6" not in ledger
    assert "CVE-2099-0002" not in ledger and "aws-keys" not in ledger


def test_matches_led_to_one_host_of_the_scope_are_one_record_of_it_and_a_long_name_or_another_protocol_hides_none(tmp_path):
    """The hosts here are led to one page, over a web socket, and to an outside name longer than a fact keeps of an
    address."""
    ctx = worker_ctx(tmp_path, "handler")
    ctx.scope = scope_check("domain *.acme.test")
    outside = ".".join(["a" * 60] * 4) + ".example"
    given = lambda host: {"host": host, "port": "443", "scheme": "https", "url": f"https://{host}"}
    reply = _calls(ctx, _lines(
        _match("sso", "https://login.acme.test/in", matcher="one", **given("a.acme.test")),
        _match("sso", "https://login.acme.test/in", matcher="two", **given("b.acme.test")),
        _match("own", "https://login.acme.test/", **given("login.acme.test")),
        _match("socket", "wss://ws.acme.test/chat", kind="websocket", **given("a.acme.test")),
        _match("led", f"https://{outside}/", **given("a.acme.test"))))("ingest_file", path=PATH, format="nuclei-jsonl")
    assert "5 fact(s)" in reply, reply
    hosts = {h["host"]: h for h in RW.hosts(ctx.store.map)}
    assert {h: ([p["port"] for p in row["ports"]], [f["what"].split()[0] for f in row["facts"]]) for h, row in hosts.items()} == {
        "a.acme.test": ([], ["nuclei:led"]), "ws.acme.test": ([443], ["nuclei:socket"]),
        "login.acme.test": ([443], ["nuclei:own", "nuclei:sso", "nuclei:sso"])}
    assert [w for f in hosts["login.acme.test"]["facts"] for w in ("one", "two") if f"matchers {w}" in f["value"]] == ["one", "two"]


# a template as nuclei-templates v10.5.4 ships it: its file, its tags, and the family of a match
_TEMPLATES = {
    "http/cves/2021/CVE-2021-43798.yaml": ("cve2021,cve,packetstorm,grafana,lfi,vkev,kev,vuln", "known-vulnerability"),
    "http/default-logins/grafana/grafana-default-login.yaml": ("grafana,default-login,vuln", "default-login"),
    "http/exposures/tokens/slack/slack-bot-token.yaml": ("exposure,token,slack,vuln", "leaked-secret"),
    "http/exposed-panels/c2/mythic-c2.yaml": ("c2,ir,osint,mythic,panel,vuln", "malware-server"),
    "http/technologies/eol/nginx-eol.yaml": ("tech,nginx,eol,discovery", "end-of-life"),
    "http/misconfiguration/installer/drupal-install.yaml": ("misconfig,drupal,install,exposure,vuln", "installer"),
    "http/takeovers/github-takeover.yaml": ("takeover,github,vuln", "dangling-name"),
    "http/miscellaneous/microsoft-azure-error.yaml": ("error,azure,microsoft,misc,takeover,miscellaneous,vuln", "dangling-name"),
    "dns/detect-dangling-cname.yaml": ("dns,takeover,discovery", "dangling-name"),
    "dns/servfail-refused-hosts.yaml": ("dns,takeover,discovery", "unanswered-name"),
    "http/miscellaneous/dir-listing.yaml": ("miscellaneous,misc,generic,vuln", "listing"),
    "http/misconfiguration/tomcat-stacktraces.yaml": ("misconfig,tech,tomcat,apache,vuln", "error-text"),
    "http/misconfiguration/php-errors.yaml": ("debug,php,misconfig,vuln", "error-text"),
    "http/misconfiguration/node-exporter-metrics.yaml": ("node,exposure,debug,misconfig,vuln", "metrics"),
    "http/exposures/configs/phpinfo-files.yaml": ("config,exposure,phpinfo,vuln", "debug"),
    "ssl/self-signed-ssl.yaml": ("ssl,tls,self-signed,vuln", "weak-tls"),
    "http/misconfiguration/http-missing-security-headers.yaml": ("misconfig,headers,generic,vuln", "missing-headers"),
    "http/misconfiguration/x-backend-server-header-detect.yaml": ("misconfig,exposure,headers,vuln", "misconfiguration"),
    "http/misconfiguration/weak-csp-detect.yaml": ("misconfig,csp,headers,vuln", "missing-headers"),
    "http/vulnerabilities/generic/generic-env.yaml": ("config,exposure,env,vuln", "known-flaw"),
    "http/exposures/configs/git-config.yaml": ("config,git,exposure,vuln", "exposed-file"),
    # the rest of content/pipelines/exposed-files.tsv, as v10.5.5 ships them
    "http/exposures/files/svn-wc-db.yaml": ("msf,exposure,svn,config,files,vuln", "exposed-file"),
    "http/exposures/configs/exposed-svn.yaml": ("config,exposure,svn,vuln", "exposed-file"),
    "http/exposures/configs/exposed-hg.yaml": ("config,exposure,vuln", "exposed-file"),
    "http/exposures/configs/git-credentials-disclosure.yaml": ("exposure,config,vuln", "exposed-file"),
    "http/exposures/files/npmrc-authtoken.yaml": ("npm,exposure,vuln", "exposed-file"),
    "http/exposures/configs/htpasswd-detection.yaml": ("config,exposure,discovery", "exposed-file"),
    "http/exposures/files/appsettings-file-disclosure.yaml": ("exposure,files,vuln", "exposed-file"),
    "http/exposures/files/ds-store-file.yaml": ("exposure,files,ds_store,config,vuln", "exposed-file"),
    "http/misconfiguration/apache/apache-server-status.yaml": ("misconfig,exposure,apache,debug,vuln", "debug"),
    "http/exposures/exposed-files.yaml": ("exposure,files", "exposed-file"),
    "http/exposures/configs/azure-domain-tenant.yaml": ("azure,microsoft,cloud,exposure,entra,tenant,appproxy", "tenant"),
    "http/misconfiguration/gitea-public-signup.yaml": ("misconfig,gitea,vuln", "misconfiguration"),
    "http/misconfiguration/nomad-jobs.yaml": ("nomad,devops,hashicorp,panel,misconfig,vuln", "misconfiguration"),
    "http/exposures/configs/keycloak-openid-config.yaml": ("keycloak,config,exposure,vuln", "panel"),
    "http/exposed-panels/grafana-detect.yaml": ("panel,grafana,detect,discovery", "panel"),
    "ssl/tls-version.yaml": ("ssl,tls,discovery", "certificate"),
    "http/technologies/tech-detect.yaml": ("tech,discovery", "technology"),
    "http/miscellaneous/exposed-file-upload-form.yaml": ("miscellaneous,exposure,upload,form,misc,generic,vuln", None),
    # a published vulnerability that TLS bears, and a template of the operator's own
    "ssl/CVE-2099-0003.yaml": ("cve,cve2099,ssl,tls,self-signed", "known-vulnerability"),
    "../../workspace/own-check.yaml": ("own", None)}


@pytest.mark.parametrize("severity", ["info", "critical"])
def test_a_detection_is_recorded_with_the_tools_class_and_read_as_its_family_whatever_its_severity(
        tmp_path, monkeypatch, severity):
    """Through a job's auto-ingest: the record holds the template's directory and tags and never a family; the family is
    read from them, None for one nobody classed."""
    w = Worker(tmp_path, monkeypatch)
    lines = _lines(*(_match(file.rsplit("/", 1)[1].removesuffix(".yaml"), f"http://{ROW}/", severity=severity,
                            template=file, tags=tuple(tags.split(",")), host=ROW, url=f"http://{ROW}/", port="80")
                     for file, (tags, _) in _TEMPLATES.items()))
    w.tool("nuclei", f"cat {w.fixture('nuclei.jsonl', lines)}\n")
    out = w.call("exec", command=f"nuclei -u http://{ROW}/ -jsonl")
    assert receipt(last_line(out)) == ("nuclei-jsonl", {"host": 1, "port": 1, "fact": len(_TEMPLATES)}), out
    facts = {f["what"].removeprefix("nuclei:").split(" ")[0]: f for f in RW.hosts(w.st.map)[0]["facts"]}
    for file, (tags, family) in _TEMPLATES.items():
        directory, _, name = file.rpartition("/")
        fact = facts[name.removesuffix(".yaml")]
        own = "" if directory.startswith("..") else f", class {directory}"
        assert fact["value"].endswith(f"{own}, tags {tags.replace(',', ';')}") and ("class " in fact["value"]) == bool(own)
        assert getattr(families.of(fact), "id", None) == family, file


@pytest.mark.parametrize(("what", "value", "family"), [
    ("tls:443", "issuer R11, subject-cn expired.acme.test, version tls13", "certificate"),
    ("tls:443", "issuer R11, subject-cn h1, version tls12, self-signed, expired", "weak-tls"),
    ("tls:443", "issuer R11, subject-cn h1, version tls10", "weak-tls"),
    ("testssl:443 BEAST", "low TLS1: AES128-SHA", "weak-tls"),
    ("testssl:443 HSTS", "low not offered", "missing-headers"),
    ("testssl:443 heartbleed", "critical VULNERABLE", "known-vulnerability"),
    ("ssh-audit:22", "banner SSH-2.0-OpenSSH_7.4, fail 3, warn 2", "weak-ssh"),
    ("ssh-audit:22", "banner SSH-2.0-OpenSSH_9.6, fail 0, warn 2", "technology"),
    ("leaked secret", "unverified AWS (high): recon/x/scripts/h1/1.js", "leaked-secret"),
    ("tenant:microsoft", "id not told, sign-in managed", "tenant"),
    ("tenant:microsoft", "none", "no-tenant"),
    ("https://h1/a.sql", "archived sensitive-extension, api-surface", "archived-exposure"),
    ("https://h1/a.js", "archived js-file", "archived-address"),
    ("https://h1/", "status 200, title a=archived sensitive-extension", None),
    ("archived urls", "9 in the artifact, 2 kept, 7 not kept", None)])
def test_a_parsers_own_record_is_read_as_its_family_from_the_ledger(tmp_path, what, value, family):
    ctx = worker_ctx(tmp_path, "handler")
    ctx.store.apply({"kind": "map.upsert_host", "host": "h1", "facts": [{"what": what, "value": value, "method": "m"}]})
    fact = RW.hosts(ctx.store.map)[0]["facts"][0]
    assert getattr(families.of(fact), "id", None) == family, fact


def test_a_nuclei_json_export_is_read_as_its_lines_are():
    """`-je` writes the matches as one array: the same records as the lines `-jsonl` writes."""
    results = [_match("tech-detect", "http://h1:8080", matcher="python"), _CVE, _TCP]
    assert ingest(json.dumps(results), "nuclei-jsonl") == ingest(_lines(*results), "nuclei-jsonl") != []


_FEROX_CONFIG = {"type": "configuration", "wordlist": "/opt/lists/common.txt", "config": "", "proxy": "",
                 "replay_proxy": "", "server_certs": [], "client_cert": "", "client_key": "",
                 "target_url": "http://h1:8080/", "headers": {"Cookie": _COOKIE}, "status_codes": [200, 301]}


def _ferox(url: str, status: int = 200, length: int = 50, *, wildcard: bool = False,
           headers: dict[str, str] | None = None) -> dict:
    """One `response` line as `feroxbuster --json -o` writes it, `headers` beside the server's own."""
    return {"type": "response", "url": url, "original_url": "http://h1:8080/", "path": url.split(":8080", 1)[-1],
            "wildcard": wildcard, "status": status, "method": "GET", "content_length": length, "line_count": 1,
            "word_count": 3, "headers": {"server": "SimpleHTTP/0.6 Python/3.11.15", "content-length": str(length),
                                         "date": "Tue, 17 Nov 2026 10:37:15 GMT", **(headers or {})},
            "extension": "", "truncated": False, "timestamp": 1794911835.3477032}


_FEROX_STATS = {"type": "statistics", "timeouts": 0, "requests": 16, "errors": 0, "targets": ["http://h1:8080/"]}


def test_a_feroxbuster_run_records_each_response_it_found_and_never_its_configuration(tmp_path):
    """A fact takes content type and redirect from the response's headers in any case; wildcard, configuration and
    statistics lines record nothing."""
    ctx = worker_ctx(tmp_path, "handler")
    call = _calls(ctx, _lines(_FEROX_CONFIG, _ferox("http://h1:8080/admin", 301, 0, headers={"location": "/admin/"}),
                              _ferox("http://h1:8080/index.html", headers={"Content-Type": "text/html"}),
                              _ferox("http://h1:8080/x9z", wildcard=True), _FEROX_STATS))
    assert counted(call("ingest_file", path=PATH, format="feroxbuster-json").splitlines()[0]) == {"port": 1, "fact": 2}
    (h1,) = RW.hosts(ctx.store.map)
    assert [(p["port"], p["service"]) for p in h1["ports"]] == [(8080, "http")]
    assert [(f["what"], f["value"], f["method"], f["confidence"]) for f in h1["facts"]] == [
        ("http://h1:8080/admin", "status 301, length 0, words 3, lines 1, redirect /admin/", "feroxbuster", "medium"),
        ("http://h1:8080/index.html", "status 200, length 50, words 3, lines 1, content-type text/html", "feroxbuster",
         "medium")]
    assert _COOKIE not in json.dumps(ctx.store.log.events())


def _crawled(url: str, status: int | None = 200, *, source: str = "http://h1:8080", ctype: str = "text/html") -> dict:
    """One line as `katana -jsonl -o` writes it, with its raw request and response and the body; `status` None: a URL
    katana found and did not fetch."""
    request = {"method": "GET", "endpoint": url, "tag": "a", "attribute": "href", "source": source,
               "raw": f"GET / HTTP/1.1\r\nHost: h1:8080\r\nCookie: {_COOKIE}\r\n\r\n"}
    line: dict = {"timestamp": "2026-11-17T10:37:17.302617712Z", "request": request}
    if status is not None:
        line["response"] = {"status_code": status, "headers": {"Content-Type": ctype, "Server": "SimpleHTTP/0.6"},
                            "body": f"<html>{_SECRET}</html>", "content_length": 335,
                            "raw": f"HTTP/1.0 {status} OK\r\n\r\n<html>{_SECRET}</html>"}
    return line


def test_a_katana_crawl_records_each_url_with_its_reply_and_never_a_body_or_raw_exchange(tmp_path):
    """A URL katana did not request is `not fetched`, and it maps its host without a port."""
    ctx = worker_ctx(tmp_path, "handler")
    call = _calls(ctx, _lines(_crawled("http://h1:8080"), _crawled("http://h1:8080/api/v1?id=1", 404),
                              _crawled("https://cdn.corp.test/app.js", None)))
    assert counted(call("ingest_file", path=PATH, format="katana-jsonl").splitlines()[0]) == {"port": 1, "fact": 3}
    hosts = {h["host"]: h for h in RW.hosts(ctx.store.map)}
    assert [(f["what"], f["value"], f["method"]) for f in hosts["h1"]["facts"]] == [
        ("http://h1:8080", "status 200, length 335, content-type text/html", "katana"),
        ("http://h1:8080/api/v1?id%3D1", "status 404, length 335, content-type text/html", "katana")]
    assert [(f["what"], f["value"]) for f in hosts["cdn.corp.test"]["facts"]] == [
        ("https://cdn.corp.test/app.js", "not fetched")]
    assert hosts["cdn.corp.test"]["ports"] == []
    ledger = json.dumps(ctx.store.log.events())
    assert "abcd1234secret" not in ledger and _COOKIE not in ledger and "<html>" not in ledger


def test_a_naabu_run_records_each_open_port_on_its_address_with_the_name_it_was_scanned_by(tmp_path):
    """Ports are at high confidence with no service; an address given in the name's place is no host name."""
    ctx = worker_ctx(tmp_path, "handler")
    call = _calls(ctx, _lines(
        {"host": "h1.corp.test", "ip": "10.0.0.9", "timestamp": "2026-11-17T10:37:40Z", "port": 22, "protocol": "tcp",
         "tls": False},
        {"ip": "10.0.0.9", "timestamp": "2026-11-17T10:37:40Z", "port": 443, "protocol": "tcp", "tls": True},
        {"host": "10.0.0.7", "ip": "10.0.0.7", "timestamp": "2026-11-17T10:37:41Z", "port": 161, "protocol": "udp",
         "tls": False}))
    assert counted(call("ingest_file", path=PATH, format="naabu-json").splitlines()[0]) == {"port": 3, "fact": 0}
    hosts = {h["host"]: h for h in RW.hosts(ctx.store.map)}
    assert hosts["10.0.0.9"]["hostnames"] == ["h1.corp.test"] and hosts["10.0.0.7"]["hostnames"] == []
    assert [(p["port"], p["proto"], p["state"], p["service"], p["confidence"]) for p in hosts["10.0.0.9"]["ports"]] == [
        (22, "tcp", "open", None, "high"), (443, "tcp", "open", None, "high")]
    assert [(p["port"], p["proto"]) for p in hosts["10.0.0.7"]["ports"]] == [(161, "udp")]


_NAABU = {"ip": "10.0.0.9", "timestamp": "2026-11-17T10:37:40Z", "port": 22, "protocol": "tcp", "tls": False}


def test_an_ipv4_mapped_address_a_scanner_reports_is_the_map_host_of_its_ipv4_address(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    _calls(ctx, _lines({**_NAABU, "ip": "::ffff:10.0.0.9"}, {**_NAABU, "port": 443}))(
        "ingest_file", path=PATH, format="naabu-json")
    _calls(ctx, _lines(_probe("http://[::ffff:10.0.0.9]:8080")))("ingest_file", path=PATH, format="httpx-json")
    assert [h["host"] for h in RW.hosts(ctx.store.map)] == ["10.0.0.9"]


_GOOD = {"httpx-json": _lines(_probe("http://h1:8080")), "nuclei-jsonl": _lines(_TCP),
         "feroxbuster-json": _lines(_FEROX_CONFIG, _ferox("http://h1:8080/admin")),
         "katana-jsonl": _lines(_crawled("http://h1:8080")), "naabu-json": _lines(_NAABU)}


@pytest.mark.parametrize(("fmt", "text", "why"), [
    pytest.param("httpx-json", '{"url":"http://h1/x","stat', "not httpx JSON: line 2", id="httpx-cut-line"),
    pytest.param("httpx-json", _lines(_probe("ftp://h1/")), "is not an http(s) URL with a host", id="httpx-ftp"),
    pytest.param("httpx-json", _lines({k: v for k, v in _probe("http://h1/").items() if k != "status_code"}),
                 "status_code missing", id="httpx-no-status"),
    pytest.param("httpx-json", _lines({**_probe("http://h1/"), "failed": "no"}), "failed is not a boolean",
                 id="httpx-failed-text"),
    pytest.param("httpx-json", _lines({**_probe("http://h1/"), "tech": "nginx"}), "tech is not a list",
                 id="httpx-tech-text"),
    pytest.param("nuclei-jsonl", '{"template-id": "x"', "not nuclei JSON: line 2", id="nuclei-cut-line"),
    pytest.param("nuclei-jsonl", _lines({k: v for k, v in _TCP.items() if k != "template-id"}), "template-id missing",
                 id="nuclei-no-template"),
    pytest.param("nuclei-jsonl", _lines({k: v for k, v in _DNS.items() if k not in ("host", "matched-at")}),
                 "no host", id="nuclei-no-host"),
    pytest.param("nuclei-jsonl", _lines({**_TCP, "port": "ssh"}), "port 'ssh' is no port", id="nuclei-port-text"),
    pytest.param("nuclei-jsonl", _lines({**_TCP, "matcher-status": "false"}), "matcher-status is not a boolean",
                 id="nuclei-status-text"),
    pytest.param("nuclei-jsonl", _lines({**_CVE, "info": {**_CVE["info"], "classification": {"cve-id": 2099}}}),
                 "a classification id is not a string", id="nuclei-cve-number"),
    pytest.param("feroxbuster-json", _lines({**_ferox("http://h1/"), "status": "200"}), "status is not an integer",
                 id="ferox-status-text"),
    pytest.param("feroxbuster-json", _lines({"url": "http://h1/"}), "type missing", id="ferox-no-type"),
    pytest.param("feroxbuster-json", _lines({**_ferox("http://h1/"), "wildcard": "no"}), "wildcard is not a boolean",
                 id="ferox-wildcard-text"),
    pytest.param("katana-jsonl", _lines({"timestamp": "x"}), "request missing", id="katana-no-request"),
    pytest.param("katana-jsonl", _lines(_crawled("javascript:void(0)")), "is not an http(s) URL with a host",
                 id="katana-js-url"),
    pytest.param("naabu-json", _lines({**_NAABU, "ip": "h1"}), "ip 'h1' is no address", id="naabu-name-ip"),
    pytest.param("naabu-json", _lines({**_NAABU, "port": 70000}), "port 70000 is out of range", id="naabu-port"),
    pytest.param("naabu-json", _lines({**_NAABU, "protocol": "sctp"}), "neither tcp nor udp", id="naabu-proto"),
])
def test_a_file_that_is_not_of_its_format_is_refused_whole_before_anything_is_recorded(tmp_path, fmt, text, why):
    """A good line before the bad one records nothing either."""
    ctx = worker_ctx(tmp_path, "handler")
    good = _GOOD[fmt]
    seq = ctx.store.state["last_seq"]
    reply = _calls(ctx, good + text)("ingest_file", path=PATH, format=fmt)
    assert reply.startswith("REFUSED: ") and why in reply, reply
    assert ctx.store.state["last_seq"] == seq and RW.hosts(ctx.store.map) == []


def test_two_urls_that_part_past_the_cut_stay_two_facts_and_no_target_records_its_user_part(tmp_path):
    """A cut URL ends with a mark of its own; a target with a scheme of nuclei's own drops the user part as a web URL
    does."""
    ctx = worker_ctx(tmp_path, "handler")
    long = "http://10.0.0.5/" + "a/" * 150
    text = _lines(*({"url": long + end, "status_code": 200} for end in ("one", "two")))
    assert _calls(ctx, text)("ingest_file", path=PATH, format="httpx-json").startswith("ingested")
    [host] = RW.hosts(ctx.store.map)
    assert len({f["what"] for f in host["facts"]}) == 2 and all(f["what"].startswith(long[:200]) for f in host["facts"])
    text = _lines({"template-id": "ftp-anonymous", "type": "tcp", "matcher-status": True, "host": "10.0.0.5:21",
                   "matched-at": "ftp://noah:Winter2026@10.0.0.5:21", "info": {}})
    assert _calls(ctx, text)("ingest_file", path=PATH, format="nuclei-jsonl").startswith("ingested")
    assert "nuclei:ftp-anonymous ftp://10.0.0.5:21" in {f["what"] for f in RW.hosts(ctx.store.map)[0]["facts"]}


def test_a_list_of_texts_in_one_fact_value_keeps_each_item_one_item_whatever_it_holds():
    """`web.list_text`: a `;` inside an item is `%3B`, and each item is cut at `TEXT_CAP` characters before it is
    encoded."""
    from magi.ingest import web as W
    made = W.list_text(["a;b", "plain", "c;;d;", "x" * (W.TEXT_CAP + 50) + ";", "é|=\n"])
    items = made.split(";")
    assert len(items) == 5 and items[0] == "a%3Bb" and items[2] == "c%3B%3Bd%3B" and items[4] == "%C3%A9%7C=%0A"
    assert items[3] == "x" * W.TEXT_CAP and W.list_text([]) == ""


# ------------------------------------------------------------------------------------------------------- nmap

def _scan(*ports: str, hosted: str = "", guess: str = "") -> list[dict]:
    """The records of an `-oX` file on 10.0.0.5: the lines of its open `ports`, its host scripts and its OS guess."""
    return ingest(f"""<nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports>{''.join(ports)}</ports>
<hostscript>{hosted}</hostscript><os>{guess}</os></host></nmaprun>""", "nmap-xml")


def _port(n: int, service: str = "", scripts: str = "", *, proto: str = "tcp", state: str = "open") -> str:
    return (f'<port protocol="{proto}" portid="{n}"><state state="{state}" reason="x" reason_ttl="64"/>'
            f"<service {service}/>{scripts}</port>")


SSH = 'name="ssh" product="OpenSSH" version="8.2p1 Ubuntu 4ubuntu0.5" extrainfo="Ubuntu Linux; protocol 2.0" ostype="Linux"'
NTLM = '<script id="rdp-ntlm-info" output=""><elem key="Target_Name">CORP</elem><elem key="Product_Version">{}</elem></script>'
SMB = '<script id="smb-os-discovery" output=""><elem key="os">{}</elem><elem key="lanmanager">{}</elem></script>'
GUESS = '<osmatch name="Linux 5.0 - 6.2" accuracy="97"/><osmatch name="Linux 2.6.32" accuracy="93"/>'


@pytest.mark.parametrize(("ports", "more", "system", "build"), [
    ([_port(80, 'name="http" product="Apache httpd" extrainfo="(Debian)"'), _port(22, SSH)], {}, "Ubuntu", None),
    ([_port(80, 'name="http" product="Apache httpd" version="2.4.41" extrainfo="(Ubuntu)"')], {"guess": GUESS}, "Ubuntu", None),
    ([_port(21, 'name="ftp" ostype="Unix"'), _port(135, 'name="msrpc" ostype="Windows"')], {}, "Windows", None),
    ([_port(21, 'name="ftp" ostype="Unix"')], {"guess": GUESS}, None, None),
    ([_port(80, 'name="http"')], {}, None, None),
    ([_port(22, SSH), _port(3389, 'name="ms-wbt-server"', NTLM.format("10.0.17763"))], {}, "Windows", "17763"),
    ([_port(3389, 'name="ms-wbt-server"', NTLM.format("10.0.17763")), _port(3390, 'name="ms-wbt-server"', NTLM.format(""))], {},
     "Windows", "17763"),                                                      # two ports, each with a script of one id
    ([_port(445, 'name="microsoft-ds"')], {"hosted": SMB.format("Windows Server 2008 R2 Standard 7601 Service Pack 1", "x 6.1")},
     "Windows Server 2008 R2 Standard 7601 Service Pack 1", "7601"),
    ([_port(445, 'name="netbios-ssn" product="Samba smbd" ostype="Linux"')], {"hosted": SMB.format("Windows 6.1", "Samba 4.7.6-Ubuntu")},
     "Linux", None)])
def test_the_system_is_what_a_service_says_of_it_and_nmaps_guess_is_told_apart(ports, more, system, build):
    """A build a service tells has no update revision, so it is told by a name of its own, which closes no `os-build` step."""
    [seen] = _scan(*ports, **more)
    assert seen.get("os") == system and seen.get("guessed") == ({"os": "Linux 5.0 - 6.2"} if more.get("guess") else None)
    assert [f for f in seen.get("facts", ()) if "build" in f] == ([f"windows-build={build}|nmap"] if build else [])


def test_the_scripts_of_a_port_the_gateways_proxy_answers_tell_no_system():
    web = _port(80, 'name="http"', NTLM.format("10.0.17763").replace("rdp", "http"))
    scan = f"""<nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports>{web}</ports></host></nmaprun>"""
    [seen], [direct] = ingest(scan, "nmap-xml", proxied=["10.0.0.5"]), ingest(scan, "nmap-xml")
    assert direct.get("os") == "Windows" and "os" not in seen and "windows-build" not in str(seen["facts"])


def test_the_certificate_and_the_redirect_the_default_scripts_read_are_facts_of_the_host():
    named = """<script id="ssl-cert" output=""><table key="subject"><elem key="commonName">box.htb</elem></table>
<table key="issuer"><elem key="commonName">Box | CA</elem></table><table key="extensions"><table><elem key="name">X509v3 Key Usage</elem>
<elem key="value">DNS:no.htb</elem></table><table><elem key="name">X509v3 Subject Alternative Name</elem>
<elem key="value">DNS:box.htb, DNS:*.dev.box.htb, IP Address:10.1.1.1</elem></table></table>
<table key="validity"><elem key="notAfter">2027-01-26T22:06:16</elem></table></script>"""
    bare = """<script id="ssl-cert" output=""><table key="subject"><elem key="organizationName">Box</elem></table>
<table key="issuer"><elem key="organizationName">Box</elem></table></script>"""
    led = """<script id="http-title" output=""><elem key="redirect_url">http://user:pw@box.htb/a=b</elem></script>"""
    [seen] = _scan(_port(443, 'name="http" tunnel="ssl"', named), _port(636, 'name="ldap"', bare), _port(80, 'name="http"', led),
                   _port(8080, 'name="http"', '<script id="http-title" output="Home"><elem key="title">Home</elem></script>'))
    assert seen["facts"] == ["tls:443=issuer Box %7C CA, subject-cn box.htb, san box.htb;*.dev.box.htb, not-after 2027-01-26T22:06:16|nmap",
                             "tls:636=issuer Box|nmap", "redirect:80=http://box.htb/a=b|nmap"]
