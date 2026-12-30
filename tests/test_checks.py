"""A check by template (`run_check`, `docs/security.md` S3): which templates the harness runs for a scout under
`roe.depth: recon`, which it asks the operator about (G1, G3) and which it refuses, through the tool as served over a
shell pod whose `nuclei` writes down what it is asked to run. The templates are invented, one shape each."""
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fixtures.checks import HOST, OTHER, WHY, ReconScout
from fixtures.commands import operator_ctx
from fixtures.coordinator import admitted
from fixtures.scope import scope_check

from magi.commands import execute
from magi.engagement.browsers import RESOLVERS_FILE
from magi.engagement.models import Roe, Window
from magi.exec.pipelines import RESOLVERS
from magi.exec.ratebucket import rate_bucket
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import rows as RW

pytestmark = pytest.mark.security

# nuclei by the flags a check gives it: `-tl` says where its templates are, a run asks each `-u` for the template's first
# path, matches there and at an address outside the scope, and keeps what it asked
NUCLEI = """
import json, os, pathlib, re, sys
args = sys.argv[1:]
if "-tl" in args:
    sys.exit(print("\\nListing available  nuclei templates for %(own)s"))
given = lambda flag: [args[i + 1] for i, a in enumerate(args) if a == flag]
text = pathlib.Path(given("-t")[0]).read_text()
with open("%(calls)s", "a") as f:
    f.write(json.dumps({"args": args, "text": text}) + "\\n")
if "silent-one" in text:
    sys.exit()
out = pathlib.Path(given("-srd")[0], "http")
out.mkdir(parents=True)
with open(given("-o")[0], "w") as f:
    for url in given("-u"):
        mute = "mute" in url
        (out / re.sub("[^a-z.]", "_", url)).write_text("GET / HTTP/1.1" + "\\n[own] Dumped HTTP response" * (not mute))
        if mute:
            pathlib.Path(given("-elog")[0]).write_text(json.dumps({"input": url + "/env", "error": "port closed"}))
            continue
        for at in (url + "/env", "https://login.elsewhere.example/x"):
            f.write(json.dumps({"template": os.path.relpath(given("-t")[0], os.environ["NUCLEI_TEMPLATES_DIR"]),
                                "template-id": "own", "info": {"name": "Own", "severity": "low"}, "type": "http", "host": url,
                                "matched-at": at}) + "\\n")
"""


def template(name: str, body: str, tags: str = "exposure,config") -> str:
    return f"id: {name}\n\ninfo:\n  name: Own\n  author: x\n  severity: low\n  tags: {tags}\n\n{body}"


def get(path: str = "/env", more: str = "", method: str = "GET") -> str:
    return f"http:\n  - method: {method}\n    path:\n      - \"{{{{BaseURL}}}}{path}\"\n{more}"


def raw(*lines: str) -> str:
    return "http:\n  - raw:\n      - |\n" + "".join(f"        {line}\n" if line else "\n" for line in lines)


OWN = {
    "own": template("own", get("/a/../env?q='x", "    matchers:\n      - type: word\n        words:\n          - 'password='\n")),
    "own-order": template("own-order", "flow: http(1) && http(2)\n\n" + get("/a") + get("/b", method="HEAD").removeprefix("http:\n")),
    "own-agent": template("own-agent", get("/a", "    headers:\n      User-Agent: a-phone\n")),
    # a visitor's token, taken from the page's own answer
    "own-token": template("own-token", raw("GET /form HTTP/1.1", "Host: {{Hostname}}") + raw(
        "GET /view?t={{kept}} HTTP/1.1", "Host: {{Hostname}}").removeprefix("http:\n  - raw:\n")
        + "    extractors:\n      - type: regex\n        name: kept\n        internal: true\n        regex:\n          - 'v=(.*)'\n"),
    "asks-a-number": template("asks-a-number", get("/item?id={{item}}&v=1")),
    "silent-one": template("silent-one", get()),
}
# what waits for the operator: a body, however it is written
ASKED = {
    "sends-a-form": raw("POST /search HTTP/1.1", "Host: {{Hostname}}", "", "q={{word}}&page=1"),
    "sends-json": raw("POST /api HTTP/1.1", "Host: {{Hostname}}", "", '{"query":"{ invoices { id } }","variables":{"id":"{{id}}"}}'),
    "sends-a-body-by-get": get("/env", "    body: '{\"query\":{}}'\n"),
    "sends-a-body-past-a-blank-that-is-none": raw("GET /search HTTP/1.1", "Host: {{Hostname}}", "  ", "q=1"),
    "sends-a-body-beside-a-raw-request": raw("GET /search HTTP/1.1", "Host: {{Hostname}}") + "    body: q=1\n",
}
MUCH = {
    "sends-much": raw("GET /export?id={{item}} HTTP/1.1", "Host: {{Hostname}}") + raw(
        "POST /list HTTP/1.1", "Host: {{Hostname}}", "", "q=" + "a+b" * 2000).removeprefix("http:\n  - raw:\n")
        + "    matchers:\n      - type: word\n        words:\n          - 'invoice'\n          - 'e10adc3949ba59abbe56e057f20f883e'\n",
    "names-an-owner": get("/export?owner=j.doe"),
}
ASKED_VALUES = {"sends-a-form": {"word": "a"}, "sends-json": {"id": "7"}}
REFUSED = {
    "signs-in-by-a-form": raw("POST /login HTTP/1.1", "Host: {{Hostname}}", "", "user=a&password=b"),
    "uploads": raw("POST /files HTTP/1.1", "Host: {{Hostname}}", "Content-Type: multipart/form-data; boundary=x", "", "--x",
                   'Content-Disposition: form-data; name="f"; filename="a.txt"', "", "a", "--x--"),
    "mutates-in-a-body": raw("POST /graphql HTTP/1.1", "Host: {{Hostname}}", "", '{"query":"mutation Drop {\\n  drop(id: 1) { ok } }"}'),
    "mutates-past-a-line-end": raw("POST /graphql HTTP/1.1", "Host: {{Hostname}}", "", '{"query":"mutation\\n{ drop(id: 1) { ok } }"}'),
    "deletes-in-a-batch": raw("POST /$batch HTTP/1.1", "Host: {{Hostname}}", "", "--b", "Content-Type: application/http", "",
                              "DELETE Invoices(1) HTTP/1.1", "", "--b--"),
    "deletes-in-a-json-batch": raw("POST /$batch HTTP/1.1", "Host: {{Hostname}}", "", '{"requests":[{"method":"DELETE","url":"a"}]}'),
    "a-query-for-a-value": raw("POST /api HTTP/1.1", "Host: {{Hostname}}", "", '{"query":"{{what}}"}'),
    "a-value-within-a-text": raw("POST /api HTTP/1.1", "Host: {{Hostname}}", "", '{"q":"a {{what}}"}'),
    "signs-in": get("/check?username=admin&password=admin"),
    "holds-a-token": raw("GET /admin HTTP/1.1", "Host: {{Hostname}}", "Authorization: Bearer abc.def.ghi"),
    "asks-for-a-token": raw("GET /admin HTTP/1.1", "Host: {{Hostname}}", "X-Access-Token: {{token}}"),
    "puts": raw("PUT /a HTTP/1.1", "Host: {{Hostname}}"),
    "deletes-second": get("/a") + get("/b", method="DELETE").removeprefix("http:\n"),
    "posts-by-a-header": get("/a", "    headers:\n      X-HTTP-Method-Override: POST\n"),
    "signs-in-beside-a-raw-request": raw("GET /admin HTTP/1.1", "Host: {{Hostname}}") + "    headers:\n      Authorization: Basic YTpi\n",
    "follows-a-redirect": raw("GET /a HTTP/1.1", "Host: {{Hostname}}") + "    unsafe: true\n    host-redirects: true\n",
    "follows-a-redirect-said-otherwise": raw("GET /a HTTP/1.1", "Host: {{Hostname}}") + "    unsafe: True\n    redirects: yes\n",
    "uploads-by-a-header": raw("POST /media HTTP/1.1", "Host: {{Hostname}}", 'Content-Disposition: attachment; filename="a.txt"', "", "a"),
    "deletes-by-a-header": get("/a", "    headers:\n      X-HTTP-Method-Override: DELETE\n"),
    "method-of-a-list": raw("{{verb}} /a HTTP/1.1", "Host: {{Hostname}}") + "    payloads:\n      verb:\n        - PUT\n",
    "mutates": get("/graphql?query=mutation%20x%7Ba%7D"),
    "floods": get("/a", "    race: true\n    race_count: 50\n"),
    "programs": "flow: |\n  for (let i = 0; i < 9; i++) { http(1) }\n\n" + get("/a"),
    "runs-code": get("/a") + "\ncode:\n  - engine:\n      - sh\n    source: |\n      true\n",
    "runs-javascript": "javascript:\n  - code: |\n      let c = require('nuclei/net');\n",
    "values-in-a-file": get("/{{word}}", "    payloads:\n      word: helpers/words.txt\n"),
    "calls-out": get("/a?u=https://{{interactsh-url}}"),
    "a-third-party": "self-contained: true\n\n" + get("/a").replace("{{BaseURL}}", "https://api.example.com"),
    "another-protocol": "tcp:\n  - inputs:\n      - data: \"HELP\"\n",
    "an-address-for-a-value": get("/{{where}}"),
    "an-operation-for-a-value": get("/a?action={{what}}"),
    "yaml-to-come": "http:\n  - method: GET\n    path: [\"{{BaseURL}}/\"]\n",
    "a-part-unread": get("/a") + "\n? http\n: - method: DELETE\n",
}
VALUES = {"an-address-for-a-value": {"where": "a"}, "an-operation-for-a-value": {"what": "a"}, "asks-for-a-token": {"token": "a"},
          "a-query-for-a-value": {"what": "a"}, "a-value-within-a-text": {"what": "a"}}

class Scout(ReconScout):
    """A scout whose pod holds as nuclei's own the `OWN`, `ASKED`, `MUCH` and `REFUSED` templates and one excluded
    by its tag."""

    def __init__(self, tmp_path: Path, monkeypatch) -> None:
        super().__init__(tmp_path, monkeypatch)
        w = self.w
        own, self.log = w.home / "templates", w.home / "calls.jsonl"
        (own / "http").mkdir(parents=True)
        for name, text in {**OWN, **{n: template(n, body) for n, body in (ASKED | MUCH | REFUSED).items()},
                           "intrudes": template("intrudes", get(), tags="exposure, Intrusive")}.items():
            (own / "http" / f"{name}.yaml").write_text(text)
        (own / "not-named-for-its-id.yaml").write_text(template("twice", get()))
        (own / "twice.yaml").write_text(template("twice", get()))
        self.log.touch()
        w.tool("nuclei", f"exec {sys.executable} {w.fixture('nuclei.py', NUCLEI % {'own': own, 'calls': self.log})} \"$@\"\n")

    def asks(self, template: str, *hosts: str, **variables: str) -> dict:
        """The one gate a check opens, which sent nothing."""
        jobs, sent = set(self.w.pod.jobs.iterdir()), len(self.ran)
        said = self.w.call("run_check", template=template, hosts=list(hosts or (HOST,)), variables=variables, reason=WHY)
        assert said.startswith("parked: gate recorded."), said
        assert len(self.ran) == sent and set(self.w.pod.jobs.iterdir()) == jobs
        return self.gate

    def check(self, template: str, *hosts: str, **variables: str) -> str:
        return self.w.call("run_check", template=template, hosts=list(hosts or (HOST,)), variables=variables)

    def ended(self, said: str) -> str:
        """What the wait for the job a check's result `said` names says."""
        assert said.startswith("[check "), said
        return self.w.call("job_wait", job_id=said.partition(": job ")[2].partition("]")[0], max_seconds=30)

    @property
    def ran(self) -> list[dict]:
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def refused(self, *args: str, **variables: str) -> str:
        """The refusal of a check, which sent nothing, started no job and left no gate."""
        jobs, sent = set(self.w.pod.jobs.iterdir()), len(self.ran)
        said = self.check(*args, **variables)
        assert said.startswith("REFUSED: "), said
        assert len(self.ran) == sent and set(self.w.pod.jobs.iterdir()) == jobs
        assert self.w.st.state["gates"]["open"] == []
        return said


@pytest.fixture
def scout(tmp_path, monkeypatch) -> Scout:
    return Scout(tmp_path, monkeypatch)


def given(call: dict, flag: str) -> list[str]:
    return [call["args"][i + 1] for i, a in enumerate(call["args"]) if a == flag]


def test_s3_under_recon_a_check_of_nucleis_own_that_only_fetches_runs_at_once_on_the_hosts_named_at_the_engagements_rate(
        scout, tmp_path):
    """The job holds its part of the rate until it ends, with no redirect, retry or out-of-band address. A match
    outside the scope is recorded on the host that was asked."""
    assert scout.w.call("exec", command=f"nuclei -u {HOST}").startswith("REFUSED: ")
    scout.w.ctx.eng_dir = tmp_path / "eng"
    bucket = rate_bucket(tmp_path / "eng", 8)
    assert bucket is not None
    said = scout.check("own", HOST, OTHER + "/", HOST)
    assert bucket.hold() is None
    ended = scout.ended(said)
    assert bucket.hold() is not None
    (call,) = scout.ran
    assert (given(call, "-u"), given(call, "-rl"), given(call, "-retries")) == ([HOST, OTHER], ["4"], ["0"])
    assert {"-dr", "-ni", "-duc", "-dut"} <= set(call["args"]) and call["text"] == OWN["own"]
    assert {"-l", "-H", "-V", "-tags"}.isdisjoint(call["args"])
    assert {"intrusive", "dos", "default-login"} <= set(given(call, "-etags")[0].split(","))
    (kept,) = (scout.w.ws / "evidence" / "checks").iterdir()
    assert (kept / "http" / "own.yaml").read_text() == OWN["own"] and len([*kept.glob("answers/http/*")]) == 2
    assert "exit=0" in ended and "2 hosts" in ended, ended
    assert {h["host"]: sorted(f["what"].partition(" ")[2] for f in h["facts"]) for h in RW.hosts(scout.w.st.map)} == {
        host: sorted([f"{at}/env", "https://login.elsewhere.example/x"])
        for host, at in (("www.acme.test", HOST), ("api.acme.test", OTHER))}
    assert all(f["value"] == "severity low, name Own, class http" for h in RW.hosts(scout.w.st.map) for f in h["facts"])
    assert scout.w.st.state["gates"]["open"] == []


def test_s7_a_check_on_an_internal_name_names_no_resolver_and_leaves_nuclei_the_pods(scout):
    w = scout.w
    w.ctx.scope = scope_check("domain *.acme.test", rules=w.st, names="internal")
    (w.pod.etc / "resolv.conf").write_text("nameserver 10.8.0.1\n")
    scout.ended(scout.check("own", HOST))
    (call,) = scout.ran
    assert {"-r", "-resolvers", "-sr", "-system-resolvers"}.isdisjoint(call["args"]) and given(call, "-u") == [HOST]
    assert not any(r in a for r in RESOLVERS.split(",") for a in call["args"])
    assert (w.pod.etc / RESOLVERS_FILE.rpartition("/")[2]).read_text() == "10.8.0.1\n"


def test_s3_a_check_may_order_its_requests_carry_its_targets_own_token_and_send_a_name_of_its_own(scout):
    policy = scout.w.ctx.pipeline_policy
    scout.w.ctx.pipeline_policy = type(policy)(scan=policy.scan.model_copy(update={"headers": ["X-Bug-Bounty: me"]}))
    for name in ("own-order", "own-token", "own-agent"):
        assert "exit=0" in scout.ended(scout.check(name))
    assert [given(call, "-H") for call in scout.ran] == [[], [], ["Accept-Language:en", "X-Bug-Bounty: me"]]


@pytest.mark.parametrize("names", [[*REFUSED][n::4] for n in range(4)], ids=lambda names: names[0])
def test_s3_under_recon_a_check_that_writes_signs_in_or_cannot_be_read_is_refused_with_no_gate(scout, names):
    """A scout on a picked lead, which may ask the operator, asks him for none of these."""
    scout.settles()
    for name in names:
        assert name in scout.refused(name, **VALUES.get(name, {})), name


def test_s3_a_check_of_an_excluded_tag_of_no_one_template_or_of_a_workers_own_is_refused(scout):
    """A template file the scout wrote is not run, on a picked lead either."""
    scout.settles().writes(OWN["own"], "evidence/checks/mine.yaml")
    assert "intrusive" in scout.refused("intrudes")
    # the refusal of an id none has names the way to find one, which the depth leaves open
    way = scout.refused("absent").partition("`")[2].partition("`")[0].replace("<product>", "exposure")
    assert "/http/own.yaml" in scout.w.call("exec", command=way)
    for name in ("twice", "absent", "ow.", "evidence/checks/mine.yaml", "/workspace/evidence/checks/mine.yaml", "own;id", "-tl"):
        scout.refused(name)
    scout.w.tool("nuclei", "exit 1\n")
    scout.refused("own")


def test_s3_a_check_goes_to_no_host_a_command_may_not_go_to_nor_outside_the_window(scout):
    ctx = scout.w.ctx
    for host in ("https://dev.acme.test", "https://elsewhere.example", "https://elsewhere.test", "www.acme.test",
                 "ftp://www.acme.test", "https://www.acme.test/a?b=1", "https://u:p@www.acme.test", "https://www.acme.test,https://elsewhere.example",
                 "https://www.acme.test,elsewhere.example", "https://*.acme.test"):
        scout.refused("own", HOST, host)
    ctx.scope = scope_check("domain *.acme.test", rules=scout.w.st)
    ctx.scope.login_only = ("sso.acme.test",)
    scout.refused("own", "https://sso.acme.test")
    ctx.roe = Roe(window=Window(start=datetime.now(UTC) + timedelta(hours=1)))
    scout.refused("own")


def test_s3_a_template_changed_between_the_reading_and_the_run_is_not_run(scout, monkeypatch):
    """A run that sent no request or that no host answered also ends as a failure, never as a check nothing
    matched."""
    mute = "https://mute.acme.test"
    assert "exit=1" in scout.ended(scout.check("silent-one")) and "exit=1" in scout.ended(scout.check("own", mute))
    ended = scout.ended(scout.check("own", HOST, mute))
    assert "exit=0" in ended and f"no answer: {mute}/env: port closed" in ended and f"no answer: {HOST}" not in ended
    scout.log.write_text("")
    ex = scout.w.ctx.exec
    start, before = ex.job_start, {*(scout.w.ws / "evidence" / "checks").iterdir()}

    def changed(command: str, **kw) -> str:
        (kept,) = {*(scout.w.ws / "evidence" / "checks").iterdir()} - before
        (kept / "http" / "own.yaml").write_text(OWN["own"].replace("/env", "/other"))
        return start(command, **kw)
    monkeypatch.setattr(ex, "job_start", changed)
    assert "exit=1" in scout.ended(scout.check("own")) and scout.ran == []


def test_s3_a_variable_of_a_check_takes_one_word_or_number_and_no_other_variable_is_taken(scout):
    for value in ("", "10.0.0.1", "a.example", "//x", "1&a=b", "1 or 1", "{{x}}", "-1", "ghp_" + "a1B2" * 9):
        scout.refused("asks-a-number", item=value)
    scout.refused("asks-a-number")
    scout.refused("asks-a-number", item="7", other="1")
    scout.refused("own", item="7")
    scout.ended(scout.check("asks-a-number", item="7"))
    assert [given(call, "-V") for call in scout.ran] == [["item=7"]]


@pytest.mark.parametrize("name", ASKED)
def test_g1_a_check_with_a_body_is_asked_by_the_scout_of_a_picked_lead_alone_and_sends_nothing_before_the_yes(scout, name):
    values = ASKED_VALUES.get(name, {})
    assert "lead" in scout.refused(name, **values)
    scout.settles()
    assert "reason" in scout.refused(name, **values)
    scout.asks(name, **values)
    # asked again while he has not answered, with another value too, it is the same question
    scout.asks(name, **{k: "b" for k in values})
    scout.decides("approved")
    assert "exit=0" in scout.ended(scout.check(name, **values))
    [call] = scout.ran
    assert call["text"] == template(name, ASKED[name]) and "-dut" in call["args"] and given(call, "-u") == [HOST]


FORM = template("sends-a-form", ASKED["sends-a-form"])


def test_g3_a_yes_stands_for_that_text_on_those_hosts_with_any_value_and_for_no_other_text_or_host(scout):
    """The text runs as he approved it on every row; one byte more in nuclei's own, or one more host, is asked, and
    that host alone."""
    gate = scout.settles().asks("sends-a-form", HOST, OTHER, word="a")
    assert (scout.w.ws / gate["facts"]["kept"]).read_text() == FORM
    scout.decides("approved")
    scout.ended(scout.check("sends-a-form", HOST, OTHER, word="a"))
    scout.settles("api.acme.test").ended(scout.check("sends-a-form", OTHER, word="b"))
    assert [(given(c, "-u"), given(c, "-V"), c["text"] == FORM) for c in scout.ran] == [
        ([HOST, OTHER], ["word=a"], True), ([OTHER], ["word=b"], True)]
    shipped = scout.w.home / "templates" / "http" / "sends-a-form.yaml"
    shipped.write_text(FORM + "\n")
    assert scout.asks("sends-a-form", word="a")["next_step"] != gate["next_step"]
    scout.decides("denied")
    shipped.write_text(FORM)
    third = "https://third.acme.test"
    [asked] = scout.asks("sends-a-form", HOST, third, word="a")["facts"]["check"]
    assert asked.endswith(f" {third}")


def test_g3_a_no_sends_nothing_and_is_not_asked_again_until_he_turns_it_round(scout, tmp_path):
    scout.settles().asks("sends-a-form", word="a")
    [(_, opening)] = GT.opened(scout.w.st)
    scout.decides("denied")
    for word in ("a", "b"):
        assert "refused" in scout.refused("sends-a-form", word=word)
    scout.settles("api.acme.test").refused("sends-a-form", HOST, OTHER, word="a")
    execute(operator_ctx(tmp_path / "eng", scout.w.st), "approve", {"opening": opening, "target": "www.acme.test#f-001"})
    admitted(scout.w.st)
    scout.ended(scout.check("sends-a-form", word="a"))
    assert len(scout.ran) == 1
    turned = GT.recorded(scout.w.st, lambda h: h.decisions("approved"))[-1][0]
    execute(operator_ctx(tmp_path / "eng", scout.w.st), "deny", {"opening": turned})
    admitted(scout.w.st)
    scout.refused("sends-a-form", word="a")


def test_s3_a_check_that_names_a_recorded_credential_is_refused_with_no_gate(scout):
    scout.settles().w.st.apply({"kind": "cred.set", "cred": "loot/portal.txt", "type": "password", "username": "j.doe", "found_on": scout.w.row})
    assert "recorded credential loot/portal.txt" in scout.refused("names-an-owner")


def test_g1_he_reads_each_request_the_rule_the_values_the_hosts_and_the_reason_with_no_secret(scout):
    gate = scout.settles().asks("sends-much", HOST, OTHER, item="7")
    seen = [(x["label"], x["value"]) for x in GA.shown(gate)]
    said = dict(seen)
    sends = [v for label, v in seen if label == "Sends"]
    assert sends[0] == "GET /export?id={{item}} HTTP/1.1\nHost: {{Hostname}}"
    assert sends[1].startswith("POST /list HTTP/1.1\nHost: {{Hostname}}\n\nq=a+ba+b") and "(cut: 4000 of its " in sends[1]
    assert "invoice" in str(seen) and "e10adc39" not in str(seen) and (said["Variables"], said["Why"]) == ("item=7", WHY)
    assert HOST in said["Covers"] and OTHER in said["Covers"] and "F-001: the export of www.acme.test" in said["Lead"]
    assert (scout.w.ws / said["Whole text"]).read_text() == template("sends-much", MUCH["sends-much"]) and said["Template"] == "sends-much"
