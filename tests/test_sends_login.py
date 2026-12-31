"""The nuclei templates `exec/programs/sends_login.py` names, run as a pod runs it: those that send a login and
those it cannot tell of, never one that only reads a page. The templates are invented, one shape each."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from magi.exec.programs import PROGRAMS, sends_login

PROGRAM = PROGRAMS["sends_login"]
INFO = "id: invented\n\ninfo:\n  name: Password login\n  description: |\n    Sends password=admin and\n    Authorization: Basic YTpi\n"


def raw(request: str, more: str = "") -> str:
    """A template of one raw HTTP request, `more` the block's other keys."""
    text = "".join(f"        {line}\n" if line else "\n" for line in request.split("\n"))
    return f"http:\n  - raw:\n      - |\n{text}{more}"


def path(line: str, more: str = "") -> str:
    """A template of one request by method and path, `more` the block's other keys."""
    method, where = line.split(" ", 1)
    return f"http:\n  - method: {method}\n    path:\n      - \"{{{{BaseURL}}}}{where}\"\n{more}"


SENDS = {
    "form": raw("POST /check.php HTTP/1.1\nHost: {{Hostname}}\n\nname=admin&passwd=admin"),
    "form-key-in-brackets": raw("POST /check.php HTTP/1.1\nHost: {{Hostname}}\n\nu%5Bname%5D=a&u%5Bpassword%5D=b"),
    "form-injected": raw("POST /check.php HTTP/1.1\nHost: {{Hostname}}\n\nname=admin'+or+1=1--&pwd="),
    "json": path("POST /api/check", "    body: '{\"name\":\"admin\",\"password\":\"admin\"}'\n"),
    "json-escaped": path("POST /api/check", '    body: "{\\"q\\":\\"{\\\\\\"userPassword\\\\\\":\\\\\\"x\\\\\\"}\\"}"\n'),
    "xml": raw("POST /soap HTTP/1.1\nHost: {{Hostname}}\n\n<a:Name>admin</a:Name><a:Password Type=\"t\">x</a:Password>"),
    "xml-cdata": raw("POST /soap HTTP/1.1\nHost: {{Hostname}}\n\n<a:Password><![CDATA[x]]></a:Password>"),
    "multipart": raw("POST /check HTTP/1.1\nHost: {{Hostname}}\n\n--b\nContent-Disposition: form-data; name=\"password\"\n\nx\n--b--"),
    "query": path("GET /cgi-bin/check?username=admin&password=admin"),
    "basic": raw("GET /admin HTTP/1.1\nHost: {{Hostname}}\nAuthorization: Basic Z3Vlc3Q6Z3Vlc3Q="),
    "basic-built": raw("GET /admin HTTP/1.1\nHost: {{Hostname}}\nAuthorization: Basic {{base64('admin:' + 'admin')}}"),
    "basic-header-key": path("GET /admin", "    headers:\n      Authorization: Basic Z3Vlc3Q6Z3Vlc3Q=\n"),
    "bearer": raw("GET /admin HTTP/1.1\nHost: {{Hostname}}\nAuthorization: Bearer abc.def.ghi"),
    "jwt-made": "variables:\n  key: changeme\n" + raw("GET /admin HTTP/1.1\nHost: {{Hostname}}\n"
                                                        "Authorization: Bearer {{generate_jwt('{}',\"HS256\",key)}}"),
    "key-header": path("GET /admin", "    headers:\n      X-Api-Key: 0123456789abcdef\n"),
    "session-cookie": raw("GET /admin HTTP/1.1\nHost: {{Hostname}}\nCookie: lang=en; PHPSESSID=7fasl890v1c51vu0d31"),
    "only-cookie": raw("GET /admin HTTP/1.1\nHost: {{Hostname}}\nCookie: box_session=eyJzYW1sX2RhdGEi"),
    "header-pair": raw("GET /admin HTTP/1.1\nHost: {{Hostname}}\nX-Box-User: a\nX-Box-Pass: b"),
    "address": raw("GET / HTTP/1.1\nHost: {{Hostname}}\nX-Forward: http://admin:admin@127.0.0.1/"),
    "payload-lists": raw("POST /check HTTP/1.1\nHost: {{Hostname}}\n\na={{name}}&b={{word}}", "    payloads:\n      name:\n        - a\n"
                         "      word:\n        - b\n").replace("word", "password"),
    "variables": raw("POST /check HTTP/1.1\nHost: {{Hostname}}\n\n{\"a\":\"{{username}}\",\"b\":\"{{password}}\"}"),
    "digest": path("GET /admin", "    digest-username: admin\n    digest-password: admin\n"),
    "sign-in": raw("POST /api/login HTTP/1.1\nHost: {{Hostname}}\n\n{\"a\":\"admin\",\"b\":\"admin\"}"),
    "sign-in-action": raw("POST /ajax HTTP/1.1\nHost: {{Hostname}}\n\naction=user_login&a=admin&b=admin"),
    "sign-in-by-address": path("GET /ui/login.php?lang=en&user=admin"),
    "registration": raw("POST /register HTTP/1.1\nHost: {{Hostname}}\n\nname=a&mail=a@b.example"),
    "reset": raw("POST /wp/lostpassword HTTP/1.1\nHost: {{Hostname}}\n\nname=a"),
    "reset-of-a-password": raw("POST /users/password HTTP/1.1\nHost: {{Hostname}}\n\nperson[]=a"),
    "variable-in-a-variable": "variables:\n  body: '{{inner}}'\n  inner: 'name=a&password=b'\n"
    + raw("POST /check HTTP/1.1\nHost: {{Hostname}}\n\n{{body}}"),
    "second-request": raw("GET / HTTP/1.1\nHost: {{Hostname}}\n\n      - |\n") .replace("        \n", "")
    + "        POST /check HTTP/1.1\n        Host: {{Hostname}}\n\n        password=x\n",
    "network-commands": "tcp:\n  - inputs:\n      - data: \"USER admin\\r\\nPASS admin\\r\\n\"\n    host:\n      - \"{{Hostname}}\"\n",
    "network-answers-in-one": "tcp:\n  - inputs:\n      - data: \"admin\\r\\nx1\\r\\n\"\n",
    "network-answers": "tcp:\n  - inputs:\n      - data: \"root\\r\\n\"\n      - data: \"x1\\r\\n\"\n",
}
UNTOLD = {
    "signed-link": raw("GET /link?to=a&hash={{hmac('sha256','a','b')}} HTTP/1.1\nHost: {{Hostname}}"),
    "address-of-the-target": raw("POST {{where}} HTTP/1.1\nHost: {{Hostname}}\n\nname=a",
                                 "    extractors:\n      - type: regex\n        name: where\n        regex:\n          - 'action=(.*)'\n"),
    "network-packet": "tcp:\n  - inputs:\n      - data: \"0300000075736572 00 706f737467726573 00\"\n        type: hex\n",
    "network-wide-packet": "tcp:\n  - inputs:\n      - data: \"{{hex_decode('10000173006100000001')}}\"\n",
    "token-not-given": raw("GET /admin HTTP/1.1\nHost: {{Hostname}}\nX-Access-Token: {{token}}"),
    "browser-form": "headless:\n  - steps:\n      - action: text\n        args:\n          by: x\n          xpath: /html/input\n          value: admin\n",
    "script": "javascript:\n  - code: |\n      let m = require('nuclei/mysql');\n      m.Connect(Host, Port, 'root', '');\n    args:\n      Host: \"{{Host}}\"\n",
    "code": "code:\n  - engine:\n      - sh\n    source: |\n      true\n",
    "protocol-to-come": "carrier-pigeon:\n  - message: hello\n",
    "yaml-to-come": "http:\n  - method: GET\n    path: [\"{{BaseURL}}/\"]\n",
    "yaml-broken": "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/\n",
}
STAYS = {
    "login-page": path("GET /login"),
    "variable-that-goes-on": "variables:\n  passwd_payload: file.txt\n" + path("GET /view?file={{passwd_payload}}"),
    "login-page-injected": path("GET /login?next=%22%3E%3Cscript%3Ealert(1)%3C/script%3E"),
    "login-page-with-a-query": path("GET /login?next=%2F&site=default&user=admin%27%3E%3Cscript%3E"),
    "account-read-beside-a-sign-in": path("GET /LoginService.asmx/GetUserInfo?userID=admin"),
    "looks-for-password": path("GET /config.bak", "    matchers:\n      - type: word\n        words:\n          - \"password=\"\n          - \"Authorization: Basic\"\n"
                               "    extractors:\n      - type: regex\n        name: password\n        regex:\n          - \"password: (.*)\"\n"),
    "post": raw("POST /search HTTP/1.1\nHost: {{Hostname}}\n\nq=1&author=2&bypass=3&passive=4"),
    "post-traversal": raw("POST /view HTTP/1.1\nHost: {{Hostname}}\n\nfile=../../etc/passwd"),
    "post-empty-form": raw("POST /check HTTP/1.1\nHost: {{Hostname}}\n\nusername=&password=&next=1"),
    "post-asks-a-sign-in": raw("POST /saml/login HTTP/1.1\nHost: {{Hostname}}\n\nSAMLRequest=PHNhbWxwOkF1dGhuUmVxdWVzdA"),
    "post-login-settings": raw("POST /api/login_settings HTTP/1.1\nHost: {{Hostname}}\n\n{\"lang\":\"en\"}"),
    "post-empty-sign-in": raw("POST /login HTTP/1.1\nHost: {{Hostname}}"),
    "targets-own-token": raw("GET /form HTTP/1.1\nHost: {{Hostname}}\n\n      - |\n").replace("        \n", "")
    + "        POST /view HTTP/1.1\n        Host: {{Hostname}}\n        X-Token: {{kept}}\n\n        q=1&token={{kept}}\n"
    "    extractors:\n      - type: regex\n        name: kept\n        internal: true\n        regex:\n          - 'v=\"(.*)\"'\n",
    "empty-token": raw("GET /admin HTTP/1.1\nHost: {{Hostname}}\nAuthorization: Bearer\nX-Api-Key:\nCookie: session="),
    "forgery-token": raw("POST /view HTTP/1.1\nHost: {{Hostname}}\nX-CSRF-Token: abcdef\n\nq=1"),
    "injected-token": path("GET /view?token=%3Cscript%3Ealert(1)%3C/script%3E"),
    "network": "tcp:\n  - inputs:\n      - data: \"info\\r\\nquit\\r\\n\"\n",
    "network-database": "tcp:\n  - inputs:\n      - data: \"0224646200060000006 1646d696e0000\"\n        type: hex\n".replace("6 1", "61"),
    "script": "javascript:\n  - code: |\n      let c = require('nuclei/net');\n      c.Open('tcp', Host + ':' + Port).RecvString(8);\n",
    "browser": "headless:\n  - steps:\n      - action: navigate\n        args:\n          url: \"{{BaseURL}}/login\"\n",
    "names": "dns:\n  - name: \"{{FQDN}}\"\n    type: CNAME\n",
    "workflow": "workflows:\n  - template: http/invented.yaml\n",
}


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-I", str(PROGRAM), *args], check=False, capture_output=True, text=True, timeout=60)


@pytest.fixture(scope="module")
def named(tmp_path_factory: pytest.TempPathFactory) -> set[str]:
    """What the program names of the templates above, as `<table>/<name>`."""
    root = tmp_path_factory.mktemp("templates")
    for table, held in (("sends", SENDS), ("untold", UNTOLD), ("stays", STAYS)):
        (root / table).mkdir()
        for name, text in held.items():
            (root / table / f"{name}.yaml").write_text(INFO + "\n" + text)
    done = run(str(root))
    assert (done.returncode, done.stderr) == (0, "")
    paths = [Path(line) for line in done.stdout.splitlines()]
    assert all(each.is_file() for each in paths)        # each line is the path of a file, as `rm` takes it
    return {str(each.relative_to(root).with_suffix("")) for each in paths}


@pytest.mark.security
@pytest.mark.parametrize("name", [f"sends/{x}" for x in SENDS] + [f"untold/{x}" for x in UNTOLD])
def test_a_template_that_sends_a_login_or_cannot_be_told_of_is_named(named: set[str], name: str) -> None:
    assert name in named


@pytest.mark.parametrize("name", STAYS)
def test_a_template_that_sends_no_login_is_not_named(named: set[str], name: str) -> None:
    assert f"stays/{name}" not in named


@pytest.mark.security
def test_the_reading_ends_in_error_where_it_read_no_template(tmp_path: Path) -> None:
    for root in (tmp_path, tmp_path / "absent"):
        done = run(str(root))
        assert done.returncode != 0 and not done.stdout and done.stderr


def test_a_scan_asks_for_the_pages_two_of_its_templates_ask_for_and_those_given_alone(tmp_path: Path) -> None:
    """A page is what the endpoint receives: the query is part of it, the fragment is not.
    Another scan's template counts for nothing."""
    def asks(*pages: str) -> str:
        return "http:\n  - method: GET\n    path:\n" + "".join(f"      - \"{page}\"\n" for page in pages)
    held = {"start": asks("{{BaseURL}}"), "start-in-a-frame": asks("{{BaseURL}}/#/login"), "shared": asks("{{BaseURL}}/login"),
            "both": asks("{{RootURL}}/login", "{{BaseURL}}/"), "given": asks("{{BaseURL}}/saml/metadata")}
    out = {"alone": asks("{{BaseURL}}/a.jsp"), "one-of-two": asks("{{BaseURL}}/login", "{{BaseURL}}/b.jsp"),
           "query": asks("{{BaseURL}}/login?c=1"), "twice-its-own": asks("{{BaseURL}}/d", "{{BaseURL}}/d"),
           "port": asks("{{BaseURL}}:8443/login"), "port-too": asks("{{BaseURL}}:8443/login"),
           "raw": raw("GET /e HTTP/1.1\nHost: {{Hostname}}"), "built": asks("{{BaseURL}}/{{page}}"), "built-too": asks("{{BaseURL}}/{{page}}"),
           "another-scans": asks("{{BaseURL}}/f")}
    root, picked, elsewhere = tmp_path / "templates", tmp_path / "picked.txt", tmp_path / "elsewhere.txt"
    root.mkdir()
    for name, text in {**held, **out, "login": path("GET /cgi-bin/check?username=admin&password=admin"),
                       "unpicked": asks("{{BaseURL}}/f")}.items():
        (root / f"{name}.yaml").write_text(INFO + "\n" + text)
    picked.write_text("\nListing available nuclei templates\n" + "".join(f"{name}.yaml\n" for name in (*held, *out, "login")))
    done = run(str(root), str(picked), str(elsewhere), "/saml/metadata,/.well-known/security.txt")
    assert (done.returncode, done.stderr, done.stdout) == (0, "", f"{root}/login.yaml\n")
    assert sorted(elsewhere.read_text().splitlines()) == sorted(f"{root}/{name}.yaml" for name in out)


POST = "POST /check HTTP/1.1\nHost: {{Hostname}}\n\na={{username}}&password={{password}}"


def rows(attack: str, users: int, passwords: int) -> str:
    """The keys of a block that sends its request for each of so many names and passwords, taken as `attack` does."""
    said = "".join(f"      {name}:\n" + "".join(f"        - {name}{n}\n" for n in range(many))
                   for name, many in (("username", users), ("password", passwords)))
    return f"    attack: {attack}\n    payloads:\n{said}"


FTP = "tcp:\n  - inputs:\n      - data: \"USER a\\r\\nPASS b\\r\\n\"\n    host:\n      - \"{{Hostname}}\"\n"
TWICE = raw(POST) + raw(POST).removeprefix("http:\n")
TRIED = {"one": raw(POST), "a-page-first": raw("GET / HTTP/1.1\nHost: {{Hostname}}") + raw(POST).removeprefix("http:\n"),
         "two-pairs": raw(POST, rows("pitchfork", 2, 2)), "in-turn": "flow: http(1) || http(2)\n\n" + TWICE, "digest": SENDS["digest"],
         "at-given-pages": raw(POST.replace("/check", "{{at}}"), "    payloads:\n      at:\n        - /a\n        - /b\n"),
         "connection": FTP}
TRIED |= {"three-people": raw(POST, rows("pitchfork", 3, 3)), "two-by-two": raw(POST, rows("clusterbomb", 2, 2)),
          "two-users": FTP.replace("PASS b", "PASS b\\r\\nUSER c\\r\\nPASS b\\r\\nUSER d\\r\\nPASS b")}
BASIC = "GET /{} HTTP/1.1\nHost: {{{{Hostname}}}}\nAuthorization: Basic {}"
LEFT = {"one-by-three": (raw(POST, rows("clusterbomb", 1, 3)), "3 logins of username0"),
        "one-packet": (FTP.replace("PASS b", "PASS b\\r\\nPASS c\\r\\nPASS d"), "3 logins of a "),
        "no-name": (TWICE.replace("password={{", "password=1{{") + raw(POST).removeprefix("http:\n"), "3 logins of no account name"),
        "three-ways": ("".join((raw(BASIC.format("a", "Um9vdDph")),                             # Root:a
                                raw(BASIC.format("b", "{{base64('root:' + password)}}")).removeprefix("http:\n"),
                                raw(POST.replace("a={{username}}", "login=ROOT")).removeprefix("http:\n"))), "3 logins of root"),
        "a-file": (raw(POST, "    payloads:\n      password: helpers/words.txt\n"), "payloads in a file"),
        "again": ("flow: http(1) && http(1)\n\n" + raw(POST), "how often"),
        "a-loop": ("flow: |\n  for (let a of b) { http(1) }\n\n" + raw(POST), "how often"),
        "each-found": (raw(POST, "    iterate-all: true\n"), "`iterate-all`"),
        "another-port": (path("GET :8443/a?user=a&password=b"), "an address of its own"),
        "another-host": (raw("@Host: https://a.example\n" + POST), "another host"),
        "a-page": (path("GET /login"), "no login"), "a-script": (UNTOLD["script"], "protocol"), "broken": (UNTOLD["yaml-broken"], "")}


def tries(tmp_path: Path, held: dict[str, str], *asked: tuple[str, str, str, str], most: str = "2", each: str = "inf") -> tuple[dict[str, list[str]], dict[str, str]]:
    """What `tries` makes of the templates `held` under the bounds `most` (per account) and `each` (per endpoint):
    endpoint -> templates scanned there, and by file name what is said of each one left out."""
    root, work = tmp_path / "templates", tmp_path / "work"
    for at, text in held.items():
        (root / at).parent.mkdir(parents=True, exist_ok=True)
        tags = "network,connection" if text.startswith("tcp:") else "device"
        (root / at).write_text(INFO.replace("  name:", f"  tags: {tags}\n  name:") + "\n" + text)
    work.mkdir()
    (work / "may").write_text("\nListing available nuclei templates\n" + "".join(f"{at}\n" for at in held))
    for n, (_, _, endpoint, _) in enumerate(asked):
        (work / f"list-{n}").write_text(f"{endpoint}\n")
    (work / "groups").write_text("".join(f"{kind}\t{names}\t{work}/list-{n}\n" for n, (kind, names, _, _) in enumerate(asked)))
    (work / "services").write_text("".join(f"{endpoint}\t{at}\n" for _, _, endpoint, at in asked))
    done = run("tries", str(root), str(work / "may"), str(work / "groups"), str(work / "services"), most, each, str(work / "untried"), str(work / "copies"))
    assert (done.returncode, done.stderr) == (0, "")
    scanned: dict[str, list[str]] = {}
    for _, copies, _, endpoints, told in (line.split("\t") for line in done.stdout.splitlines()):
        listed = Path(endpoints).read_text().splitlines()
        assert [json.loads(x)["endpoint"] for x in Path(told).read_text().splitlines()] == listed
        for endpoint in listed:
            scanned.setdefault(endpoint, []).extend(str(f.relative_to(copies)) for f in sorted(Path(copies).rglob("*.yaml")))
    return scanned, dict(line.split(" ", 1) for line in (work / "untried").read_text().splitlines())


@pytest.mark.security
def test_a_default_login_is_tried_while_it_tries_no_account_name_more_than_twice_and_each_left_out_is_said(tmp_path: Path) -> None:
    """Logins are counted per account name, case aside; those with no name are one account's.
    One that cannot be counted, or goes elsewhere than the endpoint, is not tried."""
    held = {f"http/v/{n}-default-login.yaml": t for n, t in {**TRIED, **{n: t for n, (t, _) in LEFT.items()}}.items()}
    scanned, said = tries(tmp_path, held, *(
        ("http", n, f"https://{n}.example", f"{n}.example:443") for n in (*TRIED, *LEFT) if not (TRIED | {n: t for n, (t, _) in LEFT.items()})[n].startswith("tcp:")))
    assert scanned == {f"https://{n}.example": [f"http/v/{n}-default-login.yaml"] for n, t in TRIED.items() if not t.startswith("tcp:")}
    assert said.keys() == {f"{n}-default-login.yaml" for n in LEFT if n != "one-packet"}
    assert all(why in said[f"{n}-default-login.yaml"] for n, (_, why) in LEFT.items() if n != "one-packet")


@pytest.mark.security
@pytest.mark.parametrize("name", ["connection", "two-users", "one-packet"])
def test_a_connections_logins_are_counted_by_the_accounts_its_commands_name(tmp_path: Path, name: str) -> None:
    text, why = (TRIED[name], None) if name in TRIED else LEFT[name]
    at = f"network/{name}.yaml"
    scanned, said = tries(tmp_path, {at: text}, ("tcp", "connection", "10.0.0.5:21", "10.0.0.5:21"))
    assert (scanned, list(said)) == (({"10.0.0.5:21": [at]}, []) if why is None else ({}, [f"{name}.yaml"]))
    assert why is None or why in said[f"{name}.yaml"]


@pytest.mark.security
def test_a_service_is_sent_two_logins_of_one_account_name_whatever_endpoints_and_products_it_is_listed_as(tmp_path: Path) -> None:
    """`x` and `www.x` at one address are one service; another port or address is another service."""
    pair = raw(POST, rows("clusterbomb", 1, 2))
    held = {"http/v/one-default-login.yaml": pair, "http/v/same-default-login.yaml": pair,
            "http/v/other-default-login.yaml": pair.replace("username0", "someone")}
    scanned, said = tries(tmp_path, held, *(("http", names, endpoint, at) for names, endpoint, at in (
        ("one", "https://a.example", "10.0.0.5:443"), ("one,other,same", "https://www.a.example", "10.0.0.5:443,10.0.0.6:443"),
        ("other", "https://z.example", "10.0.0.6:443"), ("one", "https://a.example:8443", "10.0.0.5:8443"),
        ("one", "https://b.example", "10.0.0.7:443"))))
    one, other = "http/v/one-default-login.yaml", "http/v/other-default-login.yaml"
    assert scanned == {"https://a.example": [one], "https://a.example:8443": [one], "https://b.example": [one],
                       "https://www.a.example": [other]}
    assert said == {"one-default-login.yaml": "(4 logins of username0 at https://www.a.example)",
                    "same-default-login.yaml": "(4 logins of username0 at https://www.a.example)",
                    "other-default-login.yaml": "(4 logins of someone at https://z.example)"}


@pytest.mark.security
def test_c7_a_host_is_sent_what_a_limit_leaves_it_over_its_services_and_no_login_of_a_reserved_account(tmp_path: Path) -> None:
    """C7: a place with a number takes no more logins of one account name, however many services stand there; a name that no login
    may be of is left out where its line says so, and told."""
    pair, one, other = raw(POST, rows("clusterbomb", 1, 2)), "http/v/one-default-login.yaml", "http/v/other-default-login.yaml"
    scanned, said = tries(tmp_path, {one: pair, other: pair.replace("username0", "someone")}, *(("http", names, at, places) for names, at, places in (
        ("one", "https://a.example", "10.0.0.5:443,10.0.0.5=3"), ("one", "https://a.example:8443", "10.0.0.5:8443,10.0.0.5=3"),
        ("other", "https://b.example", "10.0.0.6:443,10.0.0.6=1"), ("one,other", "https://c.example", "10.0.0.7:443\tusername0\tadmin@c.example"))))
    assert scanned == {"https://a.example": [one], "https://c.example": [other]}
    assert said == {"one-default-login.yaml": "(4 logins of username0 at https://a.example:8443)",
                    "other-default-login.yaml": "(2 logins of someone at https://b.example)"}
    assert (tmp_path / "work" / "withheld.tsv").read_text() == "reserved\thttps://c.example\tusername0\n"


@pytest.mark.security
def test_with_no_bound_a_countable_template_is_tried_however_often_and_the_count_is_said(tmp_path: Path) -> None:
    """S5: with no bound the counts are recorded, uncountable templates are still left out, and a check given the
    numbers its gate showed sends no more than either."""
    held = {"http/v/tomcat-default-login.yaml": raw(POST, rows("clusterbomb", 1, 56)),
            "http/v/pair-default-login.yaml": raw(POST, rows("pitchfork", 3, 3)),
            "http/v/file-default-login.yaml": LEFT["a-file"][0]}
    asked = [("http", "tomcat", "https://a.example", "10.0.0.5:443"), ("http", "tomcat", "https://b.example", "10.0.0.5:443"),
             ("http", "pair", "https://c.example", "10.0.0.6:443"), ("http", "file", "https://d.example", "10.0.0.7:443")]
    tomcat, pair = "http/v/tomcat-default-login.yaml", "http/v/pair-default-login.yaml"
    scanned, said = tries(tmp_path / "none", held, *asked, most="inf")
    assert scanned == {"https://a.example": [tomcat], "https://b.example": [tomcat], "https://c.example": [pair]}
    assert list(said) == ["file-default-login.yaml"]
    work = tmp_path / "none" / "work"
    done = run("ships", str(tmp_path / "none" / "templates"), *(str(work / x) for x in ("may", "may", "groups", "services")), "inf", str(work / "left"))
    assert done.returncode == 0, done.stderr
    assert [(x["endpoint"], x["to-try"], x["logins"], x["of-account"]) for x in map(json.loads, done.stdout.splitlines())] == [
        ("https://a.example", ["tomcat"], 56, 112), ("https://b.example", ["tomcat"], 56, 112), ("https://c.example", ["pair"], 3, 1),
        ("https://d.example", [], 0, 0)]
    scanned, said = tries(tmp_path / "shown", held, *asked, most="56")
    assert scanned == {"https://a.example": [tomcat], "https://c.example": [pair]} and "112 logins" in said["tomcat-default-login.yaml"]
    scanned, said = tries(tmp_path / "each", held, *asked, ("http", "pair,tomcat", "https://e.example", "10.0.0.8:443"), most="inf", each="56")
    assert scanned["https://e.example"] == [pair] and scanned["https://a.example"] == [tomcat]
    assert said["tomcat-default-login.yaml"] == "(59 logins of every account name at https://e.example)"


def test_the_program_reads_the_yaml_of_a_template_as_a_yaml_library_does() -> None:
    text = r'''
# a comment
plain: a value   # and a comment
folded plain: one
  two

  three
quoted: "a \"b\"\tc \x41\u00e9 \
  d
  e"
single: 'it''s # no comment'   # one
literal: |
  one: two

    three # kept
  four

stripped: |-
  one

kept: |+
  one

folded: >
  one
  two

  three
    four
  five
indented: |2
    one
nothing:
list:
- one
-   key: value
    "other key": - no list
- - inner
  - 'more'
-
  late: 1
- |
  text

  more
last: http://a.example/#b:c
'''.replace(": - no list", ": no list")
    assert sends_login.Yaml(text).value(-1) == {key: held if held is not None else "" for key, held
                                            in yaml.load(text, yaml.BaseLoader).items()}
