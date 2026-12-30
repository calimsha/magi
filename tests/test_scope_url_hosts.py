"""URL hosts under the argument-level scope check: where a host ends, what is glued onto it, and how an exec line
keeps a dotted host as bash reads it."""
from fixtures.pod import FakePod
from fixtures.scope import assessed, destinations, scope_check
from fixtures.scope_verdicts import mention_check as _mention_check
from fixtures.scope_verdicts import refusal as _refusal

from magi.exec.extract.tables import Reader
from magi.exec.scope import ScopeCheck


def _noted(sc: ScopeCheck, cmd: str, host: str, reader: Reader = Reader.SCRIPT) -> bool:
    """Whether bash line `cmd` passes with a note that names `host`: a mention."""
    read = assessed(sc, cmd, reader=reader, env={})
    return read.verdict() is None and host in read.note()


def test_a_url_host_ends_at_a_separator_and_what_follows_is_still_scanned():
    """`;`, `,`, `&` and `|` end a URL host; `$`, backticks and `(` stay in the host token."""
    sc = _mention_check()
    sc.bind_pod(FakePod(own={"10.10.15.246"}))
    for cmd in ('curl -s http://10.10.11.5/ --data-urlencode "node=http://10.10.15.246;id"',
                "curl http://10.10.11.5;id", "curl 'http://box.htb&x=1'", "curl http://10.10.15.246|tee out.txt",
                'curl "http://box.htb"&&echo ok', "curl http://user@10.10.15.246;id"):
        assert sc.verdict(cmd, reader=Reader.SCRIPT) is None, cmd
    for cmd, host in (("curl http://10.10.15.246;curl evil.com", "evil.com"),
                      ('curl -d "x=http://10.10.15.246;nc 1.2.3.4 80" http://10.10.11.5/', "1.2.3.4"),
                      ('curl -d "x=http://10.10.15.246;nc evilbox 80" http://10.10.11.5/', "evilbox"),
                      ("curl http://10.10.15.246;nc evilbox 80", "evilbox"),
                      ("curl http://10.10.15.246,evil.com", "evil.com"),
                      ('curl "http://box.htb;x.evil.top/"', "x.evil.top"),
                      ("curl http://10.10.11.5&nc 10.0.0.9 80", "10.0.0.9")):
        v = sc.verdict(cmd, reader=Reader.SCRIPT)
        assert v is not None and v.host == host, (cmd, v)
    for cmd, host in (("curl http://box.htb$H/x", "box.htb$h"), ("curl http://box.htb`id`/x", "box.htb`id`"),
                      ("curl http://box.htb$(printf .evil.com)/x", "box.htb$(printf")):
        v = sc.verdict(cmd, reader=Reader.SCRIPT)
        assert v is not None and v.host == host, (cmd, v)       # an expansion keeps the host one opaque token


def _glued_check() -> ScopeCheck:
    """10.0.0.1 and *.in.test in scope, evil.top out; the single-label `box` is allowed and `denied` denied."""
    rules = [{"host": "box", "action": "allow"}, {"host": "denied", "action": "deny"}]
    return scope_check("host 10.0.0.1", "domain *.in.test", out=["domain evil.top"], rules={"scope_rules": rules})


def test_a_url_host_with_closers_alone_glued_on_is_the_name_it_starts_with_for_every_reader():
    """`)`, a redirection or a closing quote end the name. The text as written counts too where name text,
    a brace or a glob may still extend it."""
    sc = _glued_check()
    readers = ({"reader": Reader.EXEC}, {"reader": Reader.SCRIPT}, {"reader": Reader.TYPED})
    for line in ("x=$(curl -s http://{h})", "(curl -s http://{h})", "curl -s http://{h}>/dev/null",
                 "curl -s http://{h}</dev/null", "x=\"$(wget -qO- 'http://{h}')\"", "curl 'http://{h}'/x",
                 "curl 'http://{h}':8080/x"):
        for kw in readers:
            for h in ("a.in.test", "10.0.0.1", "box"):
                assert sc.verdict(line.format(h=h), env={}, **kw) is None, (line, h, kw)
            for h, blocked in (("www.example.org", ("www.example.org", False)), ("203.0.113.9", ("203.0.113.9", False)),
                               ("evilbox", ("evilbox", False)), ("www.evil.top", ("www.evil.top", True))):
                assert _refusal(sc.verdict(line.format(h=h), env={}, **kw)) == blocked, (line, h, kw)
    for src in ("r = requests.get('http://{h}')", "s = '(see http://{h}).'", "s = '[x](http://{h})'",
                "d = {{\"u\": \"http://{h}\"}}"):
        for h in ("a.in.test", "10.0.0.1", "box"):
            assert sc.verdict(src.format(h=h), reader=Reader.PROGRAM) is None, (src, h)
        for h, blocked in (("www.example.org", ("www.example.org", False)), ("www.evil.top", ("www.evil.top", True))):
            assert _refusal(sc.verdict(src.format(h=h), reader=Reader.PROGRAM)) == blocked, (src, h)
    body = "curl -d '{{\"u\":\"http://{h}\"}}' http://10.0.0.1/"
    for kw in ({"reader": Reader.SCRIPT}, {"reader": Reader.EXEC}):
        assert sc.verdict(body.format(h="a.in.test"), env={}, **kw) is None
        assert _noted(sc, body.format(h="www.example.org"), "www.example.org", **kw)
        assert _refusal(sc.verdict(body.format(h="www.evil.top"), env={}, **kw)) == ("www.evil.top", True)
    for kw in readers:
        assert sc.verdict("x=$(curl -s http://a.in.test).example.org", env={}, **kw) is None, kw
        assert _refusal(sc.verdict("x=$(curl -s http://www.evil.top).in.test", env={}, **kw)) == ("www.evil.top", True), kw
    for cmd, host in (("curl 'http://a.in.test)x'", "a.in.test)x"), ("curl http://a.in.test{,.example.org}", "a.in.test.example.org"),
                      ("curl http://10.0.0.1*", "10.0.0.1*"), ("curl 'http://a.in.test'\".example.org\"",
                                                               "a.in.test'\".example.org\"")):
        for kw in readers:
            assert _refusal(sc.verdict(cmd, env={}, **kw)) == (host, False), (cmd, kw)
    assert _refusal(sc.verdict('u = "http://10.0.0.1" ".example.org"', reader=Reader.PROGRAM)) == ('10.0.0.1"', False)


def test_a_quoted_url_whose_shell_word_ends_at_its_quote_names_its_host_alone():
    """On a bash line a continuation or the next argument joins nothing on; in program source a literal
    still joins to a `+` or another literal."""
    sc = _glued_check()
    for line in ("curl -s 'https://{h}' \\\n  -I", "curl -s \"https://{h}/x\" \\\n  -o out.html",
                 "for u in \\\n  \"https://{h}\" \\\n  \"https://{h}/b\"; do curl -sI \"$u\"; done",
                 "x=$(curl -s 'https://{h}' \\\n  -k)"):
        for kw in ({"reader": Reader.EXEC}, {"reader": Reader.SCRIPT}):
            assert sc.verdict(line.format(h="a.in.test"), env={}, **kw) is None, (line, kw)
            for h, blocked in (("www.example.org", ("www.example.org", False)), ("www.evil.top", ("www.evil.top", True))):
                assert _refusal(sc.verdict(line.format(h=h), env={}, **kw)) == blocked, (line, h, kw)
    for src, host in (('u = "http://10.0.0.1" + path', '10.0.0.1"'), ('u = "http://10.0.0.1" \\\n    ".example.org"',
                                                                      '10.0.0.1"')):
        assert _refusal(sc.verdict(src, reader=Reader.PROGRAM)) == (host, False), src


def test_a_single_label_url_host_glued_to_more_name_text_is_also_the_text_as_written():
    """A host opening with no letter, digit, `_` or `-` is a placeholder. A scheme no table calls a network
    one (`myapp://`) counts for a dotted name, a tool's URL argument or a value traced there."""
    import ipaddress

    from magi.exec.extract import KNOWN_TLDS
    sc = _glued_check()
    for src, host in (("x = 'http://evilbox*/'", "evilbox"), ("x = 'http://evilbox):'", "evilbox"),
                      ("x = 'http://evilbox(a)/'", "evilbox(a)"), ("x = 'http://evilbox>/'", "evilbox"),
                      ("x = 'http://evilbox}'", "evilbox"), ("x = 'http://evilbox!'", "evilbox"),
                      ('x = "http://evilbox" + path', "evilbox"), ("s = '{\"u\":\"http://evilbox\"}'", "evilbox"),
                      ('x = "http://app_db:5432/"', "app_db"), ('x = f"http://web{n}:8080/"', "web{n}"),
                      ("x = 'http://evil.com):'", "evil.com"), ("x = 'http://127.0.0.1*'", "127.0.0.1*"),
                      ("x = 'http://testserver/'", "testserver"), ('x = f"http://box{n}:8080/"', "box{n}")):
        assert _refusal(sc.verdict(src, reader=Reader.PROGRAM)) == (host, False), src
    for cmd, host in (("curl http://evilbox)", "evilbox"), ("wget 'http://evilbox*/'", "evilbox"),
                      ("x=$(curl -s http://evilbox)", "evilbox"), ("(curl -s http://evilbox)", "evilbox"),
                      ("curl -s http://evilbox>/dev/null", "evilbox"), ("curl \"http://evilbox\"'/x'", "evilbox"),
                      ("curl myapp://flag", "flag"), ('curl http://ev"il"box/', 'ev"il"box'),
                      ("curl http://web_1:8080/", "web_1"), ("curl http://10.0.0.9)", "10.0.0.9"),
                      ("curl 'http://box)x'", "box)x"), ("curl 'http://box).evil.com'", "box).evil.com"),
                      ('curl http://bo"x"y/', 'bo"x"y')):
        assert _refusal(sc.verdict(cmd, reader=Reader.SCRIPT, env={})) == (host, False), cmd
    for cmd in ("curl http://box", "curl http://box).evil.com", "curl http://box:80/x", "curl 'http://box?x=1'",
                "curl http://box#f", "curl -d '{\"a\":{\"u\":\"http://box\"}}' http://10.0.0.1/", "wget 'http://box*/'",
                "x=$(curl -s http://localhost)", "curl -d '{\"url\":\"http://localhost\"}' http://10.0.0.1/api"):
        assert sc.verdict(cmd, reader=Reader.SCRIPT, env={}) is None, cmd
    for src in ("s = '[x](http://box/)'", "s = 'see http://box.'", "s = 'see http://box, then'",
                'x = "http://box/" + path', "s = '<http://box>'", "s = '**http://box**'", 'r = re.match(r"^http://box$", u)'):
        assert sc.verdict(src, reader=Reader.PROGRAM) is None, src
    assert _noted(sc, "curl -d '{\"u\":{\"v\":\"http://evilbox\"}}' http://10.0.0.1/", "evilbox")
    assert _refusal(sc.verdict("x=$(curl -s http://denied)", reader=Reader.SCRIPT, env={})) == ("denied", True)
    undeclared = sc.verdict("x = 'http://evilbox(a)/'", reader=Reader.PROGRAM).undeclared   # type: ignore[union-attr]
    assert [u.host for u in undeclared] == ["evilbox(a)", "evilbox"]
    for src in ('x = f"http://{host}:{port}/"', 'x = "http://%s:%d/" % (h, p)', 'x = "http://{}/".format(h)',
                "x = 'http://' + host", "x = 'http://<ip>/'", "x = 's3://bucket)/k'", "x = 'file://host)/etc/passwd'",
                "x = 'myapp://victim0001/cb'"):
        assert sc.verdict(src, reader=Reader.PROGRAM) is None, src
    assert sc.verdict("call '{\"params\":{\"uri\":\"myapp://flag\"}}' | head", reader=Reader.SCRIPT, env={}) is None
    for src, host in (("x = 'redis://evilbox:6379/0'", "evilbox"), ("x = 'postgresql+psycopg2://evilbox/db'", "evilbox"),
                      ("x = 'myapp://evil.com/cb'", "evil.com")):
        assert _refusal(sc.verdict(src, reader=Reader.PROGRAM)) == (host, False), src
    assert _refusal(sc.verdict("U=myapp://flag; curl $U", reader=Reader.SCRIPT, env={})) == ("flag", False)
    tl = set(KNOWN_TLDS)
    for code, hosts in (('u = "http://h):80/x"\n', ["h"]), ('u = "http://evil_box/"\n', ["evil_box"]),
                        ('u = "http://db)host/"\n', ["db)host", "db"]), ('u = f"http://web{n}/"\n', ["web{n}", "web"]),
                        ('u = "http://web$i/"\n', ["web$i"]), ('u = "http://a@evilbox)@b/"\n', ["evilbox", "b"]),
                        ('u = "http://evil.top):80/x"\n', ["evil.top"]), ('u = "http://evil.top*/"\n', ["evil.top*"]),
                        ('u = "http://box).evil.top/"\n', ["box).evil.top", "box"])):
        assert destinations(code, tl, reader=Reader.PROGRAM) == ([], hosts), code
    assert destinations("x=$(curl -s http://167772169)", tl) == ([("10.0.0.9", ipaddress.ip_network("10.0.0.9"))], [])
    for code in ('u = f"http://{host}:{port}/"\n', 'u = "http://%s/" % h\n', 'u = "http://" + h\n', 'u = "http://<ip>/"\n',
                 'u = "s3://bucket)/k"\n', 'u = "file://host)/x"\n'):
        assert destinations(code, tl, reader=Reader.PROGRAM) == ([], []), code


def test_a_url_host_a_closer_ends_is_also_the_name_before_it():
    """A `)`, `<`, `>`, quote or backtick ends the name for the shell, so an in-scope suffix after it hides
    nothing. A dotted host with a template field has no such second reading."""
    sc = _glued_check()
    for cmd, blocked in (("echo $(curl -s http://evilbox).in.test", ("evilbox", False)),
                         ("x=`curl -s http://evilbox`.in.test", ("evilbox", False)),
                         ("x=$(curl -s http://evilbox).invalid", ("evilbox", False)),
                         ("curl -s http://evil.com>.in.test", ("evil.com", False)),
                         ("x=$(curl -s http://evil.com).invalid", ("evil.com", False)),
                         ("x=$(curl -s http://167772169)", ("10.0.0.9", False)),
                         ("x=$(curl -s http://www.evil.top)", ("www.evil.top", True)),
                         ("echo $(curl -s http://www.evil.top).in.test", ("www.evil.top", True))):
        assert _refusal(sc.verdict(cmd, reader=Reader.SCRIPT, env={})) == blocked, cmd
    for src, blocked in (('x = requests.get("http://evil.com").in.test', ("evil.com", False)),
                         ('x = "http://www.evil.top" + path', ("www.evil.top", True))):
        assert _refusal(sc.verdict(src, reader=Reader.PROGRAM)) == blocked, src
    assert sc.verdict('x = f"http://api{n}.in.test/"', reader=Reader.PROGRAM) is None
    assert sc.verdict("x=$(curl -s http://167772161)", reader=Reader.SCRIPT, env={}) is None           # 10.0.0.1 as an integer
    assert sc.verdict("curl http://a.in.test/ http://b.in.test:8080/x", reader=Reader.SCRIPT, env={}) is None


def test_a_quoted_url_host_in_scope_and_a_placeholder_in_program_text_pass():
    """The quote, escape or `$'…'` run may open the host or close the scheme."""
    sc = _glued_check()
    for cmd in ('curl http://"box"/', "curl http://'box'/x", "curl http://\\box/", 'curl "http://"box/',
                'curl http://"localhost"/', "python3 -c 'u = \"http://\" + h'",
                "cat > x.py <<EOF\nu = \"http://\" + host\nv = f\"http://{host}/\"\nw = \"http://%s/\" % h\ny = 'http://'+h\nEOF",
                'echo "usage: http://<ip>/ or http://{host}/"'):
        assert sc.verdict(cmd, reader=Reader.SCRIPT, env={}) is None, cmd
        assert sc.verdict(cmd, reader=Reader.TYPED, env={}) is None, cmd
    for src in ('x = "http://" + host', "x = 'http://' + h", 'x = f"http://{host}/"', 'x = "http://%s/" % h',
                'x = "http://<ip>/"', 'x = "http://{host}/"', "s = 'see http://<ip>/ or http://{host}/'"):
        assert sc.verdict(src, reader=Reader.PROGRAM) is None, src


def test_a_url_host_variable_is_traced_however_the_url_is_quoted():
    """The quote may open the host, close the scheme or enclose the whole URL; the port is no part of the host."""
    sc = _glued_check()
    for cmd in ('H=evilbox; curl "http://"$H/x', 'H=evilbox; curl http://"$H"/',
                'for h in 10.0.0.1 evilbox; do curl -s "http://"$h/; done', 'H=evilbox; curl "http://$H/"',
                'H=evilbox; curl "http://${H}:8080/x"', 'H=evilbox; wget http://"$H"/',
                'H=evilbox; P=$(cat port); curl http://"$H":${P}/', 'H=evilbox; curl "http://$H:$PORT/"'):
        assert _refusal(sc.verdict(cmd, reader=Reader.SCRIPT, env={})) == ("evilbox", False), cmd
    v6 = 'V6=2001:db8::bad; P=$(cat port); curl "http://[${V6}]:${P}/"'       # the port is no part of the host
    assert _refusal(sc.verdict(v6, reader=Reader.SCRIPT, env={})) == ("2001:db8::bad", False), v6
    for cmd in ('H=10.0.0.1; curl "http://"$H":8080/x"', 'for h in 10.0.0.1 box; do curl -s "http://"$h/; done',
                'H=a; curl http://"$H".in.test/', 'T=10.0.0.1; curl -H "Host: x" "http://"${T}"/api"',
                'H=10.0.0.1; curl http://"$H"/', 'H=10.0.0.1; curl "http://$H/"', 'H=10.0.0.1; curl "http://${H}:8080/x"',
                'H=10.0.0.1; wget http://"$H"/', 'H=10.0.0.1; P=$(cat port); curl http://"$H":${P}/',
                'H=10.0.0.1; curl "http://$H:$PORT/"'):
        assert sc.verdict(cmd, reader=Reader.SCRIPT, env={}) is None, cmd
