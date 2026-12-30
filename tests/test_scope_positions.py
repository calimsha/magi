"""The two tiers of a destination on a line bash runs, in a program's source and on a typed line (ADR-0040): a
contact, where a program takes a destination, is decided whole; a mention, anywhere else, is refused only when
it is excluded or held back, and noted when it is merely undeclared, a link-local address too."""
from fixtures.pod import PodNet
from fixtures.scope import assessed, scope_check

from magi.engagement.models import ScopeEntry
from magi.exec.extract.assembly import found
from magi.exec.extract.tables import Reader
from magi.exec.extract.walk import walk
from magi.exec.scope import Assessment, ScopeCheck, assess

NAME, ADDRESS, LINK = "third.test", "203.0.113.9", "169.254.169.254"      # undeclared
OUT = {NAME: "x.evil.top", ADDRESS: "198.51.100.9"}          # what the scope excludes, in each one's place
# Each mention position: (a line that names an undeclared token there, the token, the same token in a contact position).
# The first are a comment and what a printer prints, set aside on the line an exec call hands bash.
PRINTED = (
    ("x=$(id)  # then http://third.test/x", NAME, "x=$(id); curl http://third.test/x"),
    ("echo 'see third.test'; x=$(date)", NAME, "echo 'see third.test' | xargs nc"),
    ("grep -rn 203.0.113.9 notes/ | head; y=$(id)", ADDRESS, "grep -rhn 203.0.113.9 notes/ | xargs -n1 nmap"),
    ("echo \"hits: $(grep -c third.test notes.md)\"; y=$(id)", NAME, "nc $(grep -o third.test notes.md) 80"),
)
MENTIONS = (
    *PRINTED,
    ("curl -d '{\"cb\":\"http://third.test/x\"}' http://10.0.0.1/api", NAME, "curl -d x=1 http://third.test/x"),
    ("curl --data-urlencode 'next=http://203.0.113.9/' http://10.0.0.1/", ADDRESS, "curl --url http://203.0.113.9/"),
    ("curl -H 'Origin: https://third.test' http://10.0.0.1/", NAME, "curl -H 'Origin: a' http://10.0.0.1/ third.test"),
    ("curl -H 'Host: third.test' http://10.0.0.1/", NAME, "curl -H 'Host: a' http://third.test/"),
    ("sqlmap -u http://10.0.0.1/ --host third.test", NAME, "sqlmap -u http://third.test/ --host a"),
    ("http http://10.0.0.1/ Host:third.test url=http://third.test/", NAME, "http --timeout 9 http://third.test/ Host:a"),
    ("curl -e http://third.test/ -A 'bot (+http://third.test/bot)' http://10.0.0.1/", NAME, "curl -x third.test:3128 http://10.0.0.1/"),
    ("curl -u third.test:pw -o out.third.test http://10.0.0.1/", NAME, "curl -o out.bin third.test"),
    ("curl -F 'site=third.test' http://10.0.0.1/upload", NAME, "curl -F a=b --connect-to ::third.test:80 http://10.0.0.1/"),
    ("curl 'http://10.0.0.1/fetch?url=http://third.test/'", NAME, "curl 'http://third.test/fetch?url=http://10.0.0.1/'"),
    ("curl http://10.0.0.1/proxy/203.0.113.9/x", ADDRESS, "curl http://10.0.0.1/ http://203.0.113.9/x"),
    ("T=http://10.0.0.1; curl \"$T/fetch?ip=203.0.113.9\"", ADDRESS, "D=a.in.test; U=b; ./poc \"$D/$U:pw@203.0.113.9\""),
    ("git commit -m 'talk to third.test later'", NAME, "git clone https://third.test/r.git"),
    ("./report.sh 'checked 203.0.113.9 and the rest'", ADDRESS, "./report.sh 203.0.113.9"),
    ("mytool '{\"host\":\"third.test\"}'", NAME, "mytool --host=third.test"),
    ("curl -H 'X-Forwarded-For: 203.0.113.9' http://10.0.0.1/", ADDRESS, "curl http://203.0.113.9/"),
    ("curl -H 'Host: 203.0.113.9' http://10.0.0.1/", ADDRESS, "curl --proxy 203.0.113.9 http://10.0.0.1/"),
)


# Each mention position of a program's source: (a source that names an undeclared token there, the token, the same
# token in a contact position of a source).
SOURCE_MENTIONS = (
    ("# see http://third.test/x\nprint(1)\n", NAME, "urlopen('http://third.test/x')\n"),
    ('"""Fetch http://third.test/x first."""\nimport os\n', NAME, 'u = """http://third.test/x"""\n'),
    ('def f(a,\n      b) -> int:\n    """Talks to 203.0.113.9 first."""\n    return 1\n', ADDRESS,
     "s.connect(('203.0.113.9', 80))\n"),
    ("print('== third.test messages ==')\n", NAME, "socket.create_connection(('third.test', 80))\n"),
    ("log(f'connect to third.test now')\n", NAME, 'h = "third.test:443"\n'),
    ("x = 1  # XStream 203.0.113.9 default\n", ADDRESS, "x = 'XStream 203.0.113.9 probe'\n"),
    ("get(u, headers={'Host': 'third.test', 'X-Forwarded-Host': 'third.test', 'Origin': 'http://third.test'})\n", NAME,
     "connect({'host': 'third.test'})\n"),
    ("r.headers['Host'] = '203.0.113.9'\nr.add_header('Referer', 'http://203.0.113.9/')\n", ADDRESS, "url.URL{Host: '203.0.113.9'}\n"),
    ("s.send(b'GET / HTTP/1.1\\r\\nHost: 203.0.113.9\\r\\n\\r\\n')\n", ADDRESS, "s.send(b'GET http://203.0.113.9/ HTTP/1.1')\n"),
    ("/* see http://third.test/x */\nint main(void) { return 0; }\n", NAME, '#define URL "http://third.test/x"\n'),
)
# Each mention position of a typed line, which a shell or a program reads: (the line, the token, the token in a
# contact position of one of those readings).
TYPED_MENTIONS = (
    ("echo see third.test now", NAME, "echo 'see http://third.test/x'"),
    ("grep -n \"route\\|app.third.test\" app.py", "app.third.test", "mytool app.third.test"),
    ("./q.sh \"SELECT x FROM third.test\"", NAME, "./q.sh third.test"),
    ("$m=Get-X; \"$g :: \" + (($m.third.test) -join ',')", "m.third.test", "Test-Connection m.third.test"),
    ("./q.sh \"see o.third.test now\"", "o.third.test", "requests.get('http://o.third.test/')"),
)


def _check() -> ScopeCheck:
    return scope_check("host 10.0.0.1", "domain *.in.test", out=["domain evil.top", "host 198.51.100.9"])


def _read(line: str, reader: Reader = Reader.EXEC) -> Assessment:
    """What `line` names against `_check`'s scope, read as `reader` reads it."""
    sc = _check()
    return assess(found(walk(line), reader, {}, sc.tlds), sc)


def _excluded(text: str, token: str) -> str:
    return text.replace(token, OUT[token] if token in OUT else token.replace("third.test", "evil.top"))


def test_in_program_source_an_identifier_a_comment_a_docstring_or_prose_mentions_and_a_literal_host_is_a_contact():
    """A URL or address outside literals and comments is a contact too: a language may take a bare word."""
    sc = _check()
    assert assessed(sc, "x = m.name\nprint(o.third.test)\n", reader=Reader.PROGRAM, env={}).verdict() is None
    for source, token, contact in SOURCE_MENTIONS:
        read = assessed(sc, source, reader=Reader.PROGRAM, env={})
        assert read.verdict() is None and token in read.note(), (source, read.verdict())
        v = sc.verdict(contact, reader=Reader.PROGRAM, env={})
        assert v is not None and (v.host, v.explicit) == (token, False), (contact, v)
        v = sc.verdict(_excluded(source, token), reader=Reader.PROGRAM, env={})
        assert v is not None and v.explicit and v.host == _excluded(token, token), (source, v)
        link = assessed(sc, source.replace(ADDRESS, LINK), reader=Reader.PROGRAM, env={})
        assert link.verdict() is None and (token != ADDRESS or LINK in link.note()), (source, link.verdict())
    for bare, token in (("Invoke-WebRequest -Uri http://third.test/x\n", NAME), ("spawn nc 203.0.113.9 80\n", ADDRESS),
                        ("<a xmlns=\"http://ns.in.test/x\">http://third.test/</a>\n", NAME)):   # a language's bare word
        v = sc.verdict(bare, reader=Reader.PROGRAM, env={})
        assert v is not None and v.host == token, (bare, v)


def test_a_comment_in_program_source_owns_the_quoted_text_in_it():
    """A `#` inside a literal starts no comment, and a preprocessor's directive is none either."""
    sc = _check()
    for source in ('# See "https://third.test/help"\nprint(1)\n', "x = 1  # see 'http://third.test/x' first\n",
                   '// fetch "http://third.test/x" later\nint x;\n', '/* "http://third.test/x" */\nint x;\n',
                   "# don't fetch \"http://third.test/x\"\nprint(1)\n"):
        read = assessed(sc, source, reader=Reader.PROGRAM, env={})
        assert read.verdict() is None and NAME in read.note(), (source, read.verdict())
        v = sc.verdict(_excluded(source, NAME), reader=Reader.PROGRAM, env={})
        assert v is not None and v.explicit and v.host == OUT[NAME], (source, v)
    for source in ('# See the docs\nurlopen("https://third.test/help")\n', '#define H "http://third.test/x"\n',
                   "# it's here\nu = 'http://third.test/x'\n", "s = '# see http://third.test/x'\n"):
        v = sc.verdict(source, reader=Reader.PROGRAM, env={})
        assert v is not None and (v.host, v.explicit) == (NAME, False), (source, v)


def test_a_typed_line_mentions_only_where_neither_its_shell_nor_its_literals_put_a_contact():
    """A typed line is read as a command line and as a program's source, and either reading can make a contact.
    What follows a `#` counts, since a shell may read it as a word."""
    sc = _check()
    for line, token, contact in TYPED_MENTIONS:
        read = assessed(sc, line, reader=Reader.TYPED, env={})
        assert read.verdict() is None and token in read.note(), (line, read.verdict())
        v = sc.verdict(contact, reader=Reader.TYPED, env={})
        assert v is not None and (v.host, v.explicit) == (token, False), (contact, v)
        v = sc.verdict(_excluded(line, token), reader=Reader.TYPED, env={})
        assert v is not None and v.explicit and v.host == _excluded(token, token), (line, v)
    for line in ("true  # curl http://third.test/x", "echo hi #x; nc third.test 80", "x=1 # see third.test"):
        v = sc.verdict(line, reader=Reader.TYPED, env={})
        assert v is not None and v.host == NAME, (line, v)
    printed = assessed(sc, f"echo {LINK}", reader=Reader.TYPED, env={})
    assert printed.verdict() is None and LINK in printed.note(), printed.verdict()


def test_an_undeclared_mention_is_noted_and_its_contact_and_excluded_twins_are_refused():
    """On an exec line, what `PRINTED` holds is set aside: an excluded name there is noted, not refused."""
    sc = _check()
    for line, token, contact in MENTIONS:
        for kw in ({"reader": Reader.SCRIPT}, {"reader": Reader.EXEC}):
            aside = kw["reader"] is Reader.EXEC and any(line == printed for printed, _, _ in PRINTED)
            read = assessed(sc, line, env={}, **kw)
            assert read.verdict() is None and (aside or token in read.note()), (line, kw, read.verdict())
            v = sc.verdict(contact, env={}, **kw)
            assert v is not None and (v.host, v.explicit) == (token, False), (contact, kw, v)
            read = assessed(sc, line.replace(token, OUT[token]), env={}, **kw)
            v = read.verdict()
            assert OUT[token] in read.note() and (v is None) == aside, (line, kw, v)
            assert v is None or (v.host, v.explicit) == (OUT[token], True), (line, kw, v)


def test_a_plainly_written_command_to_an_undeclared_host_is_refused_whatever_tool_runs_it():
    """Holds for a tool no table gives a row, and for an option its row does not hold."""
    sc = _check()
    for line, token in (
            ("hydra -l admin -P pw.txt third.test ssh", NAME), ("hydra -l admin -P pw.txt ssh://203.0.113.9", ADDRESS),
            ("nikto -h http://third.test/", NAME), ("nikto -host=third.test", NAME),
            ("nxc smb 203.0.113.9 -u a -p b", ADDRESS), ("nxc winrm third.test -u a -p b -x whoami", NAME),
            ("sqlmap -u 'http://third.test/item?id=1' --batch", NAME), ("sqlmap --url=http://203.0.113.9/?id=1", ADDRESS),
            ("certipy find -u a@in.test -p x -dc-ip 203.0.113.9", ADDRESS), ("certipy req -target third.test -ca CA", NAME),
            ("impacket-psexec in.test/u:pw@203.0.113.9", ADDRESS), ("GetNPUsers.py third.test/ -no-pass", NAME),
            ("mytool --target=third.test", NAME), ("mytool --rhost 203.0.113.9:445", ADDRESS),
            ("mytool admin@203.0.113.9", ADDRESS), ("mytool //203.0.113.9/share", ADDRESS),
            ("curl --resolve app.in.test:443:203.0.113.9 https://app.in.test/", ADDRESS),
            ("msfconsole -q -x 'use exploit/x; set RHOSTS 203.0.113.9; run'", ADDRESS),
            ("T=third.test; mytool $T", NAME), ("export RHOST=203.0.113.9; mytool", ADDRESS),
            ("CMD='mytool --to third.test --port 80'; $CMD", NAME),
            ("for h in third.test 10.0.0.1; do mytool $h; done", NAME),
            ("unbuffer python3 -c 'import socket; socket.create_connection((\"203.0.113.9\", 80))'", ADDRESS),
            ("$TOOL -t \"http://third.test/x\"", NAME), ("java -jar t.jar jdbc:mysql://third.test:3306/db", NAME)):
        for kw in ({"reader": Reader.SCRIPT}, {"reader": Reader.EXEC}):
            v = sc.verdict(line, env={}, **kw)
            assert v is not None and (v.host, v.explicit) == (token, False), (line, kw, v)
            v = sc.verdict(line.replace(token, OUT[token]), env={}, **kw)
            assert v is not None and (v.host, v.explicit) == (OUT[token], True), (line, kw, v)


def test_the_powershell_nxc_hands_its_target_is_a_command_line_whose_hosts_are_contacts():
    """nxc's `-X` is read as `-x` is; a variable's member standing alone names no host."""
    sc = _check()
    nxc = "nxc winrm 10.0.0.1 -u a -H 00 -X "
    for value, host in (("'Test-Connection third.test'", "third.test"),
                        ("'Test-Connection \"$x.third.test\"'", "x.third.test"),
                        ("'Test-Connection $x.third.test:80'", "x.third.test"),
                        ("'Get-Content \\\\$x.third.test\\share'", "x.third.test"),
                        ("'# \"\n\"$x.third.test\"'", "x.third.test")):
        for kw in ({"reader": Reader.SCRIPT}, {"reader": Reader.EXEC}):
            v = sc.verdict(nxc + value, env={}, **kw)
            assert v is not None and (v.host, v.explicit) == (host, False), (value, kw, v)
            v = sc.verdict(nxc + value.replace("third.test", "evil.top"), env={}, **kw)
            assert v is not None and v.explicit and v.host.endswith("evil.top"), (value, kw, v)
    for kw in ({"reader": Reader.SCRIPT}, {"reader": Reader.EXEC}):
        assert sc.verdict(nxc + "'foreach($x in $f){ \"### $($x.Name)\" }'", env={}, **kw) is None, kw


def test_a_value_its_command_never_contacts_is_a_mention_an_exclusion_in_which_is_refused():
    """The tables say which values a command never contacts; a link-local address there is noted too."""
    sc = _check()
    for line, token in (("osslsigncode sign -in a -out b -i https://www.third.test/", "www.third.test"),
                        ("osslsigncode sign -in a -out b -n 'App third.test'", NAME),
                        ("tshark -r c.pcap -T fields -e x.third.test", "x.third.test"),
                        ("curl -s -c jar.third.test http://10.0.0.1/", "jar.third.test"),
                        ("ping -c 1 -I 203.0.113.9 10.0.0.1", ADDRESS), ("nc -s 203.0.113.9 10.0.0.1 80", ADDRESS),
                        ("ssh -o IdentityFile=key.third.test 10.0.0.1 id", "key.third.test"),
                        ("ip route get 203.0.113.9", ADDRESS)):
        out = line.replace(ADDRESS, OUT[ADDRESS]).replace("third.test", "evil.top")
        for kw in ({"reader": Reader.SCRIPT}, {"reader": Reader.EXEC}):
            read = assessed(sc, line, env={}, **kw)
            assert read.verdict() is None and token in read.note(), (line, kw, read.verdict())
            v = sc.verdict(out, env={}, **kw)
            assert v is not None and v.explicit and v.host == token.replace(ADDRESS, OUT[ADDRESS]).replace(
                "third.test", "evil.top"), (out, kw, v)
            link = assessed(sc, line.replace(ADDRESS, LINK), env={}, **kw)
            assert link.verdict() is None and (token != ADDRESS or LINK in link.note()), (line, kw, link.verdict())


def test_a_lookups_operands_start_no_tool_and_an_unquoted_header_ends_at_its_blank_on_a_typed_line():
    """A lookup's operand is a name even where a shell takes a `#` for a word.
    A spoofable header's unquoted value ends at the blank; a quoted one is the client's text to the closing quote."""
    for line in ("which ping # local command", "which nc curl # nc dbhost 80", "command -v nmap  # scan dbhost next"):
        assert _read(line, Reader.TYPED).verdict() is None, line
    for line, host in (("ping dbhost # local command", "dbhost"), ("true # ping dbhost", "dbhost"),
                       ("which ping; ping dbhost", "dbhost"), ("which ping | xargs -I{} nc dbhost 80", "dbhost"),
                       ("curl -H X-Forwarded-For:127.0.0.1 http://203.0.113.9/admin", ADDRESS),
                       ("curl -H \"X-Real-IP\":127.0.0.1 http://203.0.113.9/admin", ADDRESS)):
        v = _read(line, Reader.TYPED).verdict()
        assert v is not None and v.host == host, (line, v)
    for line in ("curl -H 'X-Forwarded-For: 127.0.0.1, 203.0.113.9' http://10.0.0.1/",
                 "h = {\"X-Forwarded-For\": \"127.0.0.1, 203.0.113.9\"}", "X-Forwarded-For: 203.0.113.9",
                 "curl -H X-Forwarded-For:203.0.113.9 http://10.0.0.1/"):
        read = _read(line, Reader.TYPED)
        assert read.verdict() is None and ADDRESS in read.note(), (line, read.verdict())


def test_a_value_its_command_never_contacts_reads_the_same_on_a_typed_line():
    sc = _check()
    for line, token, contact in (("ip route get 203.0.113.9", ADDRESS, "ping -c 1 203.0.113.9"),
                                 ("tshark -r c.pcap -T fields -e x.third.test", "x.third.test", "nc x.third.test 80"),
                                 ("curl -s -c jar.third.test http://10.0.0.1/", "jar.third.test",
                                  "curl -s http://jar.third.test/"),
                                 ("ping -c 1 -I 203.0.113.9 10.0.0.1", ADDRESS, "ping -c 1 203.0.113.9"),
                                 ("nc -s 203.0.113.9 10.0.0.1 80", ADDRESS, "nc 203.0.113.9 80"),
                                 ("ssh -o IdentityFile=key.third.test 10.0.0.1 id", "key.third.test",
                                  "ssh key.third.test id")):
        read = assessed(sc, line, reader=Reader.TYPED, env={})
        assert read.verdict() is None and token in read.note(), (line, read.verdict())
        v = sc.verdict(contact, reader=Reader.TYPED, env={})
        assert v is not None and (v.host, v.explicit) == (token, False), (contact, v)
        out = token.replace(ADDRESS, OUT[ADDRESS]).replace("third.test", "evil.top")
        v = sc.verdict(line.replace(token, out), reader=Reader.TYPED, env={})
        assert v is not None and v.explicit and v.host == out, (line, v)
    route = assessed(sc, f"ip route get {LINK}", reader=Reader.TYPED, env={})
    assert route.verdict() is None and LINK in route.note(), route.verdict()


def test_what_a_mention_command_prints_is_a_contact_where_a_reader_takes_it():
    """Readers: a pipe, a substitution, a file named again, another command's line, a redefined word.
    A here-doc's body counts too."""
    sc = _check()
    for line in ("echo third.test | xargs nc", "echo third.test | sort -u | while read h; do nc $h 80; done",
                 "printf '%s\\n' third.test | sh", "grep -o third.test notes | tee hosts.txt; nmap -iL hosts.txt",
                 "H=$(echo third.test); nc $H 80", "nmap $(echo third.test)", "for h in $(echo third.test); do nc $h 80; done",
                 "echo third.test > u.txt; wget -i u.txt", "echo third.test > \"$F\"; x=$(date)",
                 "bash -c 'echo third.test'", "ssh 10.0.0.1 'grep third.test /var/log/x'",
                 "echo() { nc \"$@\"; }; echo third.test 80", "alias grep=nc; grep third.test 80; x=$(id)",
                 "cat <<EOF | sh\nnc third.test 80\nEOF", "xargs -n1 nc <<EOF\nthird.test\nEOF"):
        v = sc.verdict(line, reader=Reader.SCRIPT, env={})
        assert v is not None and (v.host, v.explicit) == (NAME, False), (line, v)
    for line in ("grep -o third.test notes | tee hosts.txt", "echo third.test > u.txt; wget -i v.txt"):
        assert _read(line).verdict() is None, line               # a file nothing on the line reads
    # a command that is no mention command prints its argument too: its pieces are contacts where a list reader, a
    # shell or an interpreter takes what its pipes carry, and mentions where a filter does
    for line in ("jq -rn '\"third.test\"' | xargs nc", "mytool 'run on third.test' | sort | sh",
                 "awk 'BEGIN { print \"third.test 80\" }' | while read h p; do nc $h $p; done"):
        v = sc.verdict(line, reader=Reader.SCRIPT, env={})
        assert v is not None and (v.host, v.explicit) == (NAME, False), (line, v)
    for line in ("jq -rn '\"see third.test\"' | head -3", "mytool 'run on third.test' | sort | tee out.txt"):
        read = assessed(sc, line, reader=Reader.SCRIPT, env={})
        assert read.verdict() is None and NAME in read.note(), line


def test_a_printers_operand_is_aside_whatever_else_the_line_does_unless_the_line_defines_the_printer():
    """In a script, whose output its caller may read, the operand is a mention: refused when excluded.
    A printer the line redefines as a function or alias has no row."""
    for line in ("export PATH=$PATH:/opt/x; echo third.test", ". ./env.sh; grep third.test notes",
                 "f() { id; }; echo third.test", "x=$(id); echo third.test", "echo \"third.test $(date)\" | sort"):
        read = _read(line)
        assert read.verdict() is None and not read.note(), (line, read.verdict(), read.note())
        for named, token in ((line.replace(NAME, f"http://{NAME}/x"), NAME), (_excluded(line, NAME), OUT[NAME])):
            read = _read(named)
            assert read.verdict() is None and token in read.note(), (named, read.verdict())
        for named in (line, line.replace(NAME, f"http://{NAME}/x")):
            read = _read(named, Reader.SCRIPT)
            assert read.verdict() is None and NAME in read.note(), (named, read.verdict())
        v = _read(_excluded(line, NAME), Reader.SCRIPT).verdict()
        assert v is not None and v.explicit and v.host == OUT[NAME], (line, v)
    for line in ("echo() { nc \"$@\"; }; echo third.test 80", "function grep { nc \"$@\"; }; grep third.test 80",
                 "alias which=nc\nwhich third.test 80", "trap 'nc third.test 80' EXIT; echo ok",
                 "echo $(nc third.test 80)", "for h in $(nc third.test 80); do echo $h; done",
                 "echo x > /dev/tcp/third.test/80", "grep x f > >(nc third.test 80)"):
        v = _read(line).verdict()
        assert v is not None and (v.host, v.explicit) == (NAME, False), (line, v)
    for line in ("x=$(id)  # then http://x.evil.top/x", "echo 'see x.evil.top'; x=$(date)"):
        read = _read(line)
        assert read.verdict() is None and "x.evil.top" in read.note(), (line, read.verdict())
    v = _read("x=$(id); curl -d 'u=http://x.evil.top/' http://10.0.0.1/").verdict()
    assert v is not None and v.explicit, v


def test_a_name_decoded_from_url_escapes_has_the_tier_of_the_place_it_is_decoded_from():
    """In a URL's path or query it is a mention; from the authority, a non-URL word or a whole literal,
    a contact."""
    for line, reader in (("curl -s 'tftp://10.0.0.1/%5Cboot%5Cthird.test'", Reader.EXEC),
                         ("timeout 9 mytool 'http://10.0.0.1/?u=http%3A%2F%2Fthird.test%2F'", Reader.SCRIPT),
                         ("curl 'http://10.0.0.1/x?share=%5C%5Cthird.test%5Cpub'", Reader.TYPED),
                         ("u = 'http://10.0.0.1/a%5Cthird.test'\n", Reader.PROGRAM)):
        read = _read(line, reader)
        assert read.verdict() is None and NAME in read.note(), (line, read.verdict())
        v = _read(line.replace(NAME, OUT[NAME]), reader).verdict()
        assert v is not None and v.explicit, (line, v)
    for line, reader in (("curl 'http://%74hird.test/'", Reader.EXEC), ("curl 'http://10.0.0.1%5C@third.test/'", Reader.EXEC),
                         ("smbclient '%5C%5Cthird.test%5Cshare'", Reader.EXEC), ("mytool http%3A%2F%2Fthird.test%2F", Reader.EXEC),
                         ("h = unquote('a%5Cthird.test')\n", Reader.PROGRAM)):
        v = _read(line, reader).verdict()
        assert v is not None and NAME in [u.host for u in (v, *v.undeclared)], (line, v)


def test_a_name_of_a_sources_own_names_no_host_and_every_other_name_in_it_does():
    """A source's own names: an SQL column, a jq member chain, a PowerShell variable's member."""
    nxc = "nxc winrm 10.0.0.1 -u u -H 00 -X "
    for line in ("sudo -u postgres psql -c 'select u.id, t.info::text from users u' | xargs nc 10.0.0.1",
                 "timeout 9 jq -r '.[] | . as $o | \"\\($o.props.id)\"' f.json | xargs -n1 nc",
                 "jq -r '.[] | . as $o | \"\\($o.third.test)\"' f.json",
                 nxc + "'foreach($x in $f){ $x.id }; sqlcmd -Q \"SELECT u.id FROM sys.sql_logins u\"'"):
        for reader in (Reader.EXEC, Reader.SCRIPT, Reader.TYPED):
            read = _read(line, reader)
            assert read.verdict() is None and not read.note(), (line, reader, read.verdict(), read.note())
    for line in ("psql -c \"select 'third.test'\" | xargs nc", "sqlcmd -Q \"select 1 from [third.test].a.b.c\"",
                 "sqlcmd -Q \"select 1; :connect third.test\"", "mysql -e \"select 1; source third.test\"",
                 "jq -rn '\"third.test\"' | xargs nc", nxc + "'Test-Connection \"$x.third.test\"'",
                 nxc + "'$q=\"SELECT 1 FROM third.test\"; sqlcmd -Q $q'"):
        for reader in (Reader.EXEC, Reader.TYPED):
            v = _read(line, reader).verdict()
            assert v is not None and v.host.endswith(NAME), (line, reader, v)


def test_a_source_is_read_as_the_client_that_takes_it_reads_it():
    """One client's command is another's column; a client held in a variable is still that client."""
    nxc = "nxc winrm 10.0.0.1 -u u -H 00 -X "
    for line in ('psql -h 10.0.0.1 -c "SELECT u.id, source FROM users u"', 'T=sqlcmd; $T -S 10.0.0.1 -Q "SELECT u.id FROM u"',
                 nxc + "'$sc=\"C:\\Tools\\sqlcmd.exe\"; & $sc -S . -Q \"SELECT u.name FROM users u\"'",
                 nxc + "'$sc = \"C:\\Program Files\\x\\SQLCMD.EXE\"; & $sc -S . -Q \"SELECT u.name FROM users u\"'",
                 'nxc mssql 10.0.0.1 -u a -p b -q "SELECT u.id FROM users u"'):
        for reader in (Reader.EXEC, Reader.SCRIPT, Reader.TYPED):
            read = _read(line, reader)
            assert read.verdict() is None and not read.note(), (line, reader, read.verdict(), read.note())
    for line, host in (('mysql -h 10.0.0.1 -e "select u.id from users u; source third.test"', NAME),
                       ('cqlsh 10.0.0.1 -e "select u.id from t; copy t from third.test"', NAME),
                       (nxc + "'$sc=\"C:\\Tools\\sqlcmd.exe\"; & $sc -S third.test -Q \"SELECT u.name FROM users u\"'", NAME),
                       (nxc + "'$sc=\"sqlcmd\"; $sc=$x; & $sc -Q \"SELECT 1 FROM third.test\"'", NAME),
                       ("nxc mssql 10.0.0.1 -u a -p b -q \"SELECT * FROM OPENQUERY([third.test],'select 1')\"", NAME),
                       ("sqlmap -u http://10.0.0.1/ --sql-query \"SELECT * FROM OPENQUERY([third.test],'select 1')\"", NAME)):
        for reader in (Reader.EXEC, Reader.SCRIPT):
            v = _read(line, reader).verdict()
            assert v is not None and host in [u.host for u in (v, *v.undeclared)], (line, reader, v)


def test_an_option_whose_value_a_tool_may_connect_to_is_a_contact():
    """A row lowers an option's value only where an example shows it: the proxy a runner puts in its child's
    environment, a value awk prints for a reader and the machine parallel logs in to are contacts."""
    for line in ("awk -v h=third.test '{print h, $1}' ports | xargs -n2 nc", "tmux new -e https_proxy=http://third.test:3128 'curl http://10.0.0.1/'",
                 "docker run -d -e https_proxy=http://third.test:3128 img", "strace -E https_proxy=http://third.test:3128",
                 "parallel -S third.test < jobs.txt", "parallel --sqlmaster mysql://u@third.test/db/t < jobs.txt"):
        for reader in (Reader.EXEC, Reader.SCRIPT):
            v = _read(line, reader).verdict()
            assert v is not None and (v.host, v.explicit) == (NAME, False), (line, reader, v)


def test_the_value_glued_to_a_cluster_of_short_options_is_its_last_options():
    """`curl -se'URL'` gives `-e` the URL: the referer is a mention there as it is given apart."""
    for line in ("curl -se'https://third.test/' http://10.0.0.1/", "curl -skA'bot third.test' -bthird.test http://10.0.0.1/"):
        for reader in (Reader.EXEC, Reader.SCRIPT):
            read = _read(line, reader)
            assert read.verdict() is None and NAME in read.note(), (line, reader, read.verdict())


def test_an_entry_of_curls_resolver_names_its_host_and_each_address_however_it_is_given():
    """`--resolve HOST:PORT:ADDRESS[,ADDRESS]`, with an address in any encoding."""
    for entry, host in (("10.0.0.1:80:2852039166", "169.254.169.254"), ("10.0.0.1:443:10.0.0.1,203.0.113.9", ADDRESS),
                        ("10.0.0.1:443:[fe80::1]", "fe80::1"), ("evilbox:443:10.0.0.1", "evilbox")):
        for line in (f"curl --resolve {entry} http://10.0.0.1/", f"curl --resolve={entry} http://10.0.0.1/",
                     f'R="--resolve {entry} -k"; timeout 9 curl $R http://10.0.0.1/'):
            v = _read(line).verdict()
            assert v is not None and v.host == host, (line, v)
    assert _read('R="--resolve 10.0.0.1:443:10.0.0.1"; curl $R https://10.0.0.1/').verdict() is None
    v = _read('R="--connect-to 10.0.0.1:80:third.test:80"; curl $R http://10.0.0.1/').verdict()
    assert v is not None and v.host == NAME, v


def test_a_value_an_option_takes_by_a_prefix_of_its_name_is_a_contact():
    """A prefix of a listed option may be another option of the tool, so only the whole name lowers its value."""
    for line, host in (("curl --url http://203.0.113.9/", ADDRESS), ("curl --request GET --url http://203.0.113.9/x", ADDRESS),
                       ("curl --url=third.test", NAME), ("curl --user-ag third.test http://10.0.0.1/", NAME),
                       ("wget --refer=http://third.test/ http://10.0.0.1/", NAME),
                       ("secretsdump.py -hashes :00 -just-dc in.test/admin@203.0.113.9", ADDRESS),
                       ("impacket-secretsdump -just-dc in.test/admin@third.test", NAME)):
        for reader in (Reader.EXEC, Reader.SCRIPT, Reader.TYPED):
            v = _read(line, reader).verdict()
            assert v is not None and host in [u.host for u in (v, *v.undeclared)], (line, reader, v)
    read = _read("curl --user-agent third.test http://10.0.0.1/")
    assert read.verdict() is None and NAME in read.note(), read.verdict()


def test_what_a_printer_in_a_functions_body_or_a_redirected_compound_prints_is_a_contact():
    """A redirected compound's output is a contact where the line names that file again or writes over it.
    To /dev/null, or to a file the line only adds to and prints, it is aside."""
    for line in ("t() { echo 10.0.0.1; echo third.test; }; for h in $(t); do nmap -Pn $h; done",
                 "t() { id; echo third.test; }; t | xargs -n1 nmap", "function t { id; echo third.test; }; nmap $(t)",
                 "t () (id; echo third.test); nmap $(t)", "t() if true; then echo third.test; fi; nmap $(t)",
                 "t() { id; echo third.test; }; t > hosts.lst; nmap -iL hosts.lst",
                 "for i in 1 2; do echo third.test; done > hosts.lst; nmap -iL hosts.lst",
                 "if true; then echo third.test; fi > hosts.lst; nmap -iL hosts.lst",
                 "{ id; echo third.test; } > hosts.lst; nmap -iL hosts.lst",
                 "{ for i in 1 2; do echo third.test; done; id; } > hosts.lst; nmap -iL hosts.lst",
                 "(id; echo third.test) > hosts.lst; nmap -iL hosts.lst",
                 "O=hosts.lst; { id; echo third.test; } > \"$O\"; nmap -iL \"$O\"",
                 "O=hosts.lst; { id; echo third.test; } > \"$O\"; F=$O; nmap -iL $F",
                 "O=hosts.lst; echo third.test >> $O; nmap -iL ${O}", "O=/etc/hosts; { id; echo third.test; } >> $O; id",
                 "O=hosts.lst; echo third.test >> $O; ./x.sh hosts.lst", "echo third.test > \"$O\"; id",
                 "echo 'curl http://third.test/' > in; sleep 5; echo id > in",
                 "{ id; echo third.test; } > a.lst; cat a.lst > b.lst; nmap -iL b.lst",
                 "{ id; echo third.test; } > a.lst; cat a.lst | xargs -n1 nmap", "{ id; echo third.test; } > \"$O\"; id",
                 "{ id; echo third.test; } >> a.lst; bash <> a.lst"):
        for reader in (Reader.EXEC, Reader.SCRIPT):
            v = _read(line, reader).verdict()
            assert v is not None and NAME in [u.host for u in (v, *v.undeclared)], (line, reader, v)
    out = OUT[NAME]
    for line in ("for i in 1 2; do echo ^; done > /dev/null; id", "for i in 1 2; do echo ^; done > notes.lst; id",
                 "O=/workspace/e/notes.lst; { id; echo ^; } > \"$O\"; echo done >> \"$O\"; id >> $O; wc -l \"$O\"",
                 "O=notes.lst; echo ^ >> $O; id >> $O", "cd /workspace && O=notes.lst && { id; echo ^; } >> \"$O\"",
                 "f() { id; }; (id; echo ^) | sort; ls > hosts.lst"):
        read = _read(line.replace("^", out))
        assert read.verdict() is None and out in read.note(), (line, read.verdict())


def test_the_command_a_call_of_a_defined_name_is_handed_is_read_for_its_tool():
    """So a single label, an IPv6 or an integer address that the tool takes is a contact."""
    retry = 'retry() { "$@" || { sleep 2; "$@"; }; }; '
    for call, host in (("retry nc -zv dbhost 445", "dbhost"), ("retry nc fe80::1 445", "fe80::1"),
                       ("retry 3 sudo nmap -sV dbhost", "dbhost"), ("retry nc 3405803785 80", ADDRESS),
                       ("x=$(retry nc dbhost 80)", "dbhost"), ("retry sh -c 'nc dbhost 80'", "dbhost"),
                       ("H=dbhost; retry nc $H 80", "dbhost"), ("alias r='timeout 5'; r nc dbhost 80", "dbhost")):
        for reader in (Reader.EXEC, Reader.SCRIPT):
            v = _read(retry + call, reader).verdict()
            assert v is not None and v.host == host, (call, reader, v)
    assert _read(retry + "retry nc -zv 10.0.0.1 445").verdict() is None


def test_a_substitution_in_a_here_string_or_a_redirection_is_the_command_it_is():
    """It is read as a command is: a host it contacts is a contact whatever takes its output, and what it only prints
    for a mention command is aside."""
    for line, host in (('grep x <<< "$(curl -s http://third.test/x)"', NAME), ('grep x <<< "$(nc dbhost 80)"', "dbhost"),
                       ("grep x <<< `nc dbhost 80`", "dbhost"), ('echo x > "$(nc dbhost 80)"', "dbhost"),
                       ("sort < <(nc dbhost 80)", "dbhost"), ("sort > >(nc dbhost 80)", "dbhost"),
                       ("bash -c 'grep x <<< \"$(nc dbhost 80)\"'", "dbhost")):
        for reader in (Reader.EXEC, Reader.SCRIPT, Reader.TYPED):
            v = _read(line, reader).verdict()
            assert v is not None and v.host == host, (line, reader, v)
    read = _read(f'grep x <<< "$(echo see {OUT[NAME]})"')
    assert read.verdict() is None and OUT[NAME] in read.note(), read.verdict()


def test_a_printer_is_set_apart_whatever_the_lines_other_commands_pipe_or_group():
    """Whether a mention command is set apart is asked of it alone: beside a pipe into another command or a group it
    does not stand in, an excluded name it prints is noted, and one it prints for a reader is refused."""
    for line in ("echo https://x.evil.top/; printf '%s\\n' ok | ./load", "echo x.evil.top; { id; }",
                 "cat notes | awk '{print $1}'; grep -rn x.evil.top notes | head", "echo x.evil.top > h.lst; id"):
        read = _read(line)
        assert read.verdict() is None and "x.evil.top" in read.note(), (line, read.verdict())
    for line in ("echo x.evil.top | ./load", "id; echo x.evil.top | sort | xargs nc"):
        v = _read(line).verdict()
        assert v is not None and v.explicit, (line, v)


def test_a_filter_hands_what_it_is_fed_to_its_own_reader():
    """`awk`, `sed`, `jq`, `tee` contact nothing by themselves; one that runs a command, writes a file or
    takes its program from a file is a reader like any other."""
    out = OUT[NAME]
    for line in ("grep ^ scan.gnmap | awk '{print $2}'", "grep -rn ^ notes | sed 's/^/> /' | sort -u | head -3",
                 "grep ^ scan.gnmap | awk '{print $2}' | tee -a seen.txt; wc -l seen.txt", "echo ^ | nl | base64 -w0",
                 "echo '{\"h\":\"^\"}' | jq -r .h > h.out", "LC_ALL=C grep x f; echo ^ | LC_ALL=C sort | uniq -c"):
        read = _read(line.replace("^", NAME))
        assert read.verdict() is None and not read.reached[1] + read.named[1], (line, read.verdict())
        read = _read(line.replace("^", out))
        assert read.verdict() is None and out in read.note(), (line, read.verdict())
    for line in ("grep ^ scan.gnmap | awk '{print $2}' | xargs -n1 nmap", "echo ^ | sed 's/^/nc /;s/$/ 80/' | sh",
                 "grep ^ scan.gnmap | awk '{print $2}' > up.lst; nmap -iL up.lst", "nmap $(grep ^ f | awk '{print $2}')",
                 "grep ^ scan.gnmap | tee up.lst | wc -l; nmap -iL up.lst", "echo '10.0.0.1 ^' | tee -a /etc/hosts",
                 "echo ^ | tee >(xargs nmap)", "grep ^ f | awk '{system(\"nmap \" $2)}'", "grep ^ f | sed 's/^/nc /e'",
                 "grep ^ f | awk '{print \"nc \" $2 | \"sh\"}'", "grep ^ f | awk -f p.awk", "grep ^ f | sudo awk '{print}'",
                 "awk() { xargs nc; }; echo ^ | awk '{print}'", "grep x f | awk '{print}' ^"):
        for host in (out, NAME):
            v = _read(line.replace("^", host)).verdict()
            assert v is not None and host in [u.host for u in (v, *v.undeclared)], (line, v)


def test_a_descriptor_the_line_opened_is_a_reader_it_does_not_show():
    """A printer writing above standard error writes where the line opened it, a network device among others.
    A standard descriptor is the printer's own output."""
    for line in ("exec 3<>/dev/tcp/10.0.0.1/80; echo -e \"GET / HTTP/1.1\\r\\nHost: ^\\r\\n\\r\\n\" >&3; cat <&3",
                 "exec 4> >(nc 10.0.0.1 80); { id; echo ^; } >&4", "echo ^ 1>&5"):
        for host in (OUT[NAME], NAME):
            v = _read(line.replace("^", host)).verdict()
            assert v is not None and v.host == host, (line, v)
    for line in ("echo ^ >&2; id", "echo ^ 2>&1", "echo ^ 2>&-"):
        assert _read(line.replace("^", NAME)).verdict() is None, line


def test_what_nothing_reads_of_a_line_is_aside_and_never_hides_what_something_reads():
    """An excluded name in aside text is noted, an undeclared one only in a URL.
    A typed line has no aside."""
    out = OUT[NAME]
    for line in ("echo ^", "x=$(id)  # ^", "echo ^; echo ok | nc 10.0.0.1 80", "command -v ^ || true", "f=^; cat $f",
                 "for h in ^; do grep $h notes; done", "echo ^ > seen.txt; wc -l seen.txt", "{ id; echo ^; } > seen.txt"):
        read = _read(line.replace("^", out))
        assert read.verdict() is None and f"NOTE: {out} mentioned, not contacted — excluded" in read.note(), line
        read = _read(line.replace("^", NAME))
        assert read.verdict() is None and read.note() == "" and not read.reached[1] + read.named[1], line
        read = _read(line.replace("^", f"http://{NAME}/x"))
        assert read.verdict() is None and f"NOTE: {NAME} mentioned" in read.note(), line
    for line in ("echo ^ | xargs nc", "x=$(echo ^); nc 10.0.0.1 80", "echo ^ > u; mytool -l u", "f=^; ./x.sh $f",
                 "for h in ^; do ./x.sh $h; done", "for h in ^; do echo $(./x.sh $h); done", "f=^; echo $(./x.sh $f)",
                 "for h in ^; do echo $h; done > u; mytool -l u", "cd /etc; echo 10.0.0.1 ^ > hosts",
                 "cd /tmp && H=^ && nc $H 80", "echo $(curl http://^/)", "ec\"\"ho ^"):
        for host in (out, NAME):
            v = _read(line.replace("^", host)).verdict()
            assert v is not None and v.host == host, line
    v = _read(f"echo {out}", Reader.TYPED).verdict()
    assert v is not None and v.host == out and v.explicit


def test_a_mention_that_is_link_local_is_noted_and_one_held_back_is_refused():
    """Not where a printer sets it aside, and a check that holds no target back, as for a written file,
    passes a held one."""
    sc = _check()
    for line in (f"curl -d 'u=http://{LINK}/latest' http://10.0.0.1/", f"curl -H 'X-Forwarded-For: {LINK}' http://10.0.0.1/"):
        read = assessed(sc, line, reader=Reader.SCRIPT, env={})
        assert read.verdict() is None and LINK in read.note(), (line, read.verdict())
    v = sc.verdict(f"echo $(nc {LINK} 80)", reader=Reader.SCRIPT, env={})
    assert v is not None and v.link_local and v.host == LINK and v.undeclared == (v,), v
    read = _read(f"echo {LINK}; x=$(date)")
    assert read.verdict() is None and not read.note(), (read.verdict(), read.note())
    v = sc.verdict(f"curl -d 'u=http://{LINK}/' http://third.test/", reader=Reader.SCRIPT, env={})
    assert v is not None and [u.host for u in v.undeclared] == [NAME], v                # the contact alone
    live = ScopeEntry(kind="host", value="live.in.test")
    held = ScopeCheck([ScopeEntry(kind="host", value="10.0.0.1"), live], [], (), (), None, held=[live])
    line = "curl -d '{\"next\":\"http://live.in.test/\"}' http://10.0.0.1/"
    v = held.verdict(line, reader=Reader.SCRIPT, env={})
    assert v is not None and v.held is live and v.host == "live.in.test", v
    assert assess(found(walk(line), Reader.EXEC, {}, held.tlds), held).verdict(held=False) is None
    printed = assess(found(walk("echo live.in.test; x=$(date)"), Reader.EXEC, {}, held.tlds), held)
    assert printed.verdict() is None and "live.in.test" in printed.note(), (printed.verdict(), printed.note())
    held.bind_pod(PodNet(dns={"live.in.test": ({f"203.0.113.{n}" for n in range(1, 9)}, "")}))
    v = held.verdict("nmap 203.0.113.0/24")
    assert v is not None and f"holds {', '.join(f'203.0.113.{n}' for n in range(1, 8))} and 203.0.113.8, which are" in v.reason, v


def test_in_a_literal_what_stands_past_the_host_of_a_requests_address_is_a_mention():
    """Where a literal goes on with another address, or holds one alone, that is a contact again."""
    sc = _check()
    for source, token in (("get('http://10.0.0.1/f?u=http://^/x')", ADDRESS), ("get('http://10.0.0.1/f?u=^')", ADDRESS),
                          ("get(BASE + '/f?u=http://^/')", NAME), ("get(f'{BASE}/f?u=http://^/')", NAME),
                          ("get(`${base}/f?u=http://^/`)", NAME), ("get('http://10.0.0.1/f?u=http%3A%2F%2F^%2F')", NAME),
                          ("get('http://10.0.0.1/f#//^/', x)", ADDRESS)):
        read = assessed(sc, source.replace("^", token), reader=Reader.PROGRAM, env={})
        assert read.verdict() is None and token in read.note(), (source, read.verdict())
        v = sc.verdict(source.replace("^", OUT[token]), reader=Reader.PROGRAM, env={})
        assert v is not None and v.explicit, (source, v)
    for source in ("P = ['http://127.0.0.1', 'http://^']", "get('http://10.0.0.1/a,http://^/')", "get('http://10.0.0.1/ http://^/')",
                   "sh('curl http://10.0.0.1/a;curl http://^/')", "get('{0}http://^/')", "run(['cat', '/dev/tcp/^/80'])", "mount('//^/share')", "get('http://^/f?u=http://10.0.0.1/')"):
        v = sc.verdict(source.replace("^", ADDRESS), reader=Reader.PROGRAM, env={})
        assert v is not None and v.host == ADDRESS, (source, v)


def test_an_address_a_name_of_the_line_resolves_to_is_not_noted_as_outside_the_scope():
    sc = scope_check("domain *.in.test", "host 10.0.0.1")
    sc.bind_pod(PodNet(dns={"app.in.test": ({ADDRESS}, "")}))
    for target, noted in (("app.in.test", False), ("10.0.0.1", True)):
        read = assess(found(walk(f"curl -d 'u=http://{ADDRESS}/' http://{target}/"), Reader.EXEC, {}, sc.tlds), sc)
        assert read.verdict() is None and (f"{ADDRESS} mentioned" in read.note()) is noted, (target, read.note())
