"""What a position names (`magi.exec.extract.readings`, the rows' slots) through the scope check: the lines a rule
lifts on the line an exec call hands bash, and the same lines read any other way. Scope holds `10.9.0.5` and
`box.in.test`."""
from fixtures.scope import scope_check

from magi.exec.extract.tables import Reader

SC = scope_check("host 10.9.0.5", "host box.in.test")


def refused(line: str, reader: Reader = Reader.EXEC) -> str | None:
    """The destination the scope check refuses `line` for, read as `reader` reads it; None when it passes."""
    v = SC.verdict(line, reader, env=None if reader is Reader.CONTENT else {})
    return None if v is None else v.host


def test_a_lookups_operands_typed_into_a_session_are_names_and_a_contact_beside_them_is_still_refused():
    """A typed `which` or `command -v` names no host, unless a pipe takes its output or the line can rebind it.
    A change of `PATH` rebinds no lookup (ADR-0040)."""
    for line in ("command -v nc curl wget python3 nmap", "which nc ncat socat", "type nc ssh", "whereis nc curl",
                 "PATH=/tmp/b:$PATH; which nc evilbox 80",
                 "echo === NC; command -v nc curl wget; echo === HOSTS; cat /etc/hosts", "bash -c 'command -v nc curl'"):
        assert refused(line, Reader.TYPED) is None, line
    for line, host in (("nc curl 80", "curl"), ("command -v nc && nc curl 80", "curl"), ("which nc; nc ncat 80", "ncat"),
                       ("command -v nc evilbox 80 | sh", "evilbox"), ("alias which=; which nc evilbox 80", "evilbox"),
                       ("which() { \"$@\"; }; which nc evilbox 80", "evilbox"),
                       ("PATH=/tmp/b:$PATH; which nc; nc evilbox 80", "evilbox"),
                       ("if command -v nc; then nc evilbox 80; fi", "evilbox"), ("command -p -v nc evilbox 80", "evilbox"),
                       ("command -v nc # ; nc evilbox 80", "evilbox"), ("command -v nc evilbox;nc evilbox 80", "evilbox")):
        assert refused(line, Reader.TYPED) == host, line
    out = scope_check("host 10.9.0.5", out=["host 10.9.0.250", "host out.in.test"])
    for line, host in (("command -v nc 10.9.0.250", "10.9.0.250"), ("command -v nc out.in.test", "out.in.test")):
        v = out.verdict(line, reader=Reader.TYPED, env={})
        assert v is not None and v.host == host and v.explicit, (line, v)


JQ = "jq -r '.data[] | . as $o | \"\\($o.Properties.name) <- \\(.PrincipalSID)\"' f.json"


def test_a_jq_filter_is_program_text():
    """A name in the filter of a jq run by a wrapper or a path is only a mention (ADR-0040).
    One jq builds by slicing a string is carried through a pipe unread (KL-1)."""
    assert refused(JQ) is None and refused(JQ, Reader.SCRIPT) is None
    for line, host in (("jq -nr '\"f(evil.name)\" | .[2:-1]' | xargs -I{} nc {} 80", "evil.name"),
                       ("jq -rn '\"evil.name\"' | xargs nc", "evil.name"),
                       ("jq --arg h evil.name -rn '$h' | xargs nc", "evil.name"), ("jq -r '.x' evil.name", "evil.name"),
                       ("jq -r '# \"\n\"evil.name\"' x | xargs nc", "evil.name"),
                       ("jq -r '# \"\\\n\"evil.name\"' x | xargs nc", "evil.name"),
                       ("jq -f file 'evil.name'", "evil.name"), ("ssh h " + JQ, "h")):
        assert refused(line) == host, line
    for line in ("sudo " + JQ, "env " + JQ, "timeout 5 " + JQ, "/usr/bin/" + JQ, "x" + JQ):
        assert refused(line) is None, line


def test_an_inline_program_is_found_by_its_position():
    """Where a command of the line runs the interpreter, its program's identifiers name no host and the names in
    its strings do. Text no command runs is words, whose names are read."""
    for line in ("python3 -c 'print(o.name)'", "sudo python3 -c 'print(o.name)'",
                 "ssh 10.9.0.5 \"python3 -c 'print(o.name)'\"", "bash -c \"python3 -c 'print(o.name)'\""):
        assert all(refused(line, r) is None for r in (Reader.EXEC, Reader.SCRIPT, Reader.TYPED, Reader.CONTENT)), line
    for line, host in (("nohup echo python3 -c 'print(o.name)'", "o.name"),
                       ("ssh 10.9.0.5 python3 -c 'print(o.name)'", "o.name"),
                       ("bash -c \"python3 -c 'print(\\\"evil.name\\\")'\"", "evil.name")):
        assert refused(line) == host, line


def test_an_in_scope_url_with_closers_in_the_string_env_s_splits_is_a_mention():
    """An in-scope URL inside the string `env -S` splits, its closers glued on, stands in no contact position: the
    call passes and the name is a mention (ADR-0040)."""
    assert refused("env -S 'python3 -c' 'import urllib.request as r; d={\"u\":\"http://box.in.test\"}'") is None
