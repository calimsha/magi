"""Host variables under the argument-level scope check: a variable is checked as the values it was set to, arrays,
session values, conditions, pipelines, positionals, and substitutions in a host position."""
import pytest
from fixtures.scope import scope_check
from fixtures.scope_verdicts import (
    box_check as _box_check,
)
from fixtures.scope_verdicts import (
    positions_check as _positions_check,
)
from fixtures.scope_verdicts import (
    refusal as _refusal,
)

from magi.engagement.models import ScopeEntry
from magi.exec.extract.tables import Reader
from magi.exec.scope import ScopeCheck


def _var_check() -> ScopeCheck:
    return scope_check("cidr 10.0.0.0/24", "domain box.htb")


def test_a_host_variable_is_checked_as_the_values_it_was_set_to():
    """Where an assignment may not run, the old value stays possible too."""
    sc = _var_check()
    for ok in ("for h in 10.0.0.1 10.0.0.2; do nc $h 80; done", "T=10.0.0.5; curl http://$T/",
               "export T=box.htb; nmap -p- $T", "read H <<< 10.0.0.5; ssh root@$H", "H=10.0.0.5; exec 3<>/dev/tcp/$H/80",
               "for i in {1..3}; do ping -c1 10.0.0.$i; done", "H=$(cat hosts.txt); nmap $H", "SUB=www; curl http://${SUB}.box.htb/",
               "while read h; do nc -zv $h 22; done < hosts.txt", "cat hosts.txt | while read h; do nc -zv $h 22; done",
               "T=10.0.0.5; nc -zv $T 80; nc -zv $T 443", "U=http://10.0.0.5:8080/x; curl -s $U",
               "D=$(mktemp -d evil.zzz.XXXX); nc $D 80; curl -o $D/x http://10.0.0.5/; ./run $D", "nmap -oN $(mktemp evil.zzz.XXX) 10.0.0.5"):
        assert sc.verdict(ok, reader=Reader.SCRIPT, env={}) is None, ok
    for bad, host in (("H=evilbox; nc $H 80", "evilbox"), ("export H=evilbox; nc ${H} 80", "evilbox"),
                      ("read H <<< evilbox; curl http://$H/", "evilbox"), ("for h in 10.0.0.1 evilbox; do nc $h 80; done", "evilbox"),
                      ("H=evil.zzz; exec 3<>/dev/tcp/$H/80", "evil.zzz"), ("T=10.0.0.5; [ -n x ] && T=evilbox; nmap $T", "evilbox"),
                      ("T=10.1.0.0/16; nmap $T", "10.1.0.0/16"), ("U=http://evilbox:8080/x; curl -s $U", "evilbox"),
                      ("H=jump; scp f root@$H:/tmp", "jump"),
                      ("for i in 1 2; do sleep 1; H=evilbox; nc $H 80; done", "evilbox")):
        v = sc.verdict(bad, reader=Reader.SCRIPT, env={})
        assert v is not None and v.host == host, (bad, v)


def test_an_array_in_a_host_position_is_checked_as_the_values_of_all_its_elements():
    """An element under any subscript, the bare name and a `for` over the whole array each count as all of
    the array's values."""
    sc = _var_check()
    for kw in ({"reader": Reader.SCRIPT, "env": {}}, {"reader": Reader.TYPED, "env": {}}):
        for ok in ("H=(10.0.0.5 box.htb); nc -z ${H[1]} 80", 'H=(10.0.0.5); H+=(10.0.0.6); nmap "${H[0]}"',
                   'H=(10.0.0.5 10.0.0.6); for h in "${H[@]}"; do curl -s "http://$h/"; done', "declare -a H=(box.htb); nc $H 80",
                   "H=(evilbox); H=(10.0.0.5); nc ${H[0]} 80", 'P=(80 443); for p in "${P[@]}"; do nc -zv 10.0.0.5 $p; done',
                   'U=(admin root); for u in "${U[@]}"; do ssh $u@10.0.0.5 id; done', "H=(10.0.0.5); curl http://${H[0]}:8080/"):
            assert sc.verdict(ok, **kw) is None, (ok, kw)
        for bad in ("H=(10.0.0.5 evilbox); nc -z ${H[1]} 80", "H=(evilbox); nc $H 80", "declare -a H=(evilbox); nc ${H[0]} 80",
                    'f() { local H=(evilbox); nc "${H[0]}" 80; }; f', "H=(10.0.0.5); H+=(evilbox); nmap ${H[0]}",
                    "H=(10.0.0.5); H[1]=evilbox; ssh root@${H[1]}", "H=(\n  10.0.0.5\n  evilbox\n)\nnc ${H[$i]} 80",
                    'H=(10.0.0.5 evilbox); for h in "${H[@]}"; do nc -z $h 80; done',
                    "H=(10.0.0.5 evilbox); for h in ${H[*]}; do curl -s http://$h/; done", 'H=(box.htb evilbox); curl "http://${H[1]}/"',
                    "H=(evilbox); T=${H[0]}; nc $T 80", "H=(evilbox); exec 3<>/dev/tcp/${H[0]}/80", "H=evilbox; nc ${H[0]} 80"):
            assert _refusal(sc.verdict(bad, **kw)) == ("evilbox", False), (bad, kw)


def test_a_word_bash_expands_by_braces_is_the_words_it_makes_wherever_a_command_takes_it():
    """S1, S2: each word `10.0.0.{1..5}` makes is decided by itself, past the most read by the first of them.
    A quoted brace, a `${…}` and a pattern's `{2,3}` are no expansion, but in a URL's host, where curl reads one itself."""
    sc = scope_check("host 10.0.0.5", "host 10.0.0.6", "domain *.box.htb")
    for ok in ("nmap -sn 10.0.0.{5,6}", "nc {a,b}.box.htb 80", "grep -E 'x{2,3}' 10.0.0.{5,6}/f", "for h in 10.0.0.{5..6}; do nc $h 80; done",
               "nc 10.0.0.5 {1..70000}", "nc 10.0.0.5 '{10.0.0.7,x}'", "curl https://{a,b}.box.htb/{x,y}", "curl 'http://10.0.0.{5..6}:80/'"):
        assert sc.verdict(ok, reader=Reader.SCRIPT, env={}) is None, ok
    for bad, host in (("nmap -sn 10.0.0.{5..9}", "10.0.0.7"), ("nxc smb 10.0.0.{5,9} -u a", "10.0.0.9"),
                      ("nmap {a.box.htb,evilbox}", "evilbox"), ("bash -c 'nmap 10.0.0.{5,9}'", "10.0.0.9"),
                      ("H=(10.0.0.{5,9}); nc ${H[0]} 80", "10.0.0.9"), ("nmap 10.{0..255}.{0..255}.1", "10.0.0.1"),
                      ("curl https://{a,b}.evil.io/", "a.evil.io"), ("wget http://{a.box.htb,evilbox}/x", "evilbox"),
                      ("curl 'http://10.0.0.{5,9}/'", "10.0.0.9")):
        assert _refusal(sc.verdict(bad, reader=Reader.SCRIPT, env={})) == (host, False), bad
    # a range as wide as its ends, of letters, and with a step
    sc = scope_check("domain *.box.htb", out=["host db02.box.htb", "host dbb.box.htb", "host db7.box.htb"])
    for some, host in (("{01..03}", "db02"), ("{3..01}", "db02"), ("{a..c}", "dbb"), ("{1..9..3}", "db7"), ("{9..5..-2}", "db7")):
        for line in ("curl https://db{}.box.htb/", "for h in db{}; do nc $h.box.htb 80; done", "nmap db{}.box.htb"):
            assert _refusal(sc.verdict(line.replace("{}", some), reader=Reader.SCRIPT, env={})) == (f"{host}.box.htb", True), (line, some)
    for ok in ("curl https://db{1..3}.box.htb/", "nmap db{c..e}.box.htb", "nmap db{1..9..4}.box.htb"):
        assert sc.verdict(ok, reader=Reader.SCRIPT, env={}) is None, ok


def test_a_session_value_holds_until_the_line_sets_it_again():
    """A value traced before the text (a session's earlier line) holds until the text sets the variable again, and an
    exclusion the line names is refused beside a variable with no traced value."""
    sc = _var_check()
    session = {"T": ("10.0.0.5",)}
    assert sc.verdict("nmap $T", env=session) is None
    assert sc.verdict("nmap $T", env={"T": ("evilbox",)}).host == "evilbox"     # type: ignore[union-attr]
    assert sc.verdict("T=10.0.0.9; nmap $T", env={"T": ("evilbox",)}) is None    # set again on the line
    out = ScopeCheck.from_entries([ScopeEntry(kind="cidr", value="10.0.0.0/24")],
                                  [ScopeEntry(kind="host", value="10.0.0.66")])
    v = out.verdict("nc 10.0.0.66 80; nc $H 80", reader=Reader.SCRIPT, env={})
    assert v is not None and v.explicit                                          # an explicit exclusion reads first


def test_a_query_glued_onto_a_url_variable_ends_its_host():
    """In `"$base&$qs"` the host is the one `$base` names; the glued query names none, traced or not."""
    sc = _box_check()
    script = ('#!/bin/bash\nbase="http://10.0.0.1/app/c.php?mode=view&id=1"\nprobe() {\n  local label="$1" qs="$2"\n'
              '  echo "-- $label: $base&$qs" >> out.txt\n  curl -sk -m 10 "$base&$qs" >> out.txt 2>&1\n}\n'
              'probe "1. normal" "f=a.txt"\nprobe "2. up" "f=..%2fetc%2fpasswd"\n')
    for kw in ({"reader": Reader.SCRIPT, "env": {}}, {"reader": Reader.TYPED, "env": {}}):
        assert sc.verdict(script, **kw) is None, kw
    assert sc.verdict("base='http://10.0.0.1/a.php?x=1'; curl \"$base&$qs\"", reader=Reader.SCRIPT, env={}) is None
    v = sc.verdict("base='http://evil.test/a.php?x=1'; curl \"$base&$qs\"", reader=Reader.SCRIPT, env={})
    assert v is not None and v.host == "evil.test", v


def test_a_script_takes_its_positionals_from_the_line_that_runs_it():
    """Where a script is written its positionals are left to the line that runs it (`ARGS_LATER`); where it runs they
    hold that line's arguments, a program's `sys.argv[n]`/`process.argv[n]` in a tool-headed literal list too."""
    from fixtures.walked import script_envs

    from magi.exec.extract import ARGS_LATER
    sc = _var_check()
    assert sc.verdict("nc $1 80; curl http://$2/", reader=Reader.SCRIPT, env=ARGS_LATER) is None
    envs = script_envs("T=10.0.0.5; bash scan.sh $T evilbox; ./x.py 10.0.0.6", {})
    assert sc.verdict("nc $1 80", reader=Reader.SCRIPT, env=envs["scan.sh"]) is None
    assert sc.verdict("nc $2 80", reader=Reader.SCRIPT, env=envs["scan.sh"]).host == "evilbox"   # type: ignore[union-attr]
    assert sc.verdict("for h in $@; do nc $h 80; done", reader=Reader.SCRIPT, env=envs["scan.sh"]).host == "evilbox"  # type: ignore[union-attr]
    for line in ("bash -lc './s.sh $T evilbox'", "sh -ec './s.sh $T evilbox'"):            # -c in a flag cluster
        envs_c = script_envs(line, {"T": ("10.0.0.5",)})
        assert list(envs_c) == ["./s.sh"], line
        assert sc.verdict("nc $2 80", reader=Reader.SCRIPT, env=envs_c["./s.sh"]).host == "evilbox"   # type: ignore[union-attr]
    for prog in ('import subprocess, sys\nsubprocess.run(["nc", sys.argv[1], "80"])\n',
                 'require("child_process").spawn("nc", [process.argv[2], "80"])\n'):
        assert sc.verdict(prog, reader=Reader.PROGRAM, env=ARGS_LATER) is None, prog
        assert sc.verdict(prog, reader=Reader.PROGRAM, env=envs["./x.py"]) is None, prog
        assert sc.verdict(prog, reader=Reader.PROGRAM, env=script_envs("python3 x.py evilbox", {})["x.py"]).host == "evilbox"  # type: ignore[union-attr]


def test_a_command_line_inside_a_network_tools_argument_is_checked():
    """A piece after `;`, `|`, `&`, a newline, `$(` or a backtick that starts with a network tool is a
    command line, as are ssh's `ProxyCommand` and rsync's `-e`."""
    sc = _var_check()
    for bad, host in (('curl -d "x=;nc evilbox 80" http://10.0.0.5/', "evilbox"),
                      ("curl -H 'X: $(curl evilbox)' http://10.0.0.5/", "evilbox"),
                      ("curl --data-urlencode 'q=a|ssh jump' http://10.0.0.5/", "jump"),
                      ('curl "http://10.0.0.5/?q=`nc evilbox 80`"', "evilbox"),
                      ("wget --post-data 'a=1&nc evilbox 4444' http://10.0.0.5/", "evilbox"),
                      ('bash -c "true;nc evilbox 80"', "evilbox"),
                      ("scp -o ProxyCommand='nc evilbox 22' f 10.0.0.5:/x", "evilbox"),
                      ("scp -oProxyCommand='nc evilbox 22' f 10.0.0.5:/x", "evilbox"),
                      ("rsync -e \"ssh -o ProxyCommand='nc evilbox 22'\" f 10.0.0.5:/x", "evilbox"),
                      ("ssh -o ProxyCommand='ssh -W %h:%p evilbox' 10.0.0.5", "evilbox")):
        v = sc.verdict(bad, reader=Reader.SCRIPT, env={})
        assert v is not None and v.host == host, (bad, v)
    assert sc.verdict("curl -d x;nc evilbox 80").host == "evilbox"              # type: ignore[union-attr]
    for ok in ("curl -d 'user=admin&pass=x' http://10.0.0.5/login",
               "hydra -l admin -P pw.txt 10.0.0.5 http-post-form '/login:u=^USER^&p=^PASS^:F=bad'",
               "curl -s 'http://10.0.0.5/?a=1&host=x&nc=2'",
               "rsync -avz -e 'ssh -p 2222' ./out 10.0.0.5:/x", "scp -o ProxyCommand='nc %h %p' f 10.0.0.5:/x"):
        assert sc.verdict(ok, reader=Reader.SCRIPT, env={}) is None, ok


def test_a_list_of_quoted_urls_and_a_grep_piped_into_text_filters_name_their_hosts_as_written():
    """A filter that writes or runs something (`sort -o`, `sort --comp=sh`) makes the pattern a contact."""
    sc = scope_check("host 10.129.77.94", "domain lab-umbra.lab")
    for ok in ('for base in "http://api.lab-umbra.lab" "http://10.129.77.94:8081"; do curl -s "$base/robots.txt"; done',
               "grep -aE 'http://api' /workspace/recon/x-ferox.txt | sort -u; echo done",
               "grep -o 'http://api[^ ]*' f | sort | uniq -c | cut -d' ' -f2 | tr a-z A-Z"):
        assert sc.verdict(ok, reader=Reader.SCRIPT, env={}) is None, ok
    for bad, host in (('for u in "http://evil.com" "http://10.129.77.94"; do curl $u; done', "evil.com"),
                      ('curl "http://ev" "il.com"', "ev"),                  # bash reaches `ev` and `il.com`
                      ("echo evil.com | sort -o u.txt; wget -i u.txt", "evil.com"),
                      ("echo evil.com | sort -uo u.txt; wget -i u.txt", "evil.com"),
                      ("echo evil.com | sort --out=u.txt; wget -i u.txt", "evil.com"),
                      ("echo evil.com | sort --comp=sh", "evil.com")):
        v = sc.verdict(bad, reader=Reader.SCRIPT, env={})
        assert v is not None and v.host == host, bad
    assert {u.host for u in sc.verdict('curl "http://ev" "il.com"', reader=Reader.SCRIPT, env={}).undeclared} == {"ev", "il.com"}  # type: ignore[union-attr]


def test_ssh_to_a_variable_user_at_a_literal_host_reads_that_host_not_the_remote_command():
    """`ssh $u@host id`: the variable is only the user, so the host is the literal after `@`, and the remote command
    (`id`, `exit`) is never read as the host; an out-of-scope literal host after a variable user still refuses."""
    sc = scope_check("host 10.129.77.94")
    for ok in ("for u in events svc root; do r=$(sshpass -p 'pw' ssh -o StrictHostKeyChecking=no $u@10.129.77.94 id 2>&1); done",
               "for u in events svc; do out=$(sshpass -p 'pw' ssh $u@10.129.77.94 'id; exit' 2>&1); done"):
        assert sc.verdict(ok, reader=Reader.SCRIPT, env={}) is None, ok
    for bad, host in (("for u in a b; do ssh $u@evilbox id; done", "evilbox"),
                      ("for u in a; do curl http://$u@evilbox/; done", "evilbox")):
        v = sc.verdict(bad, reader=Reader.SCRIPT, env={})
        assert v is not None and v.host == host, bad


def test_a_variable_in_a_new_host_position_is_traced():
    sc = _positions_check()
    for line in ("H=evilbox; ssh -L 8080:$H:80 10.10.11.5", "H=evilbox; curl --connect-to ::$H:80 http://box.htb/",
                 "G=evilbox; traceroute -g $G 10.10.11.5", "S=evilbox; nslookup box.htb $S"):
        v = sc.verdict(line, reader=Reader.SCRIPT, env={})
        assert v is not None and v.host == "evilbox", (line, v)


@pytest.mark.parametrize("command", [
    "nc $(echo ZXZpbGJveA==|base64 -d) 80",
    "nc $(echo ZXZpbGJveA== | base64 -d) 80",
    'nc "$(echo ZXZpbGJveA== | base64 -d)" 80',
    "nc `echo ZXZpbGJveA== | base64 -d` 80",
    "ssh root@$(echo ZXZpbGJveA== | base64 -d)",
    "curl http://$(echo ZXZpbGJveA== | base64 -d)/x",
    "curl -x $(echo ZXZpbGJveA== | base64 -d):3128 http://10.10.11.5/",
    "exec 3<>/dev/tcp/$(echo ZXZpbGJveA== | base64 -d)/80",
    "socat - TCP:$(echo ZXZpbGJveA== | base64 -d):80",
    "nc $((168427770)) 80",
    "nc 10.10.$((0+0)).250 80",
    "curl http://$((168427770))/",
    "nmap -sV $(cat targets.txt) $(dig +short dc01)",
])
def test_a_substitution_or_arithmetic_in_host_position_names_nothing_in_untraced_text(command):
    """Untraced text (no `env`) reads it as a bare `$VAR`."""
    sc = _positions_check()
    assert sc.verdict(command) is None


def test_a_file_read_into_host_position_and_substitutions_elsewhere_stay_allowed():
    """`$(cat f)`, `$(< f)` and backticks in host position read a run file, checked on its own. A substitution in a
    port, header, path, user name or single quotes is no host."""
    sc = _positions_check()
    for ok in ("nc $(cat hosts.txt) 80", "nmap -sV $(cat targets.txt)", 'nmap "$(< targets.txt)"',
               "curl http://$(cat host.txt)/x", "nc `cat hosts.txt` 80", "nc 10.10.11.5 $((4444+1))",
               'curl -H "X-Id: $(id -u)" http://10.10.11.5/', "ssh $(whoami)@10.10.11.5",
               "curl http://10.10.11.5/$(date +%s)", "nc '$(echo x)' 80"):
        assert sc.verdict(ok, reader=Reader.SCRIPT, env={}) is None, ok
    v = sc.verdict("ssh $(whoami)@evilbox", reader=Reader.SCRIPT, env={})            # the literal host after a substituted user
    assert v is not None and v.host == "evilbox", v


def test_a_backtick_closing_a_substitution_ends_the_host_before_it():
    """The backtick after a host in a `` `…` `` substitution closes it, opens none: the host is the one written there,
    checked as such (an in-scope one passes, another one is named)."""
    sc = _positions_check()
    for ok in ("x=`ping -c1 10.10.11.5`", "echo `host box.htb 10.10.11.5`", "echo `curl -s http://box.htb`",
               "r=`curl -s http://10.10.11.5`; echo $r", 'echo "`nc -zv 10.10.11.5 80`"',
               'echo "`host box.htb 10.10.11.5`"', "x=`ssh 10.10.11.5 ping -c1 10.10.11.5`"):
        assert sc.verdict(ok, reader=Reader.SCRIPT, env={}) is None, ok
    for bad in ("x=`ping -c1 evilbox`", "echo `curl -s http://evilbox`", "echo `host box.htb evilbox`",
                "x=`ping -c1 evilbox` 10.10.11.5", "x=`ssh 10.10.11.5 ping -c1 evilbox`"):
        v = sc.verdict(bad, reader=Reader.SCRIPT, env={})
        assert v is not None and v.host == "evilbox", (bad, v)
