"""The noise guard (`mcp/noiseguard.py`): 100 unspaced requests or more to one host, 10 that each try a password, a
brute-force tool's run and a full AD collection are refused and ask a `noise` gate naming the burst's form (a path, `tool:<name>` or `*`). An
approval of that form on the host unlocks it until a denial; a denied form is refused with no new gate."""
import types
from typing import cast

import pytest
from fixtures.commands import run_with
from fixtures.coordinator import decided, open_gate
from fixtures.linecheck_scope import passed
from fixtures.poc import gate
from fixtures.pod import DirPod
from fixtures.worker import caller, mcp_over, refused_reason, refused_text, scope_check, scope_ctx, tool_text

from magi.commands import REGISTRY
from magi.commands.core import CommandError, Ctx
from magi.mcp import noiseguard
from magi.mcp.calltext import CallText
from magi.state import Refused
from magi.state import gates as GT

BURST = ("python3 - <<'EOF'\nimport json\nBASE = 'http://10.0.0.1'\n"
         "def call(method, path, body):\n    pass\n"
         "pw = open('evidence/provided/ext.audit2_acme.com.password').read().strip()\n"
         "for i in range({n}):\n    call(\"POST\", \"/session\", {{\"email\": \"a@b.c\", \"password\": pw}}){sleep}\nEOF")


def _session(tmp_path, **kw):
    ctx = scope_ctx(tmp_path, **kw)
    return ctx, caller(mcp_over(ctx, DirPod(tmp_path, programs=("convert.bin", "login.bin", "probe.bin"))))


def _run(call, command):
    return tool_text(call("exec", command=command))


def _burst(n=10, sleep=""):
    return BURST.format(n=n, sleep=sleep)


def test_the_incident_login_loop_is_refused_with_one_pending_noise_gate(tmp_path):
    ctx, call = _session(tmp_path)
    for _ in range(2):                                         # a retry asks nothing more
        assert "noise gate is open" in refused_text(call("exec", command=_burst()))
    [g] = GT.of(ctx.store.state, kind="noise")
    assert g["status"] == "pending" and "10.0.0.1" in g["next_step"] and "/session" in g["next_step"]


@pytest.mark.parametrize("status", ["approved", "denied"])
def test_a_noise_gate_decided_between_the_read_and_its_ask_reaches_the_session_through_its_read_alone(
        tmp_path, monkeypatch, status):
    """G3, G4. A gate decided between the guard's read and its ask keeps its decision; the refusal tells none, and the
    next call runs under the approval or meets the denial."""
    ctx, call = _session(tmp_path)
    cmd = "while true; do curl -s http://10.0.0.1; done"
    real = noiseguard.read
    given: list[CallText] = []                                 # the text the call handed the guard

    def decided_after_the_read(ctx_, text):
        given.append(text)
        got = real(ctx_, text)
        if got is not None and not GT.of(ctx_.store.state, kind="noise"):
            ctx_.store.apply(got.ask.event, actor=ctx_.actor, stamp=ctx_.stamp)
            decided(ctx_.store, "h1", status, got.ask.event["next_step"])
        return got
    monkeypatch.setattr(noiseguard, "read", decided_after_the_read)
    refusal = refused_text(call("exec", command=cmd))
    assert "noise gate is open" in refusal and status.upper() not in refusal, refusal
    assert [g["status"] for g in GT.of(ctx.store.state, kind="noise")] == [status]
    if status == "approved":
        ctx.rule(noiseguard, given[0])                                          # passes (not run: the loop is endless)
    else:
        assert "operator denied" in refused_text(call("exec", command=cmd))


@pytest.mark.parametrize("command, endpoint", [
    ("for i in $(seq 1 150); do curl -s http://10.0.0.1/api/items/$i; done", "/api/items"),    # a plain GET sweep
    ("for i in {1..130}; do curl -s \"http://10.0.0.1/search?q=$i\" -o /dev/null; done", "/search"),
    ("go() { for i in $(seq 1 150); do curl -s http://10.0.0.1/api/items/$i; done; }; go", "/api/items"),    # opened on its line
    ("python3 - <<'EOF'\nimport requests\nfor i in range(150):\n    requests.get('http://10.0.0.1/api/items')\nEOF",
     "/api/items"),
    (("python3 - <<'EOF'\nimport requests\nBASE = 'http://10.0.0.1'\ndef get(p):\n    return requests.get(BASE + p)\n"
      "for i in range(120):\n    get('/health')\nEOF"), "/health"),                       # the request is in a helper
    ("while true; do curl -s http://10.0.0.1; done", None),                               # unbounded: no endpoint named
    ("seq 1 140 | xargs -P 8 -I{} curl -s http://10.0.0.1/x/{}", "/x"),                   # parallel fan-out
    (("python3 - <<'EOF'\nimport requests\nfrom concurrent.futures import ThreadPoolExecutor\n"
      "with ThreadPoolExecutor(20) as ex:\n    list(ex.map(lambda i: requests.get('http://10.0.0.1/a'), range(100)))\nEOF"),
     None),
    ("python3 - <<'EOF'\nimport requests\nfor i in range(5, 105):\n    requests.get('http://10.0.0.1/a')\nEOF", "/a"),
    (_burst(sleep="\n    time.sleep(0.2)"), None),                                        # a sleep under the spacing
    ("hydra -l admin -P rockyou.txt ssh://10.0.0.1", "tool:hydra"),                       # a brute-force tool
    ("proxychains4 -f pc.conf hydra -l admin -P rockyou.txt ssh://10.0.0.1", "tool:hydra"),    # behind a runner
    ("T=hydra; $T -l admin -P rockyou.txt ssh://10.0.0.1", "tool:hydra"),                 # under a variable
    ("sh -c 'hydra -l admin -P rockyou.txt ssh://10.0.0.1'", "tool:hydra"),               # in a shell's line
    ("hy\"\"dra -l admin -P rockyou.txt ssh://10.0.0.1", "tool:hydra"),                   # its name quoted
    ("$'\\x68ydra' -l admin -P rockyou.txt ssh://10.0.0.1", "tool:hydra"),
    ("seq 1 140 | xa\\rgs -P 8 -I{} curl -s http://10.0.0.1/x/{}", "/x"),
    ("seq 1 140 | 'para'llel curl -s http://10.0.0.1/x/{}", "/x"),
])
def test_any_request_burst_on_one_host_is_refused(tmp_path, command, endpoint):
    """G1. Behind a runner, under a variable, in an `sh -c` line and however its name is quoted too."""
    ctx, call = _session(tmp_path)
    assert "noise gate is open" in refused_text(call("exec", command=command))
    [g] = GT.of(ctx.store.state, kind="noise")
    assert "10.0.0.1" in g["next_step"] and (endpoint is None or endpoint in g["next_step"])


@pytest.mark.parametrize("command, burst", [
    ("cat paths.txt | xargs --max-procs=8 -n1 -I{} curl -s http://10.0.0.1/{}", True),
    ("cat paths.txt | xargs -P 8 sh -c 'curl -s http://10.0.0.1/$0'", True),    # in the line a shell is handed
    ("sh -c 'parallel curl -s http://10.0.0.1/{} :::: paths.txt'", True),
    ("curl -sZ" + " http://10.0.0.1/a" * 100, True),                            # its URLs, all at once
    ("curl -sZ http://10.0.0.1/a http://10.0.0.1/b", False),
    ("seq 1 5 | xargs -P 5 -I{} curl -s http://10.0.0.1/{}", False),            # five
    ("cat paths.txt | xargs -n1 -P1 curl -s http://10.0.0.1/", False),          # one at a time
    ("cat paths.txt | xargs -P 8 grep -l http://10.0.0.1/up", False),           # no request
])
def test_a_request_a_runner_runs_several_at_once_is_a_burst_wherever_the_line_holds_it(tmp_path, command, burst):
    """G1. A network tool run several at once for the items read (class `burst`), itself or in a shell's line, or
    sending its own URLs at once, is a burst."""
    ctx, call = _session(tmp_path)
    assert _run(call, command).startswith("REFUSED") == burst
    assert bool(GT.of(ctx.store.state, kind="noise")) == burst


@pytest.mark.parametrize("command, burst", [
    ("for s in a b c d e f g h i j; do smbclient //10.0.0.1/$s -U u%$s -c ls; done", True),    # the UNC path names the host
    ("for d in a b c d e f g h i j; do psexec.py \"acme/u:pw@10.0.0.1\" hostname; done", True),    # a target spec
    ("for w in $(cat words.txt); do echo \"http://10.0.0.1/$w\" | httpx -silent -mc 200; done", True),   # stdin: list
    ("for p in $(cat pw.txt); do mongosh 10.0.0.1 -u admin -p \"$p\" --eval ping; done", True),   # no slot
    ("for d in a b c d e f g h i j; do git -C $d log -1; done", False),        # git's row reads a host in `u@h:r` alone
    ("for i in a b c d e f g h i j; do nc -lvnp 4444; done", False),           # a listener names no destination
])
def test_a_request_is_an_invocation_that_names_a_destination_or_reads_a_target_list(tmp_path, command, burst):
    """A request is an invocation that yields a contact or reads a target list; a tool whose row reads a host only in a
    shape (a UNC path, a target spec, an scp-like remote) makes one only where its arguments spell that shape."""
    ctx, call = _session(tmp_path)
    assert _run(call, command).startswith("REFUSED") == burst
    assert bool(GT.of(ctx.store.state, kind="noise")) == burst


@pytest.mark.parametrize("command", [
    _burst(sleep="\n    time.sleep(1.5)"),                                  # spaced by the loop itself
    _burst(9),                                                              # nine tries of a password
    "for i in $(seq 1 10); do curl -s -X POST http://10.0.0.1/session -d 'password=x'; sleep 2; done",
    "for i in {1..3}; do curl -s -X POST http://10.0.0.1/session -d 'password=x'; done",
    "for i in {1..50}; do echo $i; done; curl -s http://10.0.0.1/",         # the request is outside the loop
    "for i in {1..50}; do echo \"curl http://10.0.0.1/$i\"; done",          # a mention, not a request
    "curl -s -X POST http://10.0.0.1/session -d 'password=x'",              # a single attempt
    "seq 1 40 | xargs -P 1 -I{} curl -s http://10.0.0.1/x/{}",              # one at a time
    "nmap -sV -p- 10.0.0.1",                                                # a scanner: held by scope and rate, not here
    "ffuf -u http://10.0.0.1/FUZZ -w /usr/share/wordlists/common.txt",
])
def test_spaced_short_or_single_commands_pass(tmp_path, command):
    ctx, call = _session(tmp_path)
    assert not _run(call, command).startswith("REFUSED")
    assert GT.of(ctx.store.state, kind="noise") == []


# what a text sends to one host: (the text, its requests, whether each carries a password); None: the text does not state it
COUNTS = {
    "99": ("for i in {1..99}; do curl -s http://10.0.0.1/a; done", False),
    "100": ("for i in {1..100}; do curl -s http://10.0.0.1/a; done", True),
    "99 at once": ("seq 1 99 | xargs -P 9 -I{} curl -s http://10.0.0.1/{}", False),
    "100 at once": ("seq 1 100 | xargs -P 9 -I{} curl -s http://10.0.0.1/{}", True),
    "9 passwords in a form": ("for i in {1..9}; do curl -s -d \"user=a&password=$i\" http://10.0.0.1/a; done", False),
    "10 passwords in a form": ("for i in {1..10}; do curl -s -d \"user=a&password=$i\" http://10.0.0.1/a; done", True),
    "9 passwords in JSON": ("for i in {1..9}; do curl -s -d '{\"passwd\":\"'$i'\"}' http://10.0.0.1/a; done", False),
    "10 passwords in JSON": ("for i in {1..10}; do curl -s -d '{\"passwd\":\"'$i'\"}' http://10.0.0.1/a; done", True),
    "9 passwords behind the user": ("for p in {1..9}; do curl -s -u admin:$p http://10.0.0.1/a; done", False),
    "10 passwords behind the user": ("for p in {1..10}; do curl -s -u admin:$p http://10.0.0.1/a; done", True),
    "10 passwords by a function": ("go() { ldapsearch -H ldap://10.0.0.1 -D cn=a -w $1; }; for p in {1..10}; do go $p; done", True),
    "a user alone": ("for u in {1..20}; do curl -s -u admin http://10.0.0.1/a; done", False),
    "one-time codes": ("for i in {1..20}; do curl -s -d otp=$i http://10.0.0.1/a; done", False),
    "ten passwords beside more reads": (("for i in {1..60}; do curl -s http://10.0.0.1/a; done; "
                                         "for p in {1..10}; do curl -s -d pass=$p http://10.0.0.1/b; done"), True),
    "39 by 95": ("for a in {1..39}; do for b in {1..95}; do curl -s http://10.0.0.1/$a/$b; done; done", True),
    "9 by 11": ("for a in {1..9}; do for b in {1..11}; do curl -s http://10.0.0.1/$a/$b; done; done", False),
    "3 by 4 passwords": ("for a in 1 2 3; do for b in 1 2 3 4; do curl -s -u $a:$b http://10.0.0.1/; done; done", True),
    "an unknown number by 3": ("for a in $L; do for b in 1 2 3; do curl -s http://10.0.0.1/$b; done; done", True),
    "a countdown of 100": ("for i in $(seq 100 -1 1); do curl -s http://10.0.0.1/$i; done", True),
    "a range by threes": ("for i in {1..99..3}; do curl -s -d pass=x http://10.0.0.1/$i; done", True),
    "9 passwords by a range's step": ("for i in {1..27..3}; do curl -s -d pass=$i http://10.0.0.1/; done", False),
    "a pause between rounds of 50": ("for a in 1 2 3; do for b in {1..50}; do curl -s http://10.0.0.1/; done; sleep 1; done", False),
    "a loop that calls one": ("go() { for b in {1..50}; do curl -s http://10.0.0.1/; done; }; for a in 1 2 3; do go; done", True),
    "a loop in a line handed on": ("for a in 1 2 3; do sh -c 'for b in {1..50}; do curl -s http://10.0.0.1/; done'; done", True),
    "a second host in a header": ("for p in $L; do curl -s -H 'Host: admin.internal' -d \"password=$p\" http://10.0.0.1/a; done", True),
    "a second host in a parameter": ("for i in {1..100}; do curl -s 'http://10.0.0.1/go?next=http://b.acme.com/'; done", True),
    "9 passwords in quoted JSON": ("for p in {1..9}; do curl -s -d \"{\\\"password\\\":\\\"$p\\\"}\" http://10.0.0.1/a; done", False),
    "10 passwords in quoted JSON": ("for p in {1..10}; do curl -s -d \"{\\\"password\\\":\\\"$p\\\"}\" http://10.0.0.1/a; done", True),
    "10 pairs in one variable": (f"for c in {' '.join(f'u{i}:p{i}' for i in range(10))}; do curl -s -u \"$c\" http://10.0.0.1/a; done", True),
    "10 users in one variable": (f"for c in {' '.join(f'u{i}' for i in range(10))}; do curl -s -u \"$c\" http://10.0.0.1/a; done", False),
    "10 passwords by sshpass": ("for p in {1..10}; do sshpass -p \"$p\" ssh admin@10.0.0.1 id; done", True),
    "10 passwords in sshpass's variable": ("for p in {1..10}; do SSHPASS=$p sshpass -e ssh admin@10.0.0.1 id; done", True),
    "10 passwords in a switch": ("for p in {1..10}; do xfreerdp /u:a /p:$p /v:10.0.0.1; done", True),
    "10 passwords of a client": ("for p in {1..10}; do sqlcmd -S 10.0.0.1 -U sa -P $p -Q 'select 1'; done", True),
    "10 passwords in an option by its name": ("for p in {1..10}; do ./login.bin 10.0.0.1 --password \"$p\"; done", True),
    "a path that ends in p": ("for i in {1..20}; do curl -s http://10.0.0.1/p:$i; done", False),
    "an end the line gives, 9": ("N=9; for i in $(seq 1 $N); do curl -s -d pass=$i http://10.0.0.1/; done", False),
    "an end the line gives, 10": ("N=10; for i in $(seq 1 \"$N\"); do curl -s -d pass=$i http://10.0.0.1/; done", True),
    "an end nothing gives": ("for i in $(seq 1 $N); do curl -s http://10.0.0.1/$i; done", True),
    "an end a command gives": ("for i in $(seq 1 $(wc -l < w.txt)); do curl -s http://10.0.0.1/$i; done", True),
    "an end nothing gives, at once": ("seq 1 $N | xargs -P 9 -I{} curl -s http://10.0.0.1/{}", True),
    "an end before a redirection": ("for i in $(seq 1 9 2>/dev/null); do curl -s -d pass=$i http://10.0.0.1/; done", False),
    "a range beside a list nothing gives": ("for i in {1..3} $L; do curl -s http://10.0.0.1/$i; done", True),
    "60 and 60": ("for i in {1..60}; do curl -s http://10.0.0.1/a; done; for i in {1..60}; do curl -s http://10.0.0.1/b; done", True),
    "60 and 39": ("for i in {1..60}; do curl -s http://10.0.0.1/a; done; for i in {1..39}; do curl -s http://10.0.0.1/b; done", False),
    "60 and a number nothing gives": ("for i in {1..60}; do curl -s http://10.0.0.1/; done; for i in $L; do curl -s http://10.0.0.1/; done", True),
    "60 and 9 passwords": (("for i in {1..60}; do curl -s http://10.0.0.1/a; done; "
                            "for p in {1..9}; do curl -s -d pass=$p http://10.0.0.1/b; done"), False),
    "5 and 5 passwords": (("for p in {1..5}; do curl -s -d pass=$p http://10.0.0.1/; done; "
                          "for p in {6..10}; do curl -s -d pass=$p http://10.0.0.1/; done"), True),
    "5 and 5 passwords, a pause between": (("for p in {1..5}; do curl -s -d pass=$p http://10.0.0.1/; done; sleep 1; "
                                           "for p in {6..10}; do curl -s -d pass=$p http://10.0.0.1/; done"), False),
    "5 passwords by a function called twice": ("go() { for p in {1..5}; do curl -s -d pass=$p http://10.0.0.1/; done; }; go; go", True),
    "two by 30 and 30": (("for a in 1 2; do for b in {1..30}; do curl -s http://10.0.0.1/a; done; "
                          "for b in {1..30}; do curl -s http://10.0.0.1/b; done; done"), True),
    "6 passwords set outside, for 2 users": ("for p in {1..6}; do D=\"pass=$p\"; for u in a b; do curl -s -d \"$D&u=$u\" http://10.0.0.1/; done; done", True),
    "60 at once and 60": ("seq 1 60 | xargs -P 9 -I{} curl -s http://10.0.0.1/{}; for i in {1..60}; do curl -s http://10.0.0.1/; done", True),
    "9 at once by 11": ("seq 1 9 | xargs -P 9 -I{} sh -c 'for b in {1..11}; do curl -s http://10.0.0.1/{}/$b; done'", False),
    "the word sleep in a text": ("for i in {1..100}; do curl -s -d 'description=sleep 1' http://10.0.0.1/; echo sleep 5; done", True),
    "a pause in a function": ("nap() { sleep 1; }; for i in $L; do curl -s http://10.0.0.1/; nap; done", False),
    "a pause in a shell's line": ("for i in $L; do sh -c 'curl -s http://10.0.0.1/; sleep 1'; done", False),
    "a pause in a program": ("for i in $L; do curl -s http://10.0.0.1/; python3 -c 'import time; time.sleep(1)'; done", False),
    "a loop around what runs at once": ("for a in 1 2 3; do seq 1 50 | xargs -P 9 -I{} curl -s http://10.0.0.1/{}; done", True)}
# a login the row of the command names: the same each round, or one that may change
READS = ("PW=$(grep '^P=' f | cut -d= -f2-); for t in {}; do timeout 60 proxychains4 -q dacledit.py -ldaps -dc-ip 10.0.0.1 "
         "\"LAB/bob.t:$PW\" -action read -target-dn \"$t\"; done")
TEN = "for p in {{1..10}}; do {}; done".format
COUNTS |= {
    "12 reads with one login": (READS.format(" ".join(f'"OU={i},DC=a,DC=lab"' for i in range(12))), False),
    "100 reads with one login": (READS.format(" ".join(f'"OU={i},DC=a,DC=lab"' for i in range(100))), True),
    "a sweep of 50 with basic auth": ("for i in {1..50}; do curl -s -u bob:pw http://10.0.0.1/items/$i; done", False),
    "a sweep of 100 with basic auth": ("for i in {1..100}; do curl -s -u bob:pw http://10.0.0.1/items/$i; done", True),
    "one login by an option for the password": (TEN("smbclient //10.0.0.1/s$p -U bob --password pw -c ls"), False),
    "one login in a function": ("go() { curl -s -u bob:pw http://10.0.0.1/$1; }; " + TEN("go $p"), False),
    "one login in a shell's line": (TEN("sh -c 'smbclient //10.0.0.1/s -U bob --password pw -c ls'"), False),
    "one login for each item": ("seq 1 10 | xargs -P 9 -I{} curl -s -u bob:pw http://10.0.0.1/{}", False),
    "one login that quotes a variable's name": (TEN("curl -s -u 'bob:a$p' http://10.0.0.1/"), False),
    "a login by the loop's variable": (TEN('dacledit.py -dc-ip 10.0.0.1 "LAB/bob:$p" -action read'), True),
    "a user by the loop's variable": (TEN("smbclient //10.0.0.1/s -U $p --password pw -c ls"), True),
    "a login by what the loop reads": ("while read -r w; do curl -s -u \"bob:$w\" http://10.0.0.1/; done < l", True),
    "a login by the body's assignment": (TEN('W=x$p; curl -s -u "bob:$W" http://10.0.0.1/'), True),
    "a login by a function's argument": ('go() { curl -s -u "bob:$1" http://10.0.0.1/; }; ' + TEN("go $p"), True),
    "a login by a function's local": ('go() { local w=$1; curl -s -u "bob:$w" http://10.0.0.1/; }; ' + TEN("go $p"), True),
    "a login by an array's element": ("L=(a b); " + TEN('curl -s -u "bob:${L[$p]}" http://10.0.0.1/'), True),
    "a login by an element the loop counts to": (
        "n=0; while ((n<10)); do curl -s -u \"bob:${L[n]}\" http://10.0.0.1/; ((n++)); done", True),
    "a login by a substitution": (TEN('curl -s -u "bob:$(sed -n ${p}p l)" http://10.0.0.1/'), True),
    "a login by an item": ("seq 1 10 | xargs -P 9 -I{} curl -s -u bob:{} http://10.0.0.1/", True),
    "a login by an item of another name": ("seq 1 10 | xargs -P 9 -I % curl -s -u bob:% http://10.0.0.1/", True),
    "a login by an item in a shell's line": ("seq 1 10 | xargs -P 9 -I{} sh -c 'W={}; curl -s -u bob:$W http://10.0.0.1/'", True),
    "a login a shell's line quotes": (TEN("sh -c \"curl -s -u 'bob:$p' http://10.0.0.1/\""), True),
    "basic auth beside 9 passwords in a form": (
        "for p in {1..9}; do curl -s -u svc:pw -d \"password=$p\" http://10.0.0.1/; done", False),
    "basic auth beside 10 passwords in a form": (TEN('curl -s -u svc:pw -d "password=$p" http://10.0.0.1/'), True),
    # `seq` with an option
    **{f"seq {args}": (f"for i in $(seq {args}); do curl -s http://10.0.0.1/$i; done", burst) for args, burst in (
        ("-w 1 30", False), ("1 30 -w", False), ("-w 1 100", True), ("1 100 -w", True), ("-s , 1 30", False),
        ("-f '%03g' 1 30", False), ("-f \"%03g\" 100", True), ("--equal-width 1 30", False), ("-s ' ' 50 -1 1", False),
        ("-w 1 $N", True), ("1 $N -w", True), ("-w 1 $(wc -l < f)", True), ("5 -w 100", True))},
    "seq with an option, at once": ("seq -w 1 30 | xargs -P 9 -I{} curl -s http://10.0.0.1/{}", False)}
PY = "python3 - <<'EOF'\nimport requests\nU = 'http://10.0.0.1/a'\n{}EOF"
AT_ONCE = "from concurrent.futures import ThreadPoolExecutor as T\ndef fire(n):\n    {}\n"
COUNTS |= {name: (PY.format(source), burst) for name, source, burst in (
    ("a program's 39 by 95", "for a in range(39):\n    for b in range(95):\n        requests.get(U)\n", True),
    ("a program's 9 by 11", "for a in range(9):\n    for b in range(11):\n        requests.get(U)\n", False),
    ("a program's countdown of 100", "for a in range(100, 0, -1):\n    requests.get(U)\n", True),
    ("a program's 99 by a range's step", "for a in range(2, 200, 2):\n    requests.get(U)\n", False),
    ("a comprehension's 11 by 12", "x = [requests.get(U) for a in range(11) for b in range(12)]\n", True),
    ("a program's loop that calls one", "def go():\n    for b in range(50):\n        requests.get(U)\nfor a in range(3):\n    go()\n", True),
    ("a program's 60 and 60", "for a in range(60):\n    requests.get(U)\n" * 2, True),
    ("a program's 60 and 60, a pause between", "for a in range(60):\n    requests.get(U)\ntime.sleep(1)\n" * 2, False),
    ("a program's 9 by 11 in a function", "def go():\n    for b in range(11):\n        requests.get(U)\nfor a in range(9):\n    go()\n", False),
    ("a race of 60", AT_ONCE.format("return requests.get(U)") + "with T(9) as ex:\n    list(ex.map(fire, range(60)))\n", False),
    ("a race of 30 by a session that signed in", "s = requests.Session()\ns.post(U, data={'password': 'x'})\n"
     + AT_ONCE.format("return s.post(U).status_code < 400") + "with T(30) as ex:\n    list(ex.map(fire, range(30)))\n", False),
    ("5 races of 30, a pause between", AT_ONCE.format("return requests.post(U)")
     + "for r in range(5):\n    with T(30) as ex:\n        list(ex.map(fire, range(30)))\n    time.sleep(1)\n", True),
    ("12 passwords at once", AT_ONCE.format("return requests.post(U, data={'password': n})")
     + "with T(4) as ex:\n    list(ex.map(fire, range(12)))\n", True),
    ("9 passwords as basic auth", "for p in range(9):\n    requests.get(U, auth=('admin', p))\n", False),
    ("a program's second host in a header", "for i in range(100):\n    requests.get(U, headers={'Host': 'b.acme.com'})\n", True),
    ("a program's second host in an address", "for i in range(100):\n    requests.get('http://10.0.0.1/a?u=http://b.acme.com/')\n", True),
    ("10 passwords as basic auth", "for p in range(10):\n    requests.get(U, auth=('admin', p))\n", True))}
# a list the text spells out, each form beside a burst of it, and a list that a file, a command or a glob makes
EACH = "for t in \"${{T[@]}}\"; do curl -s {} http://10.0.0.1/$t; done".format
PORTS = "for p in $PORTS; do curl -s http://10.0.0.1:$p/; done"
LOOP = "\nfor p in {}:\n    requests.get(U + p)\n".format
QUOTED = lambda n: ", ".join(f'"/{i}"' for i in range(n))
COUNTS |= {
    "words with a ?": ("for p in /server-status \"/x\" /server-status?auto; do curl -s http://10.0.0.1$p; done", False),
    "100 words with a ?": (f"for p in {' '.join(f'/x?{i}' for i in range(100))}; do curl -s http://10.0.0.1$p; done", True),
    "a word with a ? and a *": ("for p in /x?a /y?*; do curl -s http://10.0.0.1$p; done", True),
    "an array": ("T=('DC=a,DC=lab' 'OU=(x),DC=a'\n \"OU=c d\"); " + EACH(""), False),
    "an array of 100": (f"T=({' '.join(f'a{i}' for i in range(100))}); " + EACH(""), True),
    "an array of 9 passwords": (f"T=({' '.join(f'a{i}' for i in range(9))}); " + EACH("-d pass=$t"), False),
    "an array of 10 passwords": (f"T=({' '.join(f'a{i}' for i in range(10))}); " + EACH("-d pass=$t"), True),
    "an array's 10 passwords in one text": ("T=('0 1 2 3 4' '5 6 7 8 9'); for t in ${T[@]}; do curl -s -d pass=$t http://10.0.0.1/; done", True),
    "an array's 9 passwords in one text": ("T=('0 1 2 3 4' '5 6 7 8'); for t in ${T[@]}; do curl -s -d pass=$t http://10.0.0.1/; done", False),
    "an array a loop fills by its subscripts": ("T=(a); for i in $(cat f); do T[$i]=x; done; " + EACH(""), True),
    "an array by a variable": ("B=x; T=(\"$B/a\" \"$B/b\"); " + EACH(""), False),
    "an array that is added to": ("T=(a b); while read -r l; do T+=(\"$l\"); done < f; " + EACH(""), True),
    "an array a file is in": ("T=(a $(cat f)); " + EACH(""), True),
    "an array a file is in by a variable": ("U=$(cat f); T=(a $U); " + EACH(""), True),
    "an array a file fills": ("T=(a); mapfile -t T < f; " + EACH(""), True),
    "an array of a glob": ("T=(a *.txt); " + EACH(""), True),
    "an array's subscripts": ("T=(a b); for i in \"${!T[@]}\"; do curl -s http://10.0.0.1/$i; done", True),
    "seven names read with one login": (
        (f"T=({' '.join(repr(f'OU={i},DC=a,DC=lab') for i in range(7))}); PW=$(cat p); for t in \"${{T[@]}}\"; do proxychains4 -q "
         "dacledit.py -dc-ip 10.0.0.1 \"LAB/bob:$PW\" -action read -target-dn \"$t\"; done"), False),
    "a variable's words": ("PORTS=\"80 443 8080\"; " + PORTS, False),
    "a variable's 100 words": (f"PORTS=\"{' '.join(map(str, range(100)))}\"; " + PORTS, True),
    "a variable's words, one a glob": ("PORTS=\"80 *\"; " + PORTS, True),
    "a variable's words, parted otherwise": ("IFS=,; PORTS=80,443; " + PORTS, True),
    "a variable a loop adds to": ("PORTS=80; for i in {1..200}; do PORTS=\"$PORTS $((i % 2))\"; done; " + PORTS, True),
    "a program that reads a file": (
        ("cd /tmp && python3 - <<'EOF'\nimport re, glob\nfor fn in sorted(glob.glob('*.js')):\n    s = open(fn).read()\n"
         "    n = s.count('api')\n    if n: print(fn, n, [m.start() for m in re.finditer('api', s)][:10])\nEOF"), False),
    "a subshell": ("for i in 1 2; do (curl -s http://10.0.0.1/$i); done", False),
    "100 rounds of a subshell": ("for i in {1..100}; do (curl -s http://10.0.0.1/$i); done", True),
    "10 passwords in a subshell, at once": ("for p in {1..10}; do (curl -s -u bob:$p http://10.0.0.1/ &); done", True),
    "20 ports by a shell's own device": (
        "for p in {1..20}; do (timeout 2 bash -c \"echo > /dev/tcp/10.0.0.1/$p\") 2>/dev/null && echo $p; done", False),
    "10 passwords a bare read takes": ("for i in {1..10}; do read -r; curl -s -u \"bob:$REPLY\" http://10.0.0.1/; done < p", True),
    "9 passwords a bare read takes": ("for i in {1..9}; do read -r; curl -s -u \"bob:$REPLY\" http://10.0.0.1/; done < p", False),
    "tuples over two lines": (
        ("python3 - <<'EOF'\nimport subprocess\nfor label, url in [(\"a, b\", \"http://10.0.0.1/a\"),   # it's one, two\n"
         "                   (\"b\", \"http://10.0.0.1/b\")]:\n    r = subprocess.run([\"curl\", \"-s\", url], capture_output=True)\nEOF"), False),
    "a program's list whose output goes on": (
        ("python3 -u - <<'EOF' 2>&1 | tee x\nimport requests\nfor a, u in [('x', 'http://10.0.0.1/a'),\n             ('y', 'http://10.0.0.1/b')]:\n"
         "    requests.get(u)\nEOF"), False),
    "a program's 60 whose output a file takes": (             # a line that is Python too: a shift and a comparison
        "python3 <<'EOF' > x\nimport requests\nfor a in range(60):\n    requests.get('http://10.0.0.1/a')\nEOF", False),
    "a program's list in a line of its own": (
        "cd /tmp && python3 -c \"\nimport requests\nP = ['/a', '/b']\nfor p in P:\n    requests.get('http://10.0.0.1/' + p)\n\"", False),
    "a program's 100 in a line of its own": (
        "cd /tmp && python3 -c \"\nimport requests\nP = ['/a', '/b'] * 50\nfor p in P:\n    requests.get('http://10.0.0.1/' + p)\n\"", True),
    "a loop beside a program": (
        ("python3 -c 'import requests; [requests.get(\"http://10.0.0.1/x\" + p) for p in [1, 2]]'; "
         "for i in $(cat f); do curl -s http://10.0.0.1/$i; done"), True),
    "a program's name in a line": ("python3 -c 'import requests; P = [\"/a\", \"/b\"]; [requests.get(\"http://10.0.0.1/x\" + p) for p in P]'", False),
    **{name: (PY.format(source), burst) for name, source, burst in (
        ("a list of lists", LOOP('[("a", [1, 2]), ("b", {"k": (3, 4)})]'), False),
        ("a list over 100 lines", LOOP("[\n" + QUOTED(100).replace(", ", ",\n") + "\n]"), True),
        ("a list over 99 lines", LOOP("[\n" + QUOTED(99).replace(", ", ",\n") + "\n]"), False),
        ("a list's name", f"P = [{QUOTED(2)}]" + LOOP("P"), False),
        ("the name of a list of 100", f"P = [{QUOTED(100)}]" + LOOP("P"), True),
        ("a list's name in calls", f"P = [{QUOTED(2)}]" + LOOP("enumerate(sorted(P, key=lambda x: x[0]), 1)"), False),
        ("two lists' names", f"P = [{QUOTED(2)}]\nQ = (1, 2)" + LOOP("zip(P, Q)"), False),
        ("a dict's items", 'P = {"a": 1,\n     "b": [2, 3]}' + LOOP("P.items()"), False),
        ("the items of a dict of 100", f"P = {{{', '.join(f'{i}: 1' for i in range(100))}}}" + LOOP("P.items()"), True),
        ("a list that is shown", f"P: list = [{QUOTED(2)}]\nif P:\n    print(len(P), P[0], f'{{P}}')" + LOOP("P"), False),
        ("a list a second name adds to", "P = ['/a']\nQ = P\nQ.extend(open('f'))" + LOOP("P"), True),
        ("a list that a call may add to", "P = ['/a']\nload(P)" + LOOP("P"), True),
        ("a number by its name", "N = 99" + LOOP("range(N)"), False),
        ("100 by its name", "N = 100" + LOOP("range(N)"), True),
        ("a request after a loop that found nothing", "for x in open('f'):\n    if 'a' in x:\n        break\nelse:\n    requests.get(U)\n", False),
        ("a name that is appended to", "P = ['/a']\nP.append(x)" + LOOP("P"), True),
        ("a name that is extended", "P = ['/a']\nP += open('f').read().split()" + LOOP("P"), True),
        ("a name given twice", "P = ['/a']\nP = open('f').read().split()" + LOOP("P"), True),
        ("a name an argument has", "P = ['/a']\ndef go(P):\n  for p in P:\n    requests.get(U + p)\n", True),
        ("a list another call fills", "P = []\nload(P)" + LOOP("P"), True),
        ("a list times 50", "P = ['/a', '/b'] * 50" + LOOP("P"), True),
        ("a list and a file's", LOOP("['/a'] + open('f').readlines()"), True),
        ("a list a list is spread in", LOOP("['/a', *X]"), True),
        ("a comprehension's list", "P = [x for x in open('f')]" + LOOP("P"), True),
        ("the command line's list", LOOP("sys.argv[1:]"), True),
        ("the letters of a text", LOOP("'0123456789abcdef'"), False),
        ("80 of a list at most", LOOP("rows[:80]"), False),
        ("100 of a list at most", LOOP("rows[2:100]"), True),
        ("a loop in one line", f"P = [{QUOTED(2)}]\nfor p in P: requests.get(U + p)\n", False),
        ("a loop in one line over a file's", "for p in open('f'): requests.get(U + p)\n", True),
        ("a comprehension in a request", "requests.get(U, params={k: v for k, v in open('f')})\n", False),
        ("a comprehension over a request's reply", "x = [n for n in requests.get(U).json() if n]\n", False),
        ("a comprehension of requests over a file's", "x = [requests.get(U + n) for n in open('f')]\n", True),
        ("a comprehension that a request filters", "x = [n for n in open('f') if requests.get(U + n).ok]\n", True),
        ("9 passwords in a list", f"for p in [{QUOTED(9)}]:\n    requests.get(U, auth=('admin', p))\n", False),
        ("10 passwords in a list", f"P = [{QUOTED(10)}]\nfor p in P:\n    requests.get(U, auth=('admin', p))\n", True),
        ("lists of 9 by 12", f"P = [{QUOTED(9)}]\nfor p in P:\n    for q in [{QUOTED(12)}]:\n        requests.get(U + p + q)\n", True))}}


@pytest.mark.security
@pytest.mark.parametrize("name", COUNTS)
def test_g1_a_burst_begins_at_100_requests_and_at_10_where_each_carries_a_password(tmp_path, name):
    """G1: loops in one another multiply, loops after one another add up, and a number the text does not state asks. A pause
    frees a loop, never what runs at once."""
    ctx, call = _session(tmp_path)
    command, burst = COUNTS[name]
    assert _run(call, command).startswith("REFUSED") == burst
    assert bool(GT.of(ctx.store.state, kind="noise")) == burst


@pytest.mark.parametrize("command, on", [
    (f"for h in {' '.join(f'10.0.0.{i}' for i in range(1, 13))}; do curl -s http://$h/api/items; done", ""),    # a few each
    ("for i in {1..60}; do curl -s http://10.0.0.1/a; done; for i in {1..60}; do curl -s http://10.0.0.2/a; done", ""),
    ("for i in $(seq 1 60); do curl -s http://10.0.0.$i/; done; for i in $(seq 1 60); do curl -s http://10.0.0.$i/a; done", ""),
    ("curl -s http://10.0.0.2/; for i in {1..100}; do curl -s http://10.0.0.1/a; done", "10.0.0.1/a"),
    ("for p in {1..10}; do getTGT.py corp.lab/bob:$p -dc-ip 10.0.0.1; done", "10.0.0.1"),       # a realm is no destination
    ("for p in {1..9}; do getTGT.py corp.lab/bob:$p -dc-ip 10.0.0.1; done", ""),
    ("for p in {1..10}; do getTGT.py corp.lab/bob:$p; done", "corp.lab"),                        # but where nothing else is
    ("for p in {1..10}; do nxc smb 10.0.0.1 -d corp.lab -u bob -p $p; done", "10.0.0.1"),
    ("for p in {1..10}; do psexec.py corp.lab/bob:$p@10.0.0.1 id; done", "10.0.0.1")])
def test_a_burst_is_on_the_one_destination_of_the_commands_that_repeat(tmp_path, command, on):
    ctx, call = _session(tmp_path, policy="allow")
    assert _run(call, command).startswith("REFUSED") == bool(on)
    asked = GT.of(ctx.store.state, kind="noise")
    assert [f" on {on} " in g["next_step"] for g in asked] == [True] * bool(on), asked


@pytest.mark.parametrize("command", [
    "for w in $(cat w.txt); do ./probe.bin -u \"http://10.0.0.1/$w\"; done",
    "while read -r w; do timeout 5 ./probe.bin --target 10.0.0.1 --word \"$w\"; done < w.txt",
    "for w in $(cat w.txt); do $TOOL http://10.0.0.1/; done",
    "for p in $(cat w.txt); do python3 -m login http://10.0.0.1/login admin \"$p\"; done",       # behind an interpreter
    "T=10.0.0.1; for p in $(cat w.txt); do ./login.bin $T admin \"$p\"; done",                  # by a variable of the line
    "T=10.0.0.1; bash -c 'for p in $(cat w.txt); do ./login.bin 10.0.0.1 \"$p\"; done'",
    "for p in $(cat w.txt); do ldapsearch -x -H ldap://10.0.0.1 -D cn=a -w \"$p\"; done",
    "go() {\n  ./login.bin 10.0.0.1 \"$1\"\n}\nfor p in $(cat w.txt); do go \"$p\"; done",
    "for p in $(cat w.txt); do bash -c \"echo $p > /dev/tcp/10.0.0.1/80\"; done",
    "go() { local p=$1; ./login.bin 10.0.0.1 \"$p\"; }; for p in $(cat w.txt); do go \"$p\"; done",    # a function in one line
    "function go { ./login.bin 10.0.0.1 \"$1\"; }; for p in $(cat w.txt); do go \"$p\"; done",
    "sh -c 'go() { ./login.bin 10.0.0.1 $1; }; for p in $(cat w.txt); do go $p; done'",
    "ssh u@10.0.0.1 'for p in $(cat w.txt); do r=$(curl -s http://127.0.0.1:8080/$p); done'"])      # the host's own loopback
def test_any_command_that_contacts_the_host_in_a_loop_is_a_request_whatever_its_row(tmp_path, command):
    ctx, call = _session(tmp_path)
    assert "noise gate is open" in refused_text(call("exec", command=command))
    [g] = GT.of(ctx.store.state, kind="noise")
    assert "10.0.0.1" in g["next_step"]


@pytest.mark.parametrize("command", [
    "for f in $(cat files.txt); do ./convert.bin report.pdf \"$f\"; done; curl -s http://10.0.0.1/",
    "for f in $(cat files.txt); do mkdir -p \"out/$f\"; date; done; ./probe.bin http://10.0.0.1/",
    "for w in a b c; do ./probe.bin \"http://10.0.0.1/$w\"; done",
    "for w in $(cat w.txt); do ./probe.bin \"http://10.0.0.1/$w\"; sleep 5; done",
    "for f in cn=a cn=b cn=c; do ldapsearch -x -H ldap://10.0.0.1 \"$f\"; done",
    "for w in $(cat w.txt); do echo \"http://10.0.0.1/$w\" >> urls.lst; done",               # a printer asks nothing
    "for w in $(cat w.txt); do H=10.0.0.1; [ \"$H\" = \"$w\" ] && echo same; done",
    "for p in $(cat w.txt); do ./probe.bin 127.0.0.1 $p; done; curl -s http://10.0.0.1/",
    "go() { ./login.bin 10.0.0.1 a; }; for p in $(cat w.txt); do date; done; go",               # called once, after the loop
    "for w in $(cat w.txt); do echo \"curl http://10.0.0.1/$w\"; done",                       # a mention, not a request
    "python3 - <<'EOF'\nimport requests\nfor i in range(9):\n    requests.get('http://10.0.0.1/a')\nEOF",
    "python3 - <<'EOF'\nfor i in range(50):\n    requests.get('http://10.0.0.1/a')\n    await asyncio.sleep(2)\nEOF",
    "python3 - <<'EOF'\nd = {'http://10.0.0.1/': 1}\nfor i in range(50):\n    d.get(i)\nEOF",    # no client's call
    "curl -s http://10.0.0.1/a | python3 -c 'import json,sys; [print(x) for x in json.load(sys.stdin)]'",
    "python3 - <<'EOF'\nurls = []\nfor i in range(100):\n    urls.append(f'http://10.0.0.1/{i}')\nEOF"])
def test_a_loop_whose_commands_contact_nothing_or_the_host_a_few_times_or_spaced_passes(tmp_path, command):
    ctx, call = _session(tmp_path)
    assert not tool_text(call("exec", command=command)).startswith("REFUSED")
    assert GT.of(ctx.store.state, kind="noise") == []


def test_a_host_only_the_engagements_scope_makes_a_name_is_one_a_loop_requests(tmp_path):
    """Only scope.in makes `dc01.corp.acmelan`, whose ending is not public, a host for a tool no row names."""
    ctx, call = _session(tmp_path)
    ctx.scope = scope_check("host 10.0.0.1", "domain corp.acmelan", rules=ctx.store)
    assert "noise gate is open" in refused_text(
        call("exec", command="for p in $(cat w.txt); do ./login.bin dc01.corp.acmelan \"$p\"; done"))
    [g] = GT.of(ctx.store.state, kind="noise")
    assert "dc01.corp.acmelan" in g["next_step"]


@pytest.mark.parametrize("items, burst", [
    ("'?id=1' '(a|b)' '{{7*7}}' \"it's $X\"", False),                       # four words, whatever the quotes hold
    ("$'a\\tb' 'seq 1 50' \"{1..50}\" x\\ y", False),
    ("'[@]'", False), ("'[@]' '.files[@]' \"[@]$X\" '${L[@]}'", False),     # a list's subscript no expansion holds
    (" ".join(f"'/a?q={i} b'" for i in range(10)), True),
    ("\\\n " + " \\\n ".join(f"\"$B/{i}\"" for i in range(12)), True),       # a list on lines of its own
    ("{1..8} 'a?b'", False), ("{1..9} 'a?b'", True), ("{1..12}", True),     # a range is the words it makes
    ("a?b /c?d=1", False), ("a?b *.txt", True), ("a *.txt", True), ("a $L", True), ("a $(cat w.txt)", True), ("a \"$@\"", True), ("\"${L[@]}\"", True)])
def test_a_for_lists_count_is_the_words_bash_makes_of_it(tmp_path, items, burst):
    """What quotes hold is one item; a glob, a variable or a substitution outside them, and `"$@"`, is as many as it
    gives, which the line does not state."""
    ctx, call = _session(tmp_path)
    assert _run(call, f"for q in {items}; do curl -s -d password=a \"http://10.0.0.1/$q\"; done").startswith("REFUSED") == burst
    assert bool(GT.of(ctx.store.state, kind="noise")) == burst


@pytest.mark.parametrize("command", [
    "cat urls.txt | xargs -P 8 -n1 curl -s", "cat urls.txt | xargs -P 8 -I% curl -s %",
    "xargs -P 8 sh -c 'curl -s \"$0\"' < urls.txt", "parallel curl -s {} :::: urls.txt",
    "while read -r u; do curl -s \"$u\"; done < urls.txt", "cat urls.txt | while read u; do curl -s $u; done"])
def test_a_burst_whose_urls_a_file_holds_is_gated_on_the_rows_host(tmp_path, command):
    """The item a per-item runner or a read loop fills into a URL is a destination the line does not spell."""
    ctx, call = _session(tmp_path)
    (tmp_path / "ws/urls.txt").write_text("http://10.0.0.1/a\nhttp://10.0.0.1/b\n")
    assert "noise gate is open" in refused_text(call("exec", command=command))
    [g] = GT.of(ctx.store.state, kind="noise")
    assert g["handler"] == "h1" and " on h1 " in g["next_step"]


def test_a_burst_on_a_destination_the_line_does_not_spell_is_gated_on_the_rows_host(tmp_path):
    ctx, call = _session(tmp_path)
    command = "for w in $(cat w.txt); do curl -s \"http://$DC/$w\"; done"
    assert "noise gate is open" in refused_text(call("exec", command=command))
    [g] = GT.of(ctx.store.state, kind="noise")
    assert g["handler"] == "h1" and "request loop on h1/" in g["next_step"]
    decided(ctx.store, "h1", "approved", g["next_step"])
    assert not tool_text(call("exec", command=command)).startswith("REFUSED")
    assert not tool_text(call("exec", command="while curl -s localhost:80; do :; done; nc $DC 80")).startswith("REFUSED")


def test_an_approval_for_another_endpoint_or_host_does_not_unlock(tmp_path):
    ctx, call = _session(tmp_path)
    gate(ctx, "request burst: a request loop on 10.0.0.1/session/mfa", kind="noise",
         burst=["/session/mfa"])                                                       # `/session` is not `/session/mfa`
    gate(ctx, "request burst: a request loop on 10.0.0.1/session", kind="noise", row="h2", burst=["/session"])
    assert "noise gate is open" in refused_text(call("exec", command=_burst()))


def test_an_unlocked_endpoint_leaves_the_hosts_other_endpoints_gated(tmp_path):
    ctx, call = _session(tmp_path)
    gate(ctx, "loud request burst: a request loop on 10.0.0.1/session", kind="noise", burst=["/session"])
    other = "for i in {1..130}; do curl -s http://10.0.0.1/api/items; done"
    assert "noise gate is open" in refused_text(call("exec", command=other))
    loops = "for i in {1..60}; do curl -s http://10.0.0.1/session; done; "
    assert not _run(call, loops * 2).startswith("REFUSED")
    assert "noise gate is open" in refused_text(call("exec", command=loops + loops.replace("session", "b")))    # no one path
    assert [g["facts"]["burst"] for g in GT.of(ctx.store.state, kind="noise", status="pending")] == [["/api/items"], ["*"]]


@pytest.mark.parametrize("actor, who", [("operator", "the operator"), ("coordinator", "the gate policy")])
def test_a_denied_gate_is_a_hard_block_that_opens_no_new_gate_and_says_whose_the_denial_is_and_where(tmp_path, actor, who):
    ctx, call = _session(tmp_path)
    for kind, name, value in (("noise", "burst", "/session"), ("state-change", "build", "CVE-2024-1234")):
        open_gate(ctx.store, "h1", kind, f"a {name}", actor="coordinator", facts={name: [value]})
        ctx.store.apply({"kind": "gate.decide", "scope_item": "h1", "next_step": f"a {name}", "status": "denied"}, actor=actor)
        ctx.store.apply({"kind": "gate.close", "scope_item": "h1", "next_step": f"a {name}"}, actor="coordinator")
    before = len(ctx.store.state["gates"]["open"])
    for said in (refused_text(call("exec", command=_burst())),
                 refused_text(call("exec", command="/workspace/builds/CVE-2024-1234/exploit")),
                 refused_text(call("gate_request", kind="noise", next_step="again", burst="/session"))):
        assert f"{who} denied" in said, said
    with pytest.raises(Refused, match=f"{who} denied the burst /session"):
        open_gate(ctx.store, "h1", "noise", "again", actor="coordinator", facts={"burst": ["/session"]})
    row = "http://h1:8080"
    for kind, asks, where, fields in (("check", "h2", "every row", {"facts": {"check": ["sha256:aa http://h1"]}}),
                                      ("operator", row, row, {"ask": GT.CRACK, "facts": {"target": "hashes.txt"}})):
        open_gate(ctx.store, row, kind, "first", actor="coordinator", **fields)
        ctx.store.apply({"kind": "gate.decide", "scope_item": row, "next_step": "first", "status": "denied"}, actor=actor)
        ctx.store.apply({"kind": "gate.close", "scope_item": row, "next_step": "first"}, actor="coordinator")
        with pytest.raises(Refused, match=f"denied the .* on {where}: "):
            open_gate(ctx.store, asks, kind, "again", actor="coordinator", **fields)
    assert len(ctx.store.state["gates"]["open"]) == before


def test_a_path_covers_itself_and_no_path_under_or_above_it(tmp_path):
    """G3. An approved path covers no path above or under it, nor one that only starts or ends it."""
    ctx, call = _session(tmp_path)
    gate(ctx, "a request loop on 10.0.0.1/admin/session", kind="noise", burst=["/admin/session"])
    gate(ctx, "a request loop on 10.0.0.1/session/mfa", kind="noise", burst=["/session/mfa"])
    assert "noise gate is open" in refused_text(call("exec", command=_burst()))
    [asked] = GT.of(ctx.store.state, kind="noise", status="pending")
    assert asked["facts"]["burst"] == ["/session"]
    decided(ctx.store, "h1", "approved", asked["next_step"])
    assert not _run(call, _burst()).startswith("REFUSED")
    assert "noise gate is open" in refused_text(call("exec", command="for i in {1..130}; do curl -s http://10.0.0.1/admin; "
                                                                      "done"))


def test_a_path_keeps_its_case_and_a_variable_path_reads_as_no_path(tmp_path):
    """G3. A burst's path keeps its case, and a variable path reads as `*`, which an approved path does not cover."""
    ctx, call = _session(tmp_path)
    gate(ctx, "a request loop on 10.0.0.1/Session", kind="noise", burst=["/Session"])
    gate(ctx, "a request loop on 10.0.0.1/api/items", kind="noise", burst=["/api/items"])
    assert "noise gate is open" in refused_text(call("exec", command=_burst()))
    assert "noise gate is open" in refused_text(call("exec", command="for i in $(seq 1 150); do curl -s "
                                                                      "http://10.0.0.1/api/items/$i; done"))
    assert sorted(g["facts"]["burst"][0] for g in GT.of(ctx.store.state, kind="noise", status="pending")) == [
        "*", "/session"]


def test_a_stale_cards_deny_of_a_gate_approved_since_is_refused_and_ends_no_standing_approval(tmp_path):
    """A Deny on a card made while the gate was pending is refused once another surface approved it, and the approval
    stands; only `deny --opening` ends it."""
    ctx, call = _session(tmp_path)
    assert "noise gate is open" in refused_text(call("exec", command=_burst()))
    [asked] = GT.of(ctx.store.state, kind="noise", status="pending")
    opening = GT.recorded(ctx.store, lambda h: h.opening(*GT.identity(asked)))
    decided(ctx.store, "h1", "approved", asked["next_step"])
    card = cast(Ctx, types.SimpleNamespace(store=ctx.store, state=ctx.store.state, actor="operator", opening=opening,
                                           ledger=None))
    with pytest.raises(CommandError):
        run_with(REGISTRY["deny"], card, target="h1")
    assert not _run(call, _burst()).startswith("REFUSED")


# ---------------------------------------------------------------- a full AD collection

BH = "/opt/tools/BloodHound-CE.py/venv/bin/bloodhound-ce-python -d corp.lab -u bob -p pw -ns 10.0.0.1"


def _collector(tmp_path):
    ctx = scope_ctx(tmp_path, policy="gate")
    ctx.store.apply({"kind": "directory.upsert", "domain": "corp.lab"})
    return ctx


@pytest.mark.security
@pytest.mark.parametrize("command", [
    f"{BH} -c All --zip", f"{BH} --zip", f"{BH} -c DCOnly,Session", f"cd /workspace/recon && {BH} -c all",
    "bloodhound-python -d corp.lab -u bob -p pw -ns 10.0.0.1", "rusthound-ce -d corp.lab -i 10.0.0.1 -u bob -p pw -z",
    "nxc ldap 10.0.0.1 -u bob -p pw --bloodhound --dns-server 10.0.0.1",
    "nxc ldap 10.0.0.1 -u bob -p pw --bloodhound --collection All",
    "nxc winrm 10.0.0.1 -u bob -p pw -x 'SharpHound.exe -c All'",
])
def test_a_collection_that_asks_every_computer_of_a_domain_waits_for_one_noise_gate(tmp_path, command):
    """A full collection reaches computers its line does not name, so it asks one gate for every collector, and the
    refusal names the run that needs none."""
    ctx = _collector(tmp_path)
    for _ in range(2):
        assert "DCOnly" in refused_reason(passed, ctx, command)
    [g] = GT.of(ctx.store.state)
    assert (g["kind"], g["status"], g["facts"]["burst"]) == ("noise", "pending", ["tool:full-collection"])
    assert "every computer of the domain" in g["next_step"]
    decided(ctx.store, "h1", "approved", g["next_step"])
    passed(ctx, command)
    passed(ctx, f"{BH} -c All")


@pytest.mark.parametrize("command", [
    f"{BH} -c DCOnly --zip", f"{BH} -c Group,ACL", f"{BH} --help",
    "rusthound-ce -d corp.lab -i 10.0.0.1 -u bob -p pw -c DCOnly -z",
    "nxc ldap 10.0.0.1 -u bob -p pw --bloodhound --collection DCOnly --dns-server 10.0.0.1",
    "nxc ldap 10.0.0.1 -u bob -p pw --users", "command -v bloodhound-python",
    "nxc winrm 10.0.0.1 -u bob -p pw -x 'Invoke-BloodHound -CollectionMethod DCOnly -DomainController 10.0.0.1'",
])
def test_a_collection_that_reads_the_controller_alone_runs_with_no_gate(tmp_path, command):
    ctx = _collector(tmp_path)
    passed(ctx, command)
    assert not GT.of(ctx.store.state)


def test_a_scout_is_told_to_hand_a_full_collection_back_and_opens_no_gate(tmp_path):
    ctx = scope_ctx(tmp_path, "scout")
    why = refused_reason(passed, ctx, "nxc ldap 10.0.0.1 -u bob -p pw --bloodhound")
    assert "hand the full one back" in why and "DCOnly" in why and not GT.of(ctx.store.state)
