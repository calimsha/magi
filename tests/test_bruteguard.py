"""The brute-force guard (`mcp/bruteguard.py`): while the row owes its `credential-stores` and `services` foothold
checks, online wordlist guessing is refused, one known credential tried across many users excepted. Offline cracking
waits for the operator's `crack` gate, which no mode or `roe.auto_approve` decides and which binds the input it names."""
from typing import cast

import pytest
from fixtures.pod import DirPod
from fixtures.scope import scope_check
from fixtures.worker import caller, mcp_over, refused_text, scope_ctx, tool_text

from magi.exec.extract import walk
from magi.exec.service import CallStopped, ExecError
from magi.mcp import bruteguard
from magi.state import gates as GT

CRACK = "hashcat -m 1000 hashes.txt rockyou.txt"


def _session(tmp_path, role="handler", mode="ctf"):
    ctx = scope_ctx(tmp_path, role)
    ctx.store.apply({"kind": "setting.set", "key": "mode", "value": mode}, actor="operator")
    ctx.scope = scope_check("host 10.0.0.1", rules=ctx.store)
    return ctx, caller(mcp_over(ctx, DirPod(tmp_path)))


def _crack_gates(ctx):
    return [g for g in ctx.store.state["gates"]["open"] if g.get("ask") == GT.CRACK and g["status"] == "pending"]


def _owed(ctx):
    """Row h1 gained an identity, so it owes its foothold checks."""
    ctx.store.apply({"kind": "attempt", "scope_item": "h1", "facet": "shell", "outcome": "achieved",
                     "account": {"name": "noah.b"}, "not_a_finding": "a foothold"})


def _settled(ctx):
    """The two checks the guard gates on are answered."""
    _owed(ctx)
    ctx.store.apply({"kind": "map.upsert_host", "host": "h1", "facts": [
        f"foothold.{c}=noah.b|checked" for c in bruteguard.BRUTE_CHECKS]})


@pytest.mark.parametrize("command", [
    "hydra -L users.txt -P rockyou.txt ssh://10.0.0.1",
    "medusa -h 10.0.0.1 -U users.txt -P words.txt -M ssh",
    "ncrack -p 22 --user admin -P words.txt 10.0.0.1",
    "patator ssh_login host=10.0.0.1 user=admin password=FILE0 0=rockyou.txt",
    "crowbar -b rdp -s 10.0.0.1/32 -U users.txt -C pass.txt",
    "kerbrute bruteuser --dc 10.0.0.1 users.txt pass.txt",
    "kerbrute passwordspray --dc 10.0.0.1 users.txt 'Password123'",
    "netexec smb 10.0.0.1 -u admin -H hashes.txt --continue-on-success",
    "crackmapexec smb 10.0.0.1 -u users.txt -p /workspace/words.lst",
    "sh -c 'hydra -L u.txt -P rockyou.txt ssh://10.0.0.1'",
    "sudo hydra -l admin -P rockyou.txt ssh://10.0.0.1",
])
def test_each_online_wordlist_command_is_refused_while_checks_are_owed(tmp_path, command):
    ctx, call = _session(tmp_path)
    for name in ("rockyou.txt", "words.txt", "pass.txt", "hashes.txt", "u.txt", "words.lst"):
        (cast(DirPod, ctx.exec).ws / name).write_text("x\n")         # the list files the pod holds
    _owed(ctx)
    text = refused_text(call("exec", command=command))
    assert "last resort" in text and "foothold.credential-stores" in text and "foothold.services" in text
    assert "record_map" in text and ctx.store.state["gates"]["open"] == []     # refused outright: no gate opens


@pytest.mark.parametrize("command", ["proxychains4 -f pc.conf hydra -L users.txt -P rockyou.txt ssh://10.0.0.1",
                                     "T=hydra; $T -L users.txt -P rockyou.txt ssh://10.0.0.1",
                                     "python3 /opt/x/patator.py ssh_login host=10.0.0.1 user=a password=FILE0 0=users.txt"])
def test_a_guess_behind_a_runner_or_under_a_variable_is_refused_while_checks_are_owed(tmp_path, command):
    """G1. A guesser behind a runner, under a variable or run as an interpreter's program file guesses as a bare one."""
    ctx, call = _session(tmp_path)
    for name in ("users.txt", "rockyou.txt", "pc.conf"):
        (cast(DirPod, ctx.exec).ws / name).write_text("x\n")
    _owed(ctx)
    text = refused_text(call("exec", command=command))
    assert "last resort" in text and "foothold.credential-stores" in text and "foothold.services" in text
    assert ctx.store.state["gates"]["open"] == []


@pytest.mark.parametrize("command, refused", [
    ("hydra -l admin -Prockyou.txt ssh://10.0.0.1", "last resort"),                 # the value joined to its option
    ("hydra -fVC combos.txt ssh://10.0.0.1", "last resort"),                        # the option at a cluster's end
    ("kerbrute_linux_amd64 --dc 10.0.0.1 bruteuser rockyou.txt admin", "last resort"),    # a build, its options first
    ("nxc smb 10.0.0.1 -u admin --password=Winter1 Winter2", "last resort"),        # an option that takes several words
    ("patator ldap_login host=10.0.0.1 binddn=cn=admin bindpw=FILE0 0=rockyou.txt", "last resort"),
    ("proxychains4 -f pc.conf hydra -L users.txt -Prockyou.txt ssh://10.0.0.1", "last resort"),    # behind a runner
    ("T=hydra; $T -L users.txt -P rockyou.txt ssh://10.0.0.1", "last resort"),      # the one word `$T` holds
    ("hashcat64.bin -m1000 hashes.txt rockyou.txt", "operator's decision"),
    ("john-avx2 --show-foo hashes.txt", "operator's decision"),                     # no option that lists results
    ("john -wordlist=/usr/share/wordlists/rockyou.txt hashes.txt", "operator's decision"),    # one dash, no `-h` in it
    ("john-avx2 -wordlist=/usr/share/wordlists/rockyou.txt hashes.txt", "operator's decision"),
])
def test_a_guess_or_a_crack_is_what_the_tools_row_says_of_its_arguments(tmp_path, command, refused):
    """G1. A command's class is its row's, read from the arguments as the tool reads them."""
    ctx, call = _session(tmp_path, role="scout")
    ctx.store.apply({"kind": "map.upsert_host", "host": "h1", "facts": ["os=linux"]})
    _owed(ctx)
    assert refused in refused_text(call("exec", command=command))
    assert ctx.store.state["gates"]["open"] == []


@pytest.mark.parametrize("command", ["proxychains4 -f pc.conf hashcat -m 1000 hashes.txt rockyou.txt",
                                     "H=hashcat; $H -m 1000 hashes.txt rockyou.txt"])
def test_a_crack_behind_a_runner_or_under_a_variable_waits_for_the_operator(tmp_path, command):
    """G1. A crack behind a runner or under a variable waits for the operator, and no gate opens until the worker asks."""
    ctx, call = _session(tmp_path)
    text = refused_text(call("exec", command=command))
    assert "last resort the operator decides" in text and "gate_request" in text and _crack_gates(ctx) == []


def test_a_value_nxc_takes_is_a_word_list_once_it_names_a_file_of_the_pod(tmp_path):
    """G1. nxc's single `-p` value is one reused password until it names a file of the pod: then it is guessing, held
    while foothold checks are owed."""
    ctx, call = _session(tmp_path)
    _owed(ctx)
    line = "nxc smb 10.0.0.1 -u users.txt -p secret.txt"
    assert "last resort" not in tool_text(call("exec", command=line))
    (cast(DirPod, ctx.exec).ws / "secret.txt").write_text("x\n")
    assert "last resort" in refused_text(call("exec", command=line))
    _settled(ctx)
    assert "last resort" not in tool_text(call("exec", command=line))


def test_a_call_stopped_while_the_guard_asks_the_pod_for_a_word_list_runs_nothing(tmp_path, monkeypatch):
    """A pod that cannot be asked whether a value names a file leaves it one credential; a call stopped at that question
    runs nothing."""
    ctx, call = _session(tmp_path)
    pod = cast(DirPod, ctx.exec)
    line, sh = "nxc smb 10.0.0.1 -u users.txt -p secret.txt", pod.sh
    for error, ran in ((ExecError("the pod does not answer"), [line]), (CallStopped("the session ended"), [])):
        def asked(script, error=error, **kw):
            if script == "test -f secret.txt":
                raise error
            return sh(script, **kw)
        monkeypatch.setattr(pod, "sh", asked)
        pod.ran.clear()
        call("exec", command=line)
        assert pod.ran == ran


@pytest.mark.parametrize("command, held", [
    # `--` ends what a repeating option takes: the host after it is no second password
    ("nxc smb 10.0.0.1 -u svc -p example-password -- app.example.test", []),
    ("nxc smb 10.0.0.1 -u svc -p example-password Winter1 -- app.example.test", ["online"]),
    # patator's combo keyword in any key's value is a guess; a file keyword outside a password's key is not one
    ("patator http_fuzz url='http://10.0.0.1/login?u=COMBO00&p=COMBO01' 0=c.txt", ["online"]),
    ("patator telnet_login host=10.0.0.1 inputs='COMBO00\\nCOMBO01' 0=c.txt", ["online"]),
    ("patator http_fuzz url=http://10.0.0.1/FILE0 0=words.txt", []),
    # one known credential for one user or many is reuse, a list of user names enumeration, one pair one guess
    ("hydra -l admin -p 'Password123' ssh://10.0.0.1", []),
    ("hydra -L users.txt -p 'Password123' ssh://10.0.0.1", []),
    ("nxc smb 10.0.0.1 -u users.txt -p 'Password123'", []),
    ("nxc smb 10.0.0.1 -u admin -H 5f4dcc3b5aa765d61d8327deb882cf99", []),
    ("kerbrute userenum --dc 10.0.0.1 users.txt", []),
    ("medusa -h 10.0.0.1 -u admin -p x -M ssh", []),
    # a run that cracks, and one that shows, tests or identifies
    ("hashcat hashes.txt -a 3 ?a?a?a", ["crack"]), ("hashcat -m 0 h.txt -r rules/best64.rule", ["crack"]),
    ("/usr/bin/hashcat64.bin -m 1000 hashes.txt wordlist.lst", ["crack"]),
    ("john hashes.txt --wordlist=rockyou.txt", ["crack"]), ("john --wordlist=w.lst --rules hashes.txt", ["crack"]),
    ("hashcat --show hashes.txt", []), ("hashcat --help", []), ("hashcat -m 1000 hashes.txt -b", []),
    ("hashcat --identify h.txt", []), ("john --show hashes.txt", []), ("john --test", []), ("john --list=formats", []),
])
def test_the_values_a_guesser_is_given_are_read_as_its_tool_reads_them(command, held):
    """G1. Guessing and cracking are told from what each tool takes from the line."""
    assert [f.kind for f in bruteguard.found(walk.walk(command))] == held


def test_gate_request_crack_builds_the_operator_gate_and_refuses_an_empty_tried(tmp_path):
    ctx, call = _session(tmp_path)
    refused = refused_text(call("gate_request", kind="crack", target="hashes.txt", tried="",
                                next_step="hashcat -m 1000 hashes.txt rockyou.txt"))
    assert "tried is empty" in refused and "last resort" in refused and _crack_gates(ctx) == []
    out = tool_text(call("gate_request", kind="crack", target="hashes.txt",
                         tried="read /etc/ssh/sshd_config (no keys); checked the credential stores (none)",
                         next_step="hashcat -m 1000 hashes.txt rockyou.txt"))
    assert "parked" in out
    [g] = _crack_gates(ctx)
    assert g["facts"]["target"] == "hashes.txt" and "sshd_config" in g["facts"]["tried"]
