"""The brute-force guard (`mcp/bruteguard.py`): while the row owes its `credential-stores` and `services` foothold
checks, online wordlist guessing is refused, one known credential tried across many users excepted. Offline cracking
waits for the operator's `crack` gate, which no mode or `roe.auto_approve` decides and which binds the input it names, unless its
guesses all come from a word list his brief names (`roe.crack_lists`)."""
import hashlib
import json
from typing import cast

import pytest
from fixtures.pod import DirPod, local_pod
from fixtures.scope import scope_check
from fixtures.worker import caller, mcp_over, refused_text, scope_ctx, tool_text, worker_ctx

from magi.engagement.models import Roe
from magi.exec.extract import walk
from magi.exec.service import CallStopped, ExecError
from magi.mcp import bruteguard
from magi.state import cracks as CR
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


# ---------------------------------------------------------------- a crack the brief decides

WEB = "admin:$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/X4.VTtYWQ5Gd7y1Ea\n"                 # a row of a web application's table
WPA = "WPA*02*4d4fe7aac3a2cecab195321ceb99a7d0*fc690c158264*f4747f87f9f4*686173686361742d6573736964***\n"
TICKET = "$krb5tgs$23$*{0}$CORP.TEST$corp.test/{0}*$0f{1}$a1b2c3d4e5f60718293a4b5c6d7e8f90\n"      # what a service ticket's request leaves
# the end of a run of hashcat 6.2.6 and of john 1.9.0-jumbo-1, as each prints it
EXHAUSTED = """Session..........: hashcat
Status...........: Exhausted
Hash.Mode........: 0 (MD5)
Guess.Base.......: File (big.txt)
Guess.Queue......: 1/1 (100.00%)
Recovered........: 0/1 (0.00%) Digests (total), 0/1 (0.00%) Digests (new)
Progress.........: 300000/300000 (100.00%)
"""
RUNTIME = EXHAUSTED.replace("Exhausted", "Aborted (Runtime)").replace("300000/300000 (100.00%)", "41158656/693000000 (5.94%)")
FIRST_OF_TWO = EXHAUSTED.replace("1/1 (100.00%)\nRec", "1/2 (50.00%)\nRec")
JOHN_DONE = "0g 0:00:00:30 DONE (2026-12-30 20:09) 0g/s 27655Kp/s 27655Kc/s 27655KC/s Zz29956438..Zz30000038\nSession completed\n"
JOHN_CUT = "0g 0:00:00:03 12.50% (ETA: 23:32) 0g/s 5836Kp/s 5836Kc/s 5836KC/s 13009882..13017552\nSession aborted\n"


def _files(ctx, **files: str) -> None:
    for name, text in files.items():
        path = cast(DirPod, ctx.exec).ws / name.replace("__", "/").replace("_", ".")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def _named(tmp_path, *lists: str, role: str = "handler", mode: str = "ctf"):
    """A session whose brief names `lists`, over a pod that holds rockyou.txt twice and another list."""
    ctx, call = _session(tmp_path, role, mode)
    ctx.roe = Roe(crack_lists=list(lists))
    _files(ctx, web_txt=WEB, wpa_hc22000=WPA, rockyou_txt="summer\nletmein\n", lists__rockyou_txt_gz="packed", mine_txt="acme2024\n",
           best64_rule=":\n")
    return ctx, call


@pytest.mark.security
@pytest.mark.parametrize("mode", ["supervised", "auto", "ctf"])
@pytest.mark.parametrize("command", [
    "hashcat -m 3200 --username web.txt rockyou.txt",
    "hashcat -m 22000 -a 0 -O wpa.hc22000 /workspace/lists/rockyou.txt.gz -r best64.rule --status --status-timer=60",
    "L=lists/rockyou.txt.gz; nice hashcat -m 3200 web.txt $L",
    "john --format=bcrypt --wordlist=rockyou.txt --rules=All web.txt",
    "john-avx2 -w=rockyou.txt web.txt",
])
def test_a_crack_with_a_word_list_the_brief_names_is_decided_by_the_brief_in_every_mode(tmp_path, mode, command):
    """G1. A sentence of the brief that names a word list approves each crack whose guesses all come from it, under any rule
    files; no gate opens."""
    ctx, call = _named(tmp_path, "rockyou", mode=mode)
    assert "refused" not in tool_text(call("exec", command=command)).lower()
    assert cast(DirPod, ctx.exec).ran == [command] and ctx.store.state["gates"]["open"] == []


@pytest.mark.security
@pytest.mark.parametrize("command", [
    "hashcat -m 3200 web.txt mine.txt",                              # another list, alone and beside the one named
    "hashcat -m 3200 web.txt rockyou.txt mine.txt",
    "hashcat -m 3200 web.txt lists",                                 # a directory of lists
    "hashcat -m 3200 -a 3 web.txt ?l?l?l?l",                         # a mask, a combination, an increment
    "hashcat -m 3200 -a 1 web.txt rockyou.txt rockyou.txt",
    "hashcat -m 3200 --attack-mode=6 web.txt rockyou.txt ?d?d",
    "hashcat -m 3200 -i web.txt rockyou.txt",
    "hashcat -m 3200 web.txt rockyou.txt -g 1000",                   # rules no file holds
    "hashcat -m 3200 --attack=3 web.txt rockyou.txt",                # an option its row does not list: the tool takes a prefix
    "cat mine.txt | hashcat -m 3200 web.txt",                        # standard input
    "john web.txt", "john --incremental web.txt", "john --wordlist web.txt", "john --wordlist=mine.txt web.txt",
    "john --wordlist=rockyou.txt --mask=?w?d web.txt",
])
def test_a_crack_whose_guesses_come_from_anything_else_asks_as_without_the_brief(tmp_path, command):
    """G1. Any guess that is no word of a list the brief names waits for the operator."""
    ctx, call = _named(tmp_path, "rockyou.txt")
    text = refused_text(call("exec", command=command))
    assert "last resort the operator decides" in text and "rockyou.txt alone" in text and cast(DirPod, ctx.exec).ran == []
    ctx.roe = Roe()
    assert "last resort the operator decides" in refused_text(call("exec", command="hashcat -m 3200 web.txt rockyou.txt"))


@pytest.mark.security
def test_the_brief_approves_no_list_a_worker_wrote_and_no_hash_nobody_can_read(tmp_path):
    """G1. The pod's own copy is meant, and a worker's file under its name is another list wherever it stands."""
    ctx, call = _named(tmp_path, "rockyou.txt")
    line = "hashcat -m 3200 web.txt rockyou.txt"
    sha = hashlib.sha256(b"summer\nletmein\n").hexdigest()
    ctx.store.runs.record_transcript(ts=0, worker_id="w1", tool="write_file", summary="x", path="/workspace/tmp/x", exit_code=0,
                                     duration_ms=0, digest=sha)
    assert "last resort the operator decides" in refused_text(call("exec", command=line))
    line = "hashcat -m 3200 later.txt lists/rockyou.txt.gz"
    assert "later.txt is no file of the pod yet" in refused_text(call("exec", command=line))
    _files(ctx, later_txt=WEB)
    assert "refused" not in tool_text(call("exec", command=line))


@pytest.mark.security
def test_a_refused_kind_a_denial_and_a_role_without_gates_win_over_the_brief(tmp_path):
    """G1, G2. `roe.refused`, the operator's denial of an input, under whatever name its hash is given again, and a session that
    opens no gate."""
    line = "hashcat -m 3200 web.txt rockyou.txt"
    ctx, call = _named(tmp_path, "rockyou.txt")
    ctx.roe = Roe.model_validate({"crack_lists": ["rockyou.txt"], "refused": [{"step": "crack", "sentence": "Crack nothing."}]})
    assert "Crack nothing." in refused_text(call("exec", command=line))
    ctx.roe = Roe(crack_lists=["rockyou.txt"])
    tool_text(call("gate_request", kind="crack", target="web.txt", tried="read the config", next_step="a mask over web.txt"))
    [g] = _crack_gates(ctx)
    ctx.store.apply({"kind": "gate.decide", "scope_item": "h1", "next_step": g["next_step"], "status": "denied"}, actor="operator")
    _files(ctx, copy_txt=WEB)
    for again in (line, line.replace("web.txt", "copy.txt")):
        assert "the operator denied cracking" in refused_text(call("exec", command=again))
    _, scout = _named(tmp_path / "scout", "rockyou.txt", role="scout")
    assert "holds no gate" in refused_text(scout("exec", command=line))


def _live(tmp_path, monkeypatch, says: str, type_: str = "lab"):
    """A handler over a pod that runs its jobs, whose `hashcat` and `john` print what `say` last gave, `says` at first."""
    (tmp_path / "pod").mkdir()
    pod = local_pod(monkeypatch, tmp_path / "pod")
    ctx = worker_ctx(tmp_path, "handler", type_=type_, mode="ctf" if type_ == "lab" else "supervised")
    ctx.scope, ctx.roe = scope_check("host 10.0.0.1", rules=ctx.store), Roe(crack_lists=["rockyou.txt"])
    printed = tmp_path / "printed"
    for tool in ("hashcat", "john"):
        (pod.tmux_bin.parent / tool).write_text(f"#!/bin/sh\ncat {printed}\nexit 1\n")
        (pod.tmux_bin.parent / tool).chmod(0o700)
    call = caller(mcp_over(ctx, pod.exec(poll=0.05)))
    ws = tmp_path / "pod" / "workspace"

    def write(**files: str) -> None:
        for name, text in files.items():
            (ws / name.replace("_", ".")).write_text(text)
    printed.write_text(says)
    write(rockyou_txt="summer\n", best64_rule=":\n")
    return ctx, (lambda command: call("exec", command=command, cwd=str(ws))), write, printed.write_text


@pytest.mark.parametrize(("tool", "says", "tried"), [
    ("hashcat -m 0 {} rockyou.txt", EXHAUSTED, True), ("hashcat -m 0 {} rockyou.txt", RUNTIME, False),
    ("hashcat -m 0 {} rockyou.txt", FIRST_OF_TWO, False), ("hashcat -m 0 {} rockyou.txt", "Token length exception\n", False),
    ("hashcat -m 0 {} rockyou.txt", "INFO: All hashes found as potfile and/or empty entries! Use --show to display them.\n", True),
    ("john --wordlist=rockyou.txt {}", JOHN_DONE, True), ("john --wordlist=rockyou.txt {}", JOHN_CUT, False)])
def test_a_hash_is_not_tried_twice_with_the_same_list_and_rules_once_that_crack_went_through_them(tmp_path, monkeypatch, tool, says, tried):
    """The hash is known in another file too. One that was stopped or failed is no try."""
    ctx, run, write, _ = _live(tmp_path, monkeypatch, says)
    write(a_txt=WEB, b_txt=WEB + WPA, c_txt=WPA)
    tool_text(run(tool.format("a.txt")))
    [c] = CR.cracks(ctx.store).values()
    again = run(tool.format("b.txt"))
    if not tried:
        assert "refused" not in tool_text(again)
        return
    text = refused_text(again)
    assert c.job in text and "with rockyou and the same rules" in text and ("found 0" in text) == ("Recovered" in says or "john" in tool)
    assert "refused" not in tool_text(run(tool.format("c.txt")))                          # the hash it did not try
    for other in ("hashcat -m 0 a.txt rockyou.txt -r best64.rule", "hashcat -m 1000 a.txt rockyou.txt"):
        assert "refused" not in tool_text(run(other)), other                             # other rules, or read as another format
    assert _crack_gates(ctx) == []


def test_the_wait_on_a_crack_the_harness_stopped_says_so_and_the_same_crack_may_start_again(tmp_path, monkeypatch):
    ctx, run, write, _ = _live(tmp_path, monkeypatch, RUNTIME)
    write(a_txt=WEB)
    tool_text(run("hashcat -m 0 a.txt rockyou.txt"))
    [c] = CR.cracks(ctx.store).values()
    ctx.store.apply({"kind": CR.KIND, "scope_item": "h1", "job": c.job, "tool": "hashcat", "status": "ended", "whole": False,
                     "stopped": True}, actor="coordinator")
    assert "the harness stopped this crack" in tool_text(caller(mcp_over(ctx, ctx.exec))("job_wait", job_id=c.job, max_seconds=1))
    assert "refused" not in tool_text(run("hashcat -m 0 a.txt rockyou.txt"))


@pytest.mark.parametrize("owner", ["lab", "client"])
def test_an_account_is_not_tried_twice_though_its_hash_is_another_and_an_approval_of_the_input_passes(tmp_path, monkeypatch, owner):
    """A ticket differs each time it is asked for. The account's name counts in its realm, whatever its case."""
    ctx, run, write, _ = _live(tmp_path, monkeypatch, EXHAUSTED, owner)
    write(a_txt=TICKET.format("svc_web", 1), b_txt=TICKET.format("SVC_web", 2), c_txt=TICKET.format("svc_db", 3))
    line = "hashcat -m 13100 {} rockyou.txt"
    tool_text(run(line.format("a.txt")))
    assert "SVC_web" in refused_text(run(line.format("b.txt")))
    assert "SVC_web" in refused_text(run("hashcat -m 19700 b.txt rockyou.txt"))
    assert "refused" not in tool_text(run(line.format("c.txt")))
    ctx.store.apply({"kind": "gate.open", "scope_item": "h1", "gate_kind": "operator", "next_step": "again", "ask": "crack",
                     "facts": {"target": "b.txt", "tried": "all"}}, actor="worker:w1", stamp=ctx.stamp)
    ctx.store.apply({"kind": "gate.decide", "scope_item": "h1", "next_step": "again", "status": "approved"}, actor="operator")
    assert "refused" not in tool_text(run(line.format("b.txt")))
    events = json.dumps(ctx.store.log.events(kinds=(CR.KIND,)))
    assert "a1b2c3d4" not in events and "svc_" not in events.lower()                      # digests alone say whose they are


def test_no_word_list_is_tried_on_a_password_a_system_made_but_the_default_of_its_account(tmp_path):
    """A computer's account by what its hash says, with and without a list the brief names. A form that names no account is told
    from none."""
    ctx, call = _named(tmp_path, "rockyou.txt")
    _files(ctx, pc_txt=TICKET.format("WS01$", 1), all_txt=TICKET.format("svc_web", 1) + TICKET.format("WS01$", 1),
           sam_txt="WS02$:1103:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n",
           net_txt="WS03$::CORP:1122334455667788:0123456789abcdef0123456789abcdef:0101000000000000\n",
           time_txt="$sntp-ms$a1b2c3d4e5f60718293a4b5c6d7e8f90$1c0111e900000000000a0ae5\n", default_txt="ws01\n", two_txt="ws01\nws02\n")
    for name, who in (("pc", "WS01$"), ("all", "WS01$"), ("sam", "WS02$"), ("net", "WS03$")):
        text = refused_text(call("exec", command=f"hashcat -m 13100 {name}.txt rockyou.txt"))
        assert f"holds the password of {who}: it is a computer's own account" in text and who[:-1].lower() in text, name
    for ok in ("pc.txt default.txt", "all.txt default.txt"):
        assert "refused" not in tool_text(call("exec", command=f"hashcat -m 13100 {ok}")), ok
    for no in ("pc.txt two.txt", "pc.txt default.txt -r best64.rule"):
        assert "holds the password of WS01$" in refused_text(call("exec", command=f"hashcat -m 13100 {no}")), no
    assert "last resort the operator decides" in refused_text(call("exec", command="hashcat -m 13100 -a 3 pc.txt ?l?l?l"))
    assert "refused" not in tool_text(call("exec", command="hashcat -m 31300 time.txt rockyou.txt")) and _crack_gates(ctx) == []
