"""The brute-force guard (`mcp/bruteguard.py`): while the row owes its `credential-stores` and `services` foothold
checks, online wordlist guessing is refused, one known credential tried across many users excepted. Offline cracking
waits for the operator's `crack` gate, which no mode or `roe.auto_approve` decides and which binds the input it names, unless its
guesses all come from a word list his brief names (`roe.crack_lists`)."""
import hashlib
from typing import cast

import pytest
from fixtures.ledger_seed import came_of
from fixtures.pod import DirPod, local_pod
from fixtures.scope import scope_check
from fixtures.worker import caller, mcp_over, refused_text, scope_ctx, tool_text, worker_ctx

from magi.engagement.models import Roe
from magi.exec.extract import walk
from magi.exec.service import JOBS_DIR, CallStopped, ExecError
from magi.mcp import bruteguard
from magi.state import gates as GT
from magi.state.runs import CRACK_ENDED, CRACK_STOPPED

CRACK = "hashcat -m 1000 hashes.txt rockyou.txt"


def _session(tmp_path, role="handler", mode="ctf"):
    ctx = scope_ctx(tmp_path, role)
    ctx.store.apply({"kind": "setting.set", "key": "mode", "value": mode}, actor="operator")
    ctx.scope = scope_check("host 10.0.0.1", rules=ctx.store)
    return ctx, caller(mcp_over(ctx, DirPod(tmp_path)))


def _crack_gates(ctx):
    return [g for g in ctx.store.state["gates"]["open"] if g.get("ask") == GT.CRACK and g["status"] == "pending"]


def _owed(ctx):
    """An account runs commands on h1, so its row owes its foothold checks."""
    ctx.store.apply(came_of("", "h1", answer="admin", accounts=["noah.b"]))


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
    ("/usr/local/rvm/wrappers/ruby /usr/local/rvm/bin/wpscan --url http://10.0.0.1/ -U admin -P rockyou.txt", "last resort"),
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
    _files(ctx, a_txt=TICKET.format("svc_web", 1), b_txt=TICKET.format("SVC_web", 2), c_txt=TICKET.format("svc_db", 3))
    tool_text(call("gate_request", kind="crack", target="a.txt", tried="read the config", next_step="a mask over a.txt"))
    [g] = _crack_gates(ctx)
    ctx.store.apply({"kind": "gate.decide", "scope_item": "h1", "next_step": g["next_step"], "status": "denied"}, actor="operator")
    assert "the operator denied cracking" in refused_text(call("exec", command="hashcat -m 13100 b.txt rockyou.txt"))    # its account's
    assert "refused" not in tool_text(call("exec", command="hashcat -m 13100 c.txt rockyou.txt"))
    _, scout = _named(tmp_path / "scout", "rockyou.txt", role="scout")
    assert "holds no gate" in refused_text(scout("exec", command=line))


BCRYPT, MD5 = WEB.partition(":")[2].strip(), "5f4dcc3b5aa765d61d8327deb882cf99"


@pytest.mark.security
@pytest.mark.parametrize("command", [
    "H=$(ls loot/*.tgs | head -1); hashcat -m 13100 $H rockyou.txt",      # what a listing gives, a glob, a loop over one
    "hashcat -m 13100 loot/*.tgs rockyou.txt", "for f in loot/*.tgs; do hashcat -m 13100 $f rockyou.txt; done",
    "john --wordlist=rockyou.txt loot/*.tgs",
    'hashcat -m 3200 "$HASH" rockyou.txt', f'hashcat -m 3200 "{BCRYPT}" rockyou.txt',       # the shell takes `$2b` for a variable
    f"grep admin dump.sql > {MD5}.txt; hashcat -m 0 {MD5}.txt rockyou.txt",                 # a file the line itself makes
    "hashcat -m 0 empty.txt rockyou.txt",
])
def test_an_input_nobody_can_read_as_a_hash_is_not_cracked_by_the_briefs_list(tmp_path, command):
    """G1. The brief's list decides on hashes that are known: those of a file of the pod, or one the line spells out."""
    ctx, call = _named(tmp_path, "rockyou.txt")
    _files(ctx, loot__a_tgs=TICKET.format("svc_web", 1), empty_txt="\n")
    said = refused_text(call("exec", command=command))
    assert "is no file of the pod yet" in said or "last resort the operator decides" in said
    assert cast(DirPod, ctx.exec).ran == []


@pytest.mark.parametrize("given", [f"-m 3200 '{BCRYPT}'", f"-m 0 {MD5}", f"-m 10 {MD5}:salt", f"-m 22000 '{WPA.strip()}'",
                                   f"-m 13100 '{TICKET.format('svc_web', 1).strip()}'"])
def test_a_hash_spelled_out_on_the_line_is_cracked_by_the_briefs_list(tmp_path, given):
    _ctx, call = _named(tmp_path, "rockyou.txt")
    assert "refused" not in tool_text(call("exec", command=f"hashcat {given} rockyou.txt")).lower()


@pytest.mark.security
@pytest.mark.parametrize("target, text", [("web.txt", WEB), ("a.txt", TICKET.format("svc_web", 1)), ("loot/*.tgs", WEB)])
def test_where_a_denied_input_cannot_be_told_the_briefs_list_decides_nothing(tmp_path, monkeypatch, target, text):
    """G1, G2. The denied file is gone, was read from another directory, or the pod does not answer the second look: what the
    operator denied may be any other file, so each crack of the row asks him."""
    ctx, call = _named(tmp_path, "rockyou.txt")
    pod = cast(DirPod, ctx.exec)
    _files(ctx, copy_txt=text, other__wpa_hc22000=WPA, **({} if "*" in target else {target.replace(".", "_"): text}))
    tool_text(call("gate_request", kind="crack", target=target, tried="read the config", next_step=f"a mask over {target}"))
    [g] = _crack_gates(ctx)
    ctx.store.apply({"kind": "gate.decide", "scope_item": "h1", "next_step": g["next_step"], "status": "denied"}, actor="operator")
    line, away = "hashcat copy.txt rockyou.txt", "cd other && hashcat -m 22000 ../copy.txt ../rockyou.txt"
    asks, denied = "last resort the operator decides", "the operator denied cracking"
    for command in (line, away):
        assert (asks if "*" in target else denied) in refused_text(call("exec", command=command)), command
    sh = pod.sh

    def second(script, **kw):
        if target in kw.get("args", ()):
            raise ExecError("the pod does not answer")
        return sh(script, **kw)
    monkeypatch.setattr(pod, "sh", second)
    assert asks in refused_text(call("exec", command=line))
    monkeypatch.setattr(pod, "sh", sh)
    (pod.ws / target).unlink(missing_ok=True)
    for command in (line, away, "hashcat -m 22000 wpa.hc22000 rockyou.txt"):
        assert asks in refused_text(call("exec", command=command)), command
    assert pod.ran == []


def test_the_wait_on_a_crack_the_harness_stopped_says_so(tmp_path, monkeypatch):
    (tmp_path / "pod").mkdir()
    pod = local_pod(monkeypatch, tmp_path / "pod")
    ctx = worker_ctx(tmp_path, "handler", type_="lab", mode="ctf")
    ctx.scope = scope_check("host 10.0.0.1", rules=ctx.store)
    call = caller(mcp_over(ctx, pod.exec(poll=0.05)))
    job = tool_text(call("job_start", command="true", cwd=pod.workspace)).splitlines()[-1]
    assert "the harness stopped" not in tool_text(call("job_wait", job_id=job, max_seconds=5))
    ctx.store.runs.record_transcript(ts=0, worker_id="w1", tool=CRACK_ENDED, summary="x", path=f"{JOBS_DIR}/{job}",
                                     exit_code=CRACK_STOPPED, duration_ms=0)
    assert "the harness stopped this crack" in tool_text(call("job_wait", job_id=job, max_seconds=5))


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
    ctx.store.apply({"kind": "gate.open", "scope_item": "h1", "gate_kind": "operator", "next_step": "all", "ask": "crack",
                     "facts": {"target": "pc.txt", "tried": "all"}}, actor="worker:w1", stamp=ctx.stamp)
    ctx.store.apply({"kind": "gate.decide", "scope_item": "h1", "next_step": "all", "status": "approved"}, actor="operator")
    assert "refused" not in tool_text(call("exec", command="hashcat -m 13100 pc.txt rockyou.txt"))
