"""What a use of a recorded credential is (`mcp/credguard.py`, `mcp/accountguard.py`): a command given its name, by
words, pipe, here-doc or variable, that reaches a destination. Lines go through a handler's `exec` tool."""
import random
import re

import pytest
from fixtures.ledger_seed import ALICE, as_worker, on_one_host, provided, ret, spawn
from fixtures.pod import DirPod
from fixtures.worker import caller, mcp_over, scope_ctx, tool_text

from magi.mcp import accountguard
from magi.mcp.credguard import NOT_READ
from magi.state import gates as GT

HOST = "10.0.0.1"
REF, USER = "loot/svc7.ccache", "svc7"
PENDING = "its use is not approved yet"


def _world(tmp_path, status: str | None = None):
    """(ledger, `run(command)`: an exec call of HOST's handler) with one recovered credential, its file in the pod,
    pending unless the operator gave it `status`."""
    ctx = scope_ctx(tmp_path)
    s = ctx.store
    ret(s, "h1")
    first, _web = on_one_host(s, HOST)
    spawn(s, first, worker_id=f"worker:w-{first}")
    ctx.scope_item, ctx.worker_id = first, f"w-{first}"
    as_worker(s, {"kind": "cred.set", "cred": REF, "type": "token", "username": USER, "found_on": HOST}, f"worker:w-{first}")
    if status is not None:
        s.apply({"kind": "account.set", "cred": REF, "status": status}, actor="operator")
    pod = DirPod(tmp_path, programs=("spray.bin",))
    (pod.ws / "loot").mkdir()
    (pod.ws / REF).write_text("P=pass\n")
    (pod.ws / "hosts.txt").write_text(f"{HOST}\n")
    call = caller(mcp_over(ctx, pod))
    return s, lambda command: tool_text(call("exec", command=command))


def _uses(s) -> list[tuple[str, str]]:
    return [(e["cred"], e["target"]) for e in s.log.events() if e["kind"] == "cred.use"]


# How the AD skill gives a command a credential, and how a line may bring one to the command that connects.
GIVEN = [
    f"nxc smb {HOST} -u {USER} -H 489a04c09a5debbc9b975356693e179d -x whoami",
    f"netexec ldap {HOST} -u {USER} -p pass --kdcHost {HOST} --asreproast asrep.txt",
    f"proxychains4 -q nxc winrm {HOST} -u {USER} -p pass",
    f"export KRB5CCNAME={REF}; netexec smb {HOST} -k --shares",
    f"KRB5CCNAME={REF} secretsdump.py -k -no-pass {HOST}",
    f"H=$(cat {REF}); nxc smb {HOST} -u guest -H \"$H\"",
    f"U=(guest {USER}); nxc smb {HOST} -u \"${{U[1]}}\" -p pass",
    f"cat {REF} | nc {HOST} 88",
    f"while read -r p; do nxc smb {HOST} -u guest -p \"$p\"; sleep 5; done < {REF}",
    f"for u in guest {USER}; do nxc smb {HOST} -u \"$u\" -p pass; done",
    f"nc {HOST} 25 <<EOF\nVRFY {USER}\nEOF",
    f"bash -c 'nxc smb {HOST} -u {USER} -p pass'",
    f"cd loot && export KRB5CCNAME=svc7.ccache && netexec smb {HOST} -k --shares",
    f"secretsdump.py 'CORP/{USER}:p@ss@{HOST}'",                             # behind its domain, in a word that says more
    f"proxychains4 -q psexec.py -hashes :00 CORP/{USER}@{HOST} whoami",
    f"smbclient //{HOST}/C$ -U CORP/{USER}%pass -c ls",
    f"net rpc group members admins -U 'CORP/{USER}%p/w' -S {HOST}",
    f"GetUserSPNs.py -request -dc-ip {HOST} CORP/{USER}:pass",
    f"T=CORP/{USER}:pass@{HOST}; printerbug.py \"$T\" 10.0.0.1",             # in a word, and to the host, a variable holds
    f"T={HOST}; ./spray.bin $T {USER} pass",
    f"source {REF}; nxc smb {HOST} -u \"$U\" -p \"$P\"",                     # what changes any variable
    f". {REF}; nxc smb {HOST} -u \"$U\" -p \"$P\"",
    f"eval \"U={USER}\"; nxc smb {HOST} -u \"$U\" -p pass",
    f"spray() {{ nxc smb {HOST} -u \"$1\" -p \"$2\"; }}; spray {USER} pass",
    f"go() {{ nxc smb {HOST} -u \"$U\" -p pass; }}; U={USER}; go",
    f"for i in 1 2; do nxc smb {HOST} -u \"$U\" -p pass; U={USER}; done",     # set in the round before
    f"function go {{ nxc smb {HOST} -u \"$U\" -p pass; }}; U={USER}; go",
    f"go()\n{{\n  nxc smb {HOST} -u \"$U\" -p pass\n}}\nU={USER}\ngo",         # the body opens on the line after the head
    f"go() ( nxc smb {HOST} -u \"$U\" -p pass ); U={USER}; go",
    f"curl -s http://{USER}:pass@{HOST}/",                                   # the login of the URL it opens
    f"curl -s --url https://{USER}@{HOST}:8443/x",
    f"L=http://{USER}:pass@{HOST}; wget -q \"$L/f\"",
]


@pytest.mark.parametrize("line", GIVEN)
def test_a_pending_credential_is_refused_however_a_line_gives_it_to_the_command_that_connects(tmp_path, line):
    s, run = _world(tmp_path)
    said = run(line)
    assert said.startswith("REFUSED: ") and PENDING in said
    assert [g["facts"] for g in GT.of(s.state, kind="cred-use")] == [{"cred": REF}] and _uses(s) == []


@pytest.mark.parametrize("line", GIVEN)
def test_an_approved_credential_passes_and_its_use_is_recorded_on_the_host_it_reaches_alone(tmp_path, line):
    s, run = _world(tmp_path, "approved")
    assert not run(line).startswith("REFUSED")
    assert _uses(s) == [(REF, HOST)] and GT.of(s.state, kind="cred-use") == []


@pytest.mark.parametrize("line", ["nxc smb $DC -u svc7 -p pass --shares", f"KRB5CCNAME={REF} curl -s http://$DC/",
                                  f"curl -s -T {REF} \"http://$(hostname -d)/up\"",
                                  f"cat hosts.txt | xargs -I{{}} nxc smb {{}} -u {USER} -p pass",
                                  f"cat hosts.txt | xargs -n1 nmap --script smb-enum --script-args smbuser={USER}",
                                  f"while read -r h; do nxc smb $h -u {USER} -p pass; sleep 5; done < hosts.txt",
                                  f"nxc smb \"$(cat hosts.txt)\" -u {USER} -p pass"])
def test_a_destination_the_line_does_not_spell_is_one_a_credential_is_used_on(tmp_path, line):
    """A pending credential waits for its gate; an approved one passes, its use saying the destination was not read
    and naming no host another command of the line reaches."""
    s, run = _world(tmp_path / "pending")
    assert PENDING in run(line) and _uses(s) == []
    s, run = _world(tmp_path / "approved", "approved")
    assert not run(f"{line}; curl -s http://{HOST}/").startswith("REFUSED")
    assert _uses(s) == [(REF, NOT_READ)]


@pytest.mark.parametrize("line", [
    f"mkdir -p loot/x; chmod 600 {REF}; ls -la {REF}",                      # commands no row names, and no destination
    f"grep -n {USER} notes.txt; curl -s http://{HOST}/",
    f"curl -s http://{HOST}/ | grep {USER}",
    f"[ -f {REF} ] && curl -s http://$DC/",
    f"for u in {USER}; do echo \"$u\"; done; curl -s http://{HOST}/",
    f"mysql -h 127.0.0.1 -u {USER} -e 'select 1'; curl -s http://$DC/",
    f"curl -s http://{HOST}/; export OWNER={USER}",                         # set once the request is made
    f"curl -s http://{HOST}/; source {REF}",
    f"later() {{ date; }}; curl -s http://{HOST}/; export OWNER={USER}; later",      # whatever the line defines
    f"curl -s http://{HOST}/ -d 'next=http://{USER}:pass@{HOST}/'",         # a URL it sends, and one it names in a header
    f"curl -s http://{HOST}/ -H 'Referer: http://{USER}:pass@{HOST}/'",
    f"git -c user.name={USER} commit -m 'Reviewed {HOST} earlier'",         # a host it only speaks of
    f"curl -s http://{HOST}/users/{USER}/x; smbclient //{HOST}/{USER} -N -c ls"])      # a path's part is no login
def test_a_credential_named_by_a_command_that_reaches_no_destination_is_no_use(tmp_path, line):
    s, run = _world(tmp_path)
    assert not run(line).startswith("REFUSED")
    assert _uses(s) == [] and GT.of(s.state, kind="cred-use") == []


def test_an_exclusive_account_is_its_holders_alone_on_a_destination_the_line_does_not_spell_too(tmp_path):
    s, run = _world(tmp_path)
    provided(s, "alice", on=HOST, sharing="exclusive")
    s.apply({"kind": "account.lease", "cred": ALICE, "scope_item": f"http://{HOST}:8080"})
    said = run("nxc smb $DC -u alice -p pass")
    assert said.startswith("REFUSED: ") and "leased test account" in said and _uses(s) == []


def _by_pattern(rows: list[dict], text: str) -> list[str]:
    """The references of `rows` a command given `text` alone uses, per `accountguard.used`'s definition, by one
    pattern per name."""
    def found(before: str, name: str) -> bool:
        return bool(name) and re.search(rf"(?<![{before}]){re.escape(name)}(?![\w-]|\.\w)", text, re.IGNORECASE) is not None

    files = [c["cred"].rsplit("/", 1)[-1].lower() for c in rows]
    by_ref = {c["cred"] for c, f in zip(rows, files, strict=True) if found(r"\w.-", c["cred"])
              or "/" in c["cred"] and files.count(f) == 1 and found(r"\w./-", f)}
    taken = {c["username"].lower() for c in rows if c["cred"] in by_ref}
    return [c["cred"] for c in rows if c["cred"] in by_ref
            or c["username"].lower() not in taken and found(r"\w.@/-", c["username"])]


def test_the_credentials_a_text_names_are_those_a_search_for_each_name_finds():
    """Names that hold, open or end on one another, in texts gluing them to each character a boundary turns on."""
    rng = random.Random(7)
    refs = ["loot/h1/id_rsa", "loot/h2/id_rsa", "loot/h1/key", "evidence/svc.hash", "evidence/svc", "ref:svc-1", "ref:svc"]
    users = ["", "svc", "svc.adm", "SVC-1", "corp\\svc", "DC01$", "$svc", "key", "a b", "id_rsa", "svc@corp.test"]
    glue = ["", " ", "/", ".", "-", "@", ":", "'", "$", "\\", "_", "\n", "x", ".x", ". "]
    for _ in range(4000):
        rows = [{"cred": r, "username": rng.choice(users)} for r in rng.sample(refs, rng.randint(1, len(refs)))]
        names = [n for c in rows for n in (c["cred"], c["cred"].rsplit("/", 1)[-1], c["username"], c["username"].upper())]
        text = "".join(rng.choice(glue) + rng.choice(names) for _ in range(rng.randint(1, 4))) + rng.choice(glue)
        used = accountguard.used({"cred_approvals": rows}, accountguard.Reach([(text, ())], [(0, [HOST])]))
        assert [c["cred"] for c, _to in used] == _by_pattern(rows, text), (rows, text)
