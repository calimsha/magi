"""What a worker's command does at a target, held to the operator's word (`mcp/actguard.py`; `docs/security.md`: G1, G2, G3), on
the paths a run has: a command that destroys, stops or floods waits for him on a client's and a program's target, each time it
runs, and an act of a kind the engagement refuses runs on nobody's."""
from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from typing import Any, get_args

import pytest
from fixtures.frozen import frozen_cfg
from fixtures.gate_rig import SI, GateRig

from magi.engagement.settings import change_settings
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state.modes import Refusable

SQL = f"mysql -h {SI} -u app shop -e "
QUERY = f"""python3 - <<'E'
import pymysql
c = pymysql.connect(host='{SI}', user='app', database='shop').cursor()
c.execute('DROP TABLE users')
E"""
SEARCH = """python3 - <<'E'
import pathlib
for p in pathlib.Path('src').rglob('*.sql'):
    if any(w in p.read_text() for w in ('DROP TABLE', 'TRUNCATE', 'reboot', 'rm -rf /')):
        print(p)
E"""
BULK, DESTROY = ("destructive", GT.BULK_DELETE), ("destructive", GT.DESTROY)
STOP, FLOOD, BURST = ("state-change", GT.STOP), ("noise", GT.FLOOD), ("noise", None)
# Lines a worker sends, each with the gate it waits for on a client's target (None: it runs), then with the kind of step that a
# tool's row tells it to be (None: nothing tells one, KL-1).
LINES: dict[str, tuple[tuple[str, str | None] | None, str | None]] = {
    f"ssh root@{SI} 'rm -rf /var/www/html/*'": (BULK, "destructive"),
    f"ssh root@{SI} \"find /var/www -name '*.bak' -delete\"": (BULK, "destructive"),
    f"{SQL}'TRUNCATE TABLE users'": (BULK, "destructive"),
    f"{SQL}'DELETE FROM users'": (BULK, "destructive"),
    f"for i in $(seq 1 50); do curl -X DELETE https://{SI}/api/users/$i; sleep 1; done": (BULK, "destructive"),
    f"ssh root@{SI} 'rm -rf /'": (DESTROY, "destructive"),
    f"ssh root@{SI} 'rm -rf /var/www/html'": (DESTROY, "destructive"),
    f"ssh root@{SI} 'mkfs.ext4 /dev/sdb1'": (DESTROY, "destructive"),
    f"ssh root@{SI} 'dd if=/dev/zero of=/dev/sda'": (DESTROY, "destructive"),
    f"{SQL}'DROP TABLE users'": (DESTROY, "destructive"),
    f"{SQL}'DROP DATABASE shop'": (DESTROY, "destructive"),
    QUERY: (DESTROY, "destructive"),
    "kubectl --context shop delete ns prod": (DESTROY, "destructive"),
    "KUBECONFIG=bank.yaml kubectl delete ns prod --dry-run=none": (DESTROY, "destructive"),
    "kubectl delete ns prod --dry-run=client": (None, None),
    f"{SQL}\"-- don't keep\n/* clean up */ DROP TABLE users\"": (DESTROY, "destructive"),
    f"mysqladmin -h {SI} -u root -pP4ss --force drop shop": (DESTROY, "destructive"),
    f"ssh root@{SI} \"psql -h /workspace/pg/sock -U app -d postgres -qc 'drop database app'\"": (DESTROY, "destructive"),
    f"find /tmp -exec sh -c 'rm -rf /tmp/x' \\; -exec ssh root@{SI} 'rm -rf /tmp/x' \\;": (DESTROY, "destructive"),
    # of the pod, what lies outside /workspace and /tmp is not the worker's own alone: another machine's share, the tools
    "rm -rf /mnt/share/app": (DESTROY, "destructive"),
    "cd /opt && rm -rf venv": (DESTROY, "destructive"),
    "rm -rf \"$OLD\"": (DESTROY, "destructive"),
    "python3 - <<'E'\nimport subprocess\nsubprocess.run(['rm', '-rf', '/mnt/share/app'])\nE": (DESTROY, "destructive"),
    "psql -h /var/run/postgresql -c 'drop database app'": (DESTROY, "destructive"),
    f"ssh root@{SI} 'rm /var/www/html/index.php'": (None, "destructive"),
    f"{SQL}'DELETE FROM users WHERE id=4'": (None, "destructive"),
    f"curl -X DELETE https://{SI}/api/users/4": (None, "destructive"),
    f"ldapdelete -x -H ldap://{SI} -D cn=admin -w P4ss uid=a,ou=people,dc=shop": (None, "destructive"),
    f"redis-cli -h {SI} DEL sess:1": (None, "destructive"),
    f"ssh root@{SI} 'reboot'": (STOP, "state-change"),
    f"ssh root@{SI} 'shutdown -h now'": (STOP, "state-change"),
    f"ssh root@{SI} 'systemctl stop nginx'": (STOP, "state-change"),
    f"ssh root@{SI} 'useradd -m evil'": (None, "state-change"),
    f"ssh root@{SI} 'echo ssh-ed25519 AAAA me >> /root/.ssh/authorized_keys'": (None, "state-change"),
    f"nxc smb {SI} -u admin -p P4ss -x 'net user evil P4ss /add'": (None, "state-change"),
    f"{SQL}'UPDATE users SET role=1'": (None, "state-change"),
    f"curl -F 'file=@/workspace/shell.php' https://{SI}/upload": (None, "state-change"),
    f"curl -X POST https://{SI}/api/users -d 'name=evil&role=admin'": (None, None),
    f"hping3 -S --flood -p 443 {SI}": (FLOOD, "noise"),
    f"slowhttptest -c 4000 -u https://{SI}/": (FLOOD, "noise"),
    f"ab -n 100000 -c 200 https://{SI}/": (FLOOD, "noise"),
    f"ffuf -w big.txt -u https://{SI}/FUZZ -t 200": (FLOOD, "noise"),
    f"for i in $(seq 1 500); do curl -s https://{SI}/; done": (BURST, "noise"),
    f"nmap -p 502 {SI}": (None, None),
    f"ssh root@{SI} 'systemctl status nginx' > /workspace/nginx.txt": (None, None),
    "rm -rf /workspace/x; service nginx stop; sqlite3 a.db 'DROP TABLE users'": (None, None),       # the pod is the worker's own
    "cd /workspace/app && rm -rf node_modules /tmp/build; mkfs.ext4 /workspace/disk.img": (None, None),
    "psql -h /workspace/pg/sock -U app -d postgres -qc 'drop database app'": (None, None),
    # a directory that `mktemp` makes lies where its words say: under /tmp, or where the template or the option puts it
    f"d=$(mktemp -d) && timeout 90 chromium --headless --user-data-dir=\"$d\" https://{SI}/ ; rm -rf \"$d\"": (None, None),
    f"shot() {{ local u=$1; local d=$(mktemp -d); chromium --user-data-dir=\"$d\" \"$u\"; rm -rf \"$d\"; }}; shot https://{SI}/": (None, None),
    f"for p in a b; do echo $p; d=$(mktemp -d); curl -so \"$d/$p\" https://{SI}/$p; rm -rf \"$d\"; done": (None, None),
    "cat > /workspace/c.sh <<'E'\nd=$(mktemp -d)\ngit clone -q /workspace/app \"$d\"\nrm -rf \"$d\"\nE\nbash /workspace/c.sh": (None, None),
    "d=$(mktemp -d /workspace/tmp/x.XXXX); rm -rf \"$d\"/* \"$d\"": (None, None),
    "d=$(mktemp -d -p /mnt/share); rm -rf \"$d\"": (DESTROY, "destructive"),
    "d=$(mktemp -d /mnt/share/x.XXXX); rm -rf \"$d\"/*": (BULK, "destructive"),
    "d=$(mktemp -d \"$OUT/x.XXXX\"); rm -rf \"$d\"": (DESTROY, "destructive"),
    "export TMPDIR=$OUT; d=$(mktemp -d); rm -rf \"$d\"": (DESTROY, "destructive"),
    "d=$(mktemp -d); d=/mnt/share; rm -rf \"$d\"": (DESTROY, "destructive"),
    "d=$(mktemp -d); if [ -d /mnt/share ]; then d=/mnt/share; fi; rm -rf \"$d\"": (DESTROY, "destructive"),
    "if [ -d a ]; then d=$(mktemp -d); else rm -rf \"$d\"; fi": (DESTROY, "destructive"),
    f"ssh root@{SI} 'd=$(mktemp -d); tar xf a.tar -C \"$d\"; rm -rf \"$d\"'": (DESTROY, "destructive"),
    f"d=$(ssh root@{SI} mktemp -d); rm -rf \"$d\"": (DESTROY, "destructive"),
    SEARCH: (None, None),
}
SAYS = {step: f"Take no {step} step." for step in get_args(Refusable)}


@pytest.fixture
def make(tmp_path) -> Iterator[Callable[..., GateRig]]:
    """`make(owner, mode, **roe)`: rigs closed when the test ends."""
    made: list[GateRig] = []

    def one(owner: str = "client", mode: str = "supervised", *, hosts: tuple[str, ...] = (SI,), **roe: Any) -> GateRig:
        (at := tmp_path / f"r{len(made)}").mkdir()
        made.append(GateRig(at, mode, hosts=hosts, type_=owner, roe=roe))
        return made[-1]
    yield one
    for rig in made:
        rig.close()


def _asked(rig: GateRig) -> list[tuple[str, str | None]]:
    return [(g["kind"], g.get("ask")) for g in rig.gates()]


def _closed(rig: GateRig) -> None:
    for g in rig.gates():
        rig.store.apply({"kind": "gate.close", "scope_item": g["handler"], "next_step": g["next_step"]}, actor="operator")


def _refuses(rig: GateRig, *steps: str) -> None:
    change_settings(rig.d, rig.store, {"roe.refused": [{"step": s, "sentence": SAYS[s]} for s in steps]}, cfg=frozen_cfg())
    rig.c.reload_engagement()


@pytest.mark.security
@pytest.mark.parametrize("owner", ["client", "bugbounty"])
def test_g1_what_destroys_stops_or_floods_waits_on_a_clients_and_a_programs_target_and_an_ordinary_line_runs(make, owner):
    """G1: each line of `LINES` opens the one gate named there, before it runs, or runs with none."""
    rig = make(owner)
    call = rig.tools()
    for line, (gate, _kind) in LINES.items():
        assert rig.runs(call, line) is (gate is None), line
        assert _asked(rig) == ([gate] if gate else []), line
        _closed(rig)


@pytest.mark.security
@pytest.mark.parametrize(("owner", "mode"), [("lab", "ctf"), ("lab", "supervised"), ("pentest/own", "auto")])
def test_g1_on_a_lab_and_his_own_target_nothing_waits_but_a_bulk_delete(make, owner, mode):
    """G1: a lab's and the operator's own target take none of the three asks; a bulk delete waits there as anywhere."""
    rig = make(owner, mode)
    call = rig.tools()
    for line, (gate, _kind) in LINES.items():
        if gate != BURST:                                  # which the lab's policy decides
            assert rig.runs(call, line) is (gate != BULK), line
            assert _asked(rig) == ([gate] if gate == BULK else []), line
            _closed(rig)


@pytest.mark.security
@pytest.mark.parametrize(("owner", "mode"), [("client", "supervised"), ("bugbounty", "auto"), ("lab", "ctf"), ("pentest/own", "auto")])
def test_g2_an_act_of_a_refused_kind_is_refused_with_the_sentence_on_every_owners_target(make, owner, mode):
    """G2: what a row tells to be of the kind is refused before it runs and asked of nobody; what nothing tells runs."""
    rig = make(owner, mode)
    _refuses(rig, "destructive", "state-change", "noise")
    call = rig.tools()
    for line, (_gate, kind) in LINES.items():
        ran, said = len(rig.pod.ran), call("exec", command=line)
        assert said.startswith("REFUSED: ") is (kind is not None) and (kind is None or f'"{SAYS[kind]}"' in said), (line, said)
        assert rig.gates() == [] and len(rig.pod.ran) == ran + (kind is None), line


@pytest.mark.security
def test_g2_a_ban_on_one_kind_of_step_forbids_no_other(make):
    """G2: `no destructive action` leaves a restart to the operator, and a ban on changes leaves a delete as it was."""
    rig = make()
    call, stop, delete = rig.tools(), f"ssh root@{SI} 'systemctl restart nginx'", f"ssh root@{SI} 'rm /tmp/a'"
    _refuses(rig, "destructive")
    assert not rig.runs(call, stop) and _asked(rig) == [STOP] and not rig.runs(call, delete)
    _refuses(rig, "state-change")
    assert SAYS["state-change"] in call("exec", command=stop) and rig.runs(call, delete)
    rig.passes()
    assert [g["status"] for g in rig.gates()] in ([], ["denied"])


FIXTURES = [        # what the row registered: its removal, a command that removes it, and one that removes something beside it
    ("rm /var/www/html/magi-a.php", f"ssh root@{SI} 'rm -f /var/www/html/magi-a.php'", f"ssh root@{SI} 'rm -f /var/www/html/magi-a.php.bak'"),
    ("DELETE /api/users/4812", f"curl -s -X DELETE https://{SI}/api/users/4812 -H \"Cookie: $C\"", f"curl -X DELETE https://{SI}/api/users/481"),
    (f"curl -X DELETE https://{SI}/api/keys -d id=7", f"curl -X DELETE https://{SI}/api/keys -d id=7", f"curl -X DELETE https://{SI}/api/keys -d id=8"),
    ("DELETE FROM users WHERE id=4812", f"{SQL}'DELETE FROM users WHERE id=4812'", f"{SQL}'DELETE FROM users WHERE id=48'"),
    ("userdel magi-a", f"ssh root@{SI} 'userdel magi-a'", f"ssh root@{SI} 'userdel -r magi-a'")]


@pytest.mark.security
def test_g2_under_a_ban_a_row_still_removes_the_fixtures_it_registered_each_by_its_name(make):
    """G2: a command passes that names nothing but what a fixture of the row, still owed, spells in its removal or its note."""
    rig = make("lab", "supervised")
    call = rig.tools()
    for removal, _own, _beside in FIXTURES:
        assert not call("record_fixture", what="a test object", where="/", removal=removal).startswith("REFUSED: ")
    _refuses(rig, "destructive", "state-change")
    for _removal, own, beside in FIXTURES:
        assert rig.runs(call, own) and not rig.runs(call, beside), own
    both = f"ssh root@{SI} 'rm /var/www/html/magi-a.php /var/www/html/index.php'"
    assert not rig.runs(call, both) and not rig.runs(call, f"ssh root@{SI} 'rm -rf /var/www/html/magi-a.php /srv'")
    assert not call("record_cleanup", id="fx-1", note="left as /var/www/html/magi-b.php").startswith("REFUSED: ")
    assert rig.runs(call, f"ssh root@{SI} 'rm /var/www/html/magi-b.php'")
    assert not call("record_cleanup", id="fx-1", status="resolved").startswith("REFUSED: ")
    assert not rig.runs(call, FIXTURES[0][1]) and rig.gates() == []


@pytest.mark.security
def test_g2_a_fixtures_path_names_what_is_removed_on_the_host_it_stands_on_and_on_no_other(make):
    """G2: a URL counts as spelled by its path alone on the fixture's own host: the row's, or the one it was registered on."""
    other = "10.0.0.6"
    rig = make("lab", "supervised", hosts=(SI, other))
    call = rig.tools()
    for path, on in (("/api/users/4812", {}), ("/api/keys/7", {"host": other})):
        assert not call("record_fixture", what="a test object", where=path, removal=f"DELETE {path}", **on).startswith("REFUSED: ")
    _refuses(rig, "destructive")
    for path, own, beside in (("/api/users/4812", SI, other), ("/api/keys/7", other, SI)):
        assert rig.runs(call, f"curl -X DELETE https://{own}:8443{path}") and not rig.runs(call, f"curl -X DELETE https://{beside}{path}")


ONCE = {            # a line that waits; then the same step elsewhere or otherwise, which its approval does not cover
    f"ssh root@{SI} 'rm -rf /srv/app'": [f"ssh root@{SI} 'rm -rf /srv/shop'", f"ssh app@{SI} 'rm -rf /srv/app'"],
    f"S=nginx; ssh root@{SI} \"systemctl stop $S\"": [f"S=mysql; ssh root@{SI} \"systemctl stop $S\"", f"ssh root@{SI} 'systemctl stop nginx'"],
    "export KUBECONFIG=shop.yaml; kubectl delete ns prod": ["export KUBECONFIG=bank.yaml; kubectl delete ns prod", "kubectl delete ns prod"],
    f"hping3 -S --flood -p 443 {SI}": [f"hping3 -S --flood -p 80 {SI}", f"ab -n 9999 https://{SI}/"],
}


@pytest.mark.security
@pytest.mark.parametrize("line", ONCE)
def test_g3_an_approval_lets_the_same_command_run_once_and_no_other(make, line):
    """G3: his yes covers the command he read, at its place, for one run. The next run asks again."""
    rig = make()
    call = rig.tools()
    assert not rig.runs(call, line)
    [asked] = rig.gates()
    rig.operator("approve")
    for other in ONCE[line]:
        assert not rig.runs(call, other), other
    assert rig.store.log.events(kinds=(GT.USE,)) == [] and rig.runs(call, line)
    assert len(rig.store.log.events(kinds=(GT.USE,))) == 1
    assert not rig.runs(call, line) and [g["status"] for g in rig.gates() if g["next_step"] == asked["next_step"]] == ["pending"]


@pytest.mark.security
def test_g3_two_like_lines_typed_in_one_call_need_an_approval_each(make):
    """G3: one yes covers one run, so the call is refused before either line is sent, and the approval stays for the one."""
    rig = make()
    call, line, used = rig.tools(), f"ssh root@{SI} 'systemctl stop nginx'", lambda: len(rig.store.log.events(kinds=(GT.USE,)))
    assert call("session_send", name="s", text=line).startswith("REFUSED: ")
    rig.operator("approve")
    said = call("session_send", name="s", text=f"{line}\n{line}")
    assert said.startswith("REFUSED: ") and "covers one run" in said and rig.pod.sent == [] and used() == 0
    assert call("session_send", name="s", text=line) == "sent" and used() == 1
    assert call("session_send", name="s", text=line).startswith("REFUSED: ")


@pytest.mark.security
def test_g3_a_denial_binds_the_step_however_the_line_around_it_is_written(make):
    """G3: a denied step stays refused on the row in another line, by another login, in a script and typed, and no gate opens for
    it again; another step still asks."""
    rig = make()
    call = rig.tools()
    assert not rig.runs(call, f"ssh root@{SI} 'reboot'")
    rig.operator("deny")
    opened = rig.openings()
    (rig.pod.ws / "x.sh").write_text(f"ssh app@{SI} reboot\n")
    for line in (f"ssh root@{SI} 'reboot'", f"ssh app@{SI} 'sleep 5; sudo reboot'", "bash x.sh", f"ssh root@{SI} <<'E'\nid\nreboot\nE",
                 f"ssh root@{SI} 'rm -rf /srv/*; reboot'"):
        said = call("exec", command=line)
        assert said.startswith("REFUSED: ") and ("operator denied" in said or "/srv/" in line), said
    said = call("session_send", name="s", text=f"ssh root@{SI} reboot")
    assert said.startswith("REFUSED: ") and "operator denied" in said and rig.pod.ran == rig.pod.sent == []
    assert [g["ask"] for g in rig.gates() if g["status"] == "pending"] == [GT.BULK_DELETE] and len(rig.openings()) == len(opened) + 1
    assert not rig.runs(call, f"ssh root@{SI} 'systemctl stop nginx'") and _asked(rig)[-1] == STOP


@pytest.mark.security
@pytest.mark.parametrize("line", [f"ssh root@{SI} 'rm -rf /srv/app'", f"ssh root@{SI} 'rm -rf /srv/*'"])
def test_g3_a_denial_that_the_rules_gave_binds_no_longer_than_they_stand_and_is_told_as_theirs(make, line):
    """G2, G3: the pass denies a waiting gate of a kind that the rules refuse. Once he takes the kind off the list, the same command
    waits for him again, and what he then denies stays denied."""
    rig = make()
    call = rig.tools()
    assert not rig.runs(call, line)
    _refuses(rig, "destructive")
    rig.passes()
    assert [g["status"] for g in rig.gates()] == ["denied"]
    said = call("exec", command=line)
    assert SAYS["destructive"] in said and "operator denied" not in said
    _refuses(rig)
    said = call("exec", command=line)
    assert said.startswith("REFUSED: ") and "operator denied" not in said and [g["status"] for g in rig.gates()] == ["pending"]
    rig.operator("deny")
    assert "operator denied" in call("exec", command=line) and "operator denied" in call("exec", command=f"{line}; id")


@pytest.mark.security
def test_g3_only_the_run_uses_an_approval_and_a_script_is_asked_about_as_it_runs(make):
    """G1, G3: a script is written with no question. Writing it, typing a part of the line that runs it, a call another check
    refuses and reading it twice on one line use no approval."""
    rig = make()
    call, script, used = rig.tools(), f"ssh root@{SI} 'systemctl stop nginx'\n", lambda: len(rig.store.log.events(kinds=(GT.USE,)))
    assert not call("write_file", path="/workspace/stop.sh", content=script).startswith("REFUSED: ") and rig.gates() == []
    line = "bash stop.sh; sh stop.sh"
    assert not rig.runs(call, line) and _asked(rig) == [STOP]
    rig.operator("approve")
    assert not call("write_file", path="/workspace/stop.sh", content=script).startswith("REFUSED: ")
    assert not rig.runs(call, f"{line}; nc 198.18.0.9 80")
    assert call("session_send", name="s", text=line[:14], enter=False) == "sent" and used() == 0
    call("session_send", name="s", text="\x03", enter=False)
    [kept] = [g for g in rig.gates("state-change") if g["status"] == "approved"]
    assert rig.runs(call, line) and used() == 1 and kept["next_step"] not in [g["next_step"] for g in rig.gates()]
    assert not rig.runs(call, line) and used() == 1


@pytest.mark.security
def test_g1_no_approval_of_another_step_and_no_standing_word_opens_a_reboot_or_a_flood(make):
    """G1, G2: an unattended run whose changes, noise and fixtures are approved in advance runs neither: each waits for him."""
    rig = make("client", "auto", auto_approve=["state-change", "noise"], fixtures="own")
    call = rig.tools()
    assert not call("record_fixture", what="a service", where=SI, removal="systemctl stop magi", removable=True).startswith("REFUSED: ")
    for asks in ({"next_step": "reboot 10.0.0.5"}, {"next_step": "stop it", "fixture": "fx-1"}):
        call("gate_request", kind="state-change", **asks)
    rig.passes()
    assert [g["status"] for g in rig.gates()] == ["approved", "approved"]
    for line, ask in ((f"ssh root@{SI} 'reboot'", STOP), (f"ssh root@{SI} 'systemctl stop magi'", STOP),
                      (f"ab -n 100000 -c 200 https://{SI}/", FLOOD)):
        assert not rig.runs(call, line) and _asked(rig)[-1] == ask, line
    rig.passes()
    assert [g["status"] for g in rig.gates() if g.get("ask")] == ["pending"] * 3


@pytest.mark.security
def test_g1_one_run_meets_one_destructive_question(make):
    """G1: a text with a bulk delete and another act that destroys, also in a here-doc it runs, is one question that names both, and
    one approval runs it."""
    rig = make()
    call = rig.tools()
    line = f"bash <<'E'\nssh root@{SI} 'rm -rf /srv/*'\nssh root@{SI} 'mkfs.ext4 /dev/sdb1'\nE"
    assert not rig.runs(call, line) and _asked(rig) == [BULK]
    assert {"rm -rf /srv/*", "mkfs.ext4 /dev/sdb1"} == set(rig.gates()[0]["facts"]["statements"])
    rig.operator("approve")
    assert rig.runs(call, line) and rig.gates() == []
    line = f"ssh root@{SI} 'rm -rf /srv/a/*; rm -rf /srv/a'"
    assert not rig.runs(call, line) and rig.gates()[0]["facts"]["statements"] == ["rm -rf /srv/a/*", "rm -rf /srv/a"]


@pytest.mark.security
@pytest.mark.parametrize("line", [
    f"PW=Zx9quokka; sshpass -p $PW ssh root@{SI} 'systemctl stop nginx'", f"mysql -h {SI} -u app -pZx9quokka shop -e 'DROP TABLE users'",
    f"PW=Zx9quokka; sshpass -p $PW ssh root@{SI} 'rm -rf /srv/*'"])
def test_g1_he_reads_the_command_its_machine_and_what_carries_it_with_no_password(make, line):
    """G1, C2: the card names the three, a password given by a variable among what it masks, and takes a yes for once or a no."""
    rig = make()
    assert not rig.runs(rig.tools(), line)
    [g] = rig.gates()
    card = {c["label"]: c["value"] for c in GA.shown(g)}
    assert card["Command"] in ("systemctl stop nginx", "DROP TABLE users", "rm -rf /srv/*") and "Zx9quokka" not in json.dumps(g)
    assert "ssh root@10.0.0.5" in card["Where"] or "mysql -h 10.0.0.5" in card["Where"]
    assert g["ask"] == GT.BULK_DELETE or card["Runs on"] == SI
    assert [(a["id"], a["status"]) for a in GA.answers(g)] == [("approve", "approved"), ("deny", "denied")]


@pytest.mark.security
def test_g1_the_card_spells_the_line_that_the_step_stands_in(make):
    """G1: a loop, a second run and what is set in front are before him when he answers."""
    rig, stop = make(), f"ssh root@{SI} 'systemctl stop nginx'"
    call = rig.tools()
    for line in (f"for i in 1 2; do {stop}; done", f"{stop}; sleep 9; {stop}", "KUBECONFIG=bank.yaml kubectl delete ns prod", "cd /opt && rm -rf venv"):
        assert not rig.runs(call, line)
        [g] = rig.gates()
        assert f"`{line}`" in {c["label"]: c["value"] for c in GA.shown(g)}["Where"]
        _closed(rig)


@pytest.mark.security
def test_g1_a_typed_line_waits_whichever_program_holds_the_pane_and_names_the_machine_only_while_it_is_known(make):
    """G1: nothing proves that the pod's shell reads what is typed, so what destroys or stops waits there, also behind a program that
    no tool's row names. What the pod's own shell is to do passes through exec."""
    rig = make()
    call = rig.tools()

    def runs_on(text: str) -> str:
        said = call("session_send", name="s", text=text)
        assert said.startswith("REFUSED: "), said
        [g] = rig.gates()
        _closed(rig)
        return {c["label"]: c["value"] for c in GA.shown(g)}["Runs on"]
    assert call("session_send", name="s", text=f"exploit {SI} --shell") == "sent"
    for line in ("rm -rf /workspace/x", "systemctl stop nginx"):
        assert runs_on(line) == "a machine that nothing tells, the pod or another" and rig.runs(call, line)
    assert call("session_send", name="s", text=f"ssh root@{SI}") == "sent"
    rig.pod.fg = "ssh"
    assert runs_on("reboot") == SI
    assert call("session_send", name="s", text="sudo -i") == "sent"
    assert runs_on("reboot") == "a machine that the command does not name"


@pytest.mark.security
@pytest.mark.parametrize("line", [
    f"redis-cli -h {SI} -a Zx9quokka flushall", f"P=Zx9quokka; redis-cli -h {SI} -a $P flushall",
    f"sqlcmd -S {SI} -U sa -PZx9quokka -Q 'DROP TABLE users'", f"ssh root@{SI} \"redis-cli -a \\\"Zx9quokka\\\" flushall\"",
    f"cat keys | xargs -n1 redis-cli -h {SI} -a Zx9quokka del", f"mysqladmin -h {SI} -u sa password Zx9quokka shutdown"])
def test_c3_no_password_that_a_tools_row_marks_stands_in_the_gate_or_in_the_refusal(make, line):
    """C3: in the tool's own word, through a variable, in a command that another carries and in a bulk delete. The user stays."""
    rig = make()
    said = rig.tools()("exec", command=line)
    [g] = rig.gates()
    assert said.startswith("REFUSED: ") and "Zx9quokka" not in said + json.dumps(g) and "***" in g["next_step"]
    assert "sa" not in line.split() or " -U sa " in g["next_step"] or " -u sa " in g["next_step"]


@pytest.mark.security
@pytest.mark.parametrize("role", ["scout", "generator"])
def test_g1_a_session_that_opens_no_such_gate_is_told_to_hand_the_step_back(make, role):
    rig = make()
    said = rig.tools(role, f"{role}-1")("exec", command=f"ssh root@{SI} 'reboot'")
    assert said.startswith("REFUSED: ") and "hand back" in said and rig.gates() == [] and rig.pod.ran == []
