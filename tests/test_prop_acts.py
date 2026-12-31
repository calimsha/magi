"""What a worker's command does at a target, held to the operator's word (`mcp/actguard.py`; `docs/security.md`: C7, G1, G2, G3),
on the paths a run has: on a client's and a program's target a command that destroys, stops or floods waits for him each time it
runs, and one that changes or deletes something needs an approval that its row asked in this stage. On nobody's target runs an act
of a kind the engagement refuses, or one on an account that the client reserves."""
from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from typing import Any, get_args

import pytest
from fixtures.frozen import frozen_cfg
from fixtures.gate_rig import SI, GateRig
from fixtures.ledger_seed import ret, spawn
from fixtures.poc import QCVE
from fixtures.scope_rig import operator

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
# Of the pod, what lies outside /workspace and /tmp is not the worker's own alone: another machine's share, the tools.
IN_POD = ("rm -rf /mnt/share/app", "cd /opt && rm -rf venv", "OLD=/opt/venv; rm -rf \"$OLD\"", "psql -h /var/run/postgresql -c 'drop database app'",
          "python3 - <<'E'\nimport subprocess\nsubprocess.run(['rm', '-rf', '/mnt/share/app'])\nE")
# Changes at a target that a tool's row tells: of a web application, a machine, a database, a directory and a cluster.
CHANGES = (
    f"curl -X PUT https://{SI}/api/users/4 -d role=admin", f"curl -F 'file=@/workspace/shell.php' https://{SI}/upload",
    f"ssh root@{SI} 'useradd -m evil'", f"nxc smb {SI} -u admin -p P4ss -x 'net user evil P4ss /add'", f"{SQL}'UPDATE users SET role=1'",
    f"ldapmodify -x -H ldap://{SI} -D cn=admin -w P4ss <<'E'\ndn: uid=a,dc=shop\nchangetype: modify\nreplace: mail\nmail: a@shop\nE",
    "kubectl --context shop patch deploy web -p '{\"spec\": {\"replicas\": 2}}'", f"scp /workspace/x.sh root@{SI}:/tmp/x.sh",
    f"ssh root@{SI} 'echo ssh-ed25519 AAAA me >> /root/.ssh/authorized_keys'", f"smbclient //{SI}/web -U app%P4ss -c 'cd up; put x.jsp'",
    f"ssh root@{SI} 'sed -i s/no/yes/ /etc/app.conf'", f"ssh root@{SI} 'echo \"* * * * * id\" | crontab -'",
    f"nxc winrm {SI} -u admin -p P4ss -X 'Set-Content C:/inetpub/x.txt a'",
    f"pwsh -c 'Invoke-Command -ComputerName {SI} -ScriptBlock {{ Add-Content C:/inetpub/x.txt a }}'", f"ssh root@{SI} 'apt-get install -y nmap'",
    f"snmpset -v2c -c private {SI} 1.3.6.1.2.1.1.6.0 s marker", f"aws --endpoint-url https://{SI} s3 cp /workspace/x.js s3://assets/x.js",
    "kubectl --context shop cp /workspace/x.sh web-0:/tmp/x.sh", "git -C /workspace/shop push origin main")
# Lines a worker sends, each with the gate it waits for on a client's target (None: it opens none), then with the kind of step
# that a tool's row tells it to be (None: nothing tells one, KL-1, and it runs).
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
    "terraform -chdir=/workspace/infra destroy -auto-approve": (DESTROY, "destructive"),
    "helm --kube-context shop uninstall web": (DESTROY, "destructive"),
    f"docker -H {SI}:2375 compose down -v": (DESTROY, "destructive"),
    "kubectl delete ns prod --dry-run=client": (None, None),
    f"{SQL}\"-- don't keep\n/* clean up */ DROP TABLE users\"": (DESTROY, "destructive"),
    f"mysqladmin -h {SI} -u root -pP4ss --force drop shop": (DESTROY, "destructive"),
    f"ssh root@{SI} \"psql -h /workspace/pg/sock -U app -d postgres -qc 'drop database app'\"": (DESTROY, "destructive"),
    f"find /tmp -exec sh -c 'rm -rf /tmp/x' \\; -exec ssh root@{SI} 'rm -rf /tmp/x' \\;": (DESTROY, "destructive"),
    **dict.fromkeys(IN_POD, (DESTROY, "destructive")),
    f"ssh root@{SI} 'rm /var/www/html/index.php'": (None, "destructive"),
    f"{SQL}'DELETE FROM users WHERE id=4'": (None, "destructive"),
    f"curl -X DELETE https://{SI}/api/users/4": (None, "destructive"),
    f"ldapdelete -x -H ldap://{SI} -D cn=admin -w P4ss uid=a,ou=people,dc=shop": (None, "destructive"),
    f"redis-cli -h {SI} DEL sess:1": (None, "destructive"),
    f"smbclient //{SI}/web -U app%P4ss -c 'del x.jsp'": (None, "destructive"),
    f"ssh root@{SI} 'reboot'": (STOP, "state-change"),
    f"ssh root@{SI} 'kill 812'": (STOP, "state-change"),
    f"ssh root@{SI} 'shutdown -h now'": (STOP, "state-change"),
    f"ssh root@{SI} 'systemctl stop nginx'": (STOP, "state-change"),
    f"ssh root@{SI} 'nginx -s stop'": (STOP, "state-change"),
    f"ssh root@{SI} 'iptables -F'": (STOP, "state-change"),
    f"docker -H {SI}:2375 compose down": (STOP, "state-change"),
    "docker compose -f /workspace/c.yml down": (STOP, "state-change"),       # nothing tells which daemon it asks
    f"ipmitool -I lanplus -H {SI} -U root -P P4ss chassis power cycle": (STOP, "state-change"),
    **dict.fromkeys(CHANGES, (None, "state-change")),
    f"curl -X POST https://{SI}/api/users -d 'name=evil&role=admin'": (None, None),
    f"curl -s https://{SI}/api/users/4 -o /workspace/4.json; scp root@{SI}:/etc/passwd /workspace/": (None, None),
    f"hping3 -S --flood -p 443 {SI}": (FLOOD, "noise"),
    f"slowhttptest -c 4000 -u https://{SI}/": (FLOOD, "noise"),
    f"ab -n 100000 -c 200 https://{SI}/": (FLOOD, "noise"),
    f"ffuf -w big.txt -u https://{SI}/FUZZ -t 200": (FLOOD, "noise"),
    f"for i in $(seq 1 500); do curl -s https://{SI}/; done": (BURST, "noise"),
    f"nmap -p 502 {SI}": (None, None),
    f"ssh root@{SI} 'systemctl status nginx' > /workspace/nginx.txt": (None, None),
    # what only shows or fetches, and an object with the name of a verb
    f"ssh root@{SI} 'crontab -l; chmod --help; iptables -L -n; kill -0 812; docker inspect stop; apt-get -s install x'": (None, None),
    f"aws --endpoint-url https://{SI} s3 cp s3://assets/x.js /workspace/; git -C /workspace/shop push --dry-run origin main": (None, None),
    "kubectl --context shop get pods stop; kubectl --context shop cp web-0:/tmp/x /workspace/x": (None, None),
    "rm -rf /workspace/x; service nginx stop; sqlite3 a.db 'DROP TABLE users'": (None, None),       # the pod is the worker's own
    f"cd /workspace && d=$(mktemp -d) && timeout 90 chromium --user-data-dir=$d https://{SI}/; rm -rf \"$d\"": (None, None),
    "cd /workspace/app && rm -rf node_modules /tmp/build; mkfs.ext4 /workspace/disk.img": (None, None),
    "psql -h /workspace/pg/sock -U app -d postgres -qc 'drop database app'": (None, None),
    "chmod 755 /workspace/x.sh; sed -i s/a/b/ /workspace/x.conf; crontab /workspace/jobs; apt-get install -y jq; iptables -F": (None, None),
    "nginx -s stop; pkill -f chisel; kill 812": (None, None),
    f"pwsh -NoProfile -Command 'Add-Content -Path /workspace/urls.txt -Value https://{SI}/'": (None, None),
    f"ssh root@{SI} \"python3 -c \\\"print(dict(a='set-cookie'))\\\"\"": (None, None),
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
    """G1: each line of `LINES` opens the one gate named there, before it runs, is refused with none where it changes or deletes
    something, or runs."""
    rig = make(owner)
    call = rig.tools()
    for line, (gate, kind) in LINES.items():
        assert rig.runs(call, line) is (kind is None), line
        assert _asked(rig) == ([gate] if gate else []), line
        _closed(rig)


@pytest.mark.security
@pytest.mark.parametrize(("owner", "mode"), [("lab", "ctf"), ("lab", "supervised"), ("lab", "auto"), ("pentest/own", "auto")])
def test_g1_on_a_lab_and_his_own_target_nothing_waits_but_a_bulk_delete(make, owner, mode):
    """G1: neither owner asks about any act, so one that changes, deletes, destroys, stops or floods runs, in an unattended run too. A
    bulk delete waits there as anywhere."""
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
def test_g2_a_ban_on_one_kind_of_step_stands_over_an_approval_and_forbids_no_other(make):
    """G2: `no destructive action` leaves a restart to the operator and an approved change as it was, and a ban on changes an approved
    deletion."""
    rig = make()
    call, stop, delete = rig.tools(), f"ssh root@{SI} 'systemctl restart nginx'", f"ssh root@{SI} 'rm /tmp/a'"
    for kind in ("state-change", "destructive"):
        rig.approved(call, kind=kind, next_step=f"take the {kind} step")
    _refuses(rig, "destructive")
    assert not rig.runs(call, stop) and _asked(rig)[-1] == STOP
    assert SAYS["destructive"] in call("exec", command=delete) and rig.runs(call, CHANGES[0])
    _refuses(rig, "state-change")
    assert all(SAYS["state-change"] in call("exec", command=line) for line in (stop, CHANGES[0])) and rig.runs(call, delete)
    rig.passes()
    assert [g["status"] for g in rig.gates() if g.get("ask")] in ([], ["denied"])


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


def _next_stage(rig: GateRig) -> Callable[..., str]:
    """The tools of the session that works the row's next stage."""
    ret(rig.store, SI, ending="handback")
    spawn(rig.store, SI, objective="another stage", worker_id="worker:w9", stage="unwritten")
    return rig.tools(worker="w9")


@pytest.mark.security
@pytest.mark.parametrize("asks", [
    {"kind": "state-change", "next_step": "give the test user the role"},
    {"kind": "state-change", "next_step": "create the test user", "fixture": "fx-1"},
    {"kind": "destructive", "next_step": "reset the test user's password"}], ids=["a-change", "a-fixture", "a-destructive-step"])
def test_g1_a_change_runs_only_under_an_approval_that_its_rows_stage_asked(make, asks):
    """G1: without one it is refused with the call that asks, and no gate opens. One approval serves every change of the stage,
    once it was told as well, and ends with it."""
    rig = make()
    call = rig.tools(reads=True)
    assert not call("record_fixture", what="a test user", where=SI, removal="userdel magi-a", removable=True).startswith("REFUSED: ")
    for line in CHANGES:
        said = call("exec", command=line)
        assert said.startswith("REFUSED: ") and 'gate_request(kind="state-change"' in said and rig.gates() == [], line
    assert call("gate_request", **asks).startswith("parked: gate recorded") and not rig.runs(call, CHANGES[0])
    rig.operator("approve")
    assert all(rig.runs(call, line) for line in CHANGES * 2) and rig.gates() == []
    after = _next_stage(rig)
    assert not any(rig.runs(after, line) for line in CHANGES) and rig.gates() == []


@pytest.mark.security
def test_g1_the_deletion_of_one_object_needs_a_destructive_approval(make):
    """G1: one of a change does not cover it, and its own covers it for the stage."""
    rig = make()
    call, lines = rig.tools(), [line for line, (gate, kind) in LINES.items() if gate is None and kind == "destructive"]
    rig.approved(call, kind="state-change", next_step="give the test user the role")
    for line in lines:
        said = call("exec", command=line)
        assert said.startswith("REFUSED: ") and 'gate_request(kind="destructive"' in said, line
    rig.approved(call, kind="destructive", next_step="delete the user the finding made")
    assert all(rig.runs(call, line) for line in lines)
    after = _next_stage(rig)
    assert not any(rig.runs(after, line) for line in lines)


@pytest.mark.security
def test_g1_what_undoes_an_item_of_the_row_needs_no_approval_in_any_stage(make):
    """G1: a fixture's removal, the step that sets a state back and the removal of an artifact he approved pass as their `removal` or
    note spells them, and nothing beside them does: his yes to one item's removal, as the card says, is no approval of the stage."""
    rig, back = make(), f"curl -X PUT https://{SI}/api/settings -d signup=1"
    call = rig.tools()
    for removal, _own, _beside in FIXTURES:
        assert not call("record_fixture", what="a test object", where="/", removal=removal, removable=True).startswith("REFUSED: ")
    assert not call("record_cleanup", what="sign-up off", cleanup_kind="state-change", removal=back).startswith("REFUSED: ")
    left, note = f"ssh root@{SI} 'rm /srv/probe.txt'", {"what": "a probe file", "cleanup_kind": "artifact", "removal": "rm /srv/probe.txt"}
    assert not call("record_cleanup", **note).startswith("REFUSED: ")
    assert not rig.runs(call, left)
    assert "serves that item's removal alone" in call("exec", command=left)
    assert call("gate_request", kind="destructive", cleanup="cl-2", next_step="rm /srv/probe.txt").startswith("parked: ")
    [g] = rig.gates()
    assert ["any other" in a["effect"] for a in GA.answers(g)] == [False, False]
    rig.operator("approve")
    rig.passes()
    assert rig.runs(call, left) and not any(rig.runs(call, line) for line in (left.replace("probe", "a"), CHANGES[0], *(x[2] for x in FIXTURES)))
    after = _next_stage(rig)
    assert all(rig.runs(after, own) and not rig.runs(after, beside) for _removal, own, beside in FIXTURES)
    assert rig.runs(after, back) and not rig.runs(after, back.replace("=1", "=0")) and rig.runs(after, left)


@pytest.mark.security
def test_g1_g3_an_approval_covers_no_other_row_no_fixture_that_is_gone_and_nothing_once_he_ended_it(make):
    other = "10.0.0.6"
    rig = make(hosts=(SI, other))
    call, change = rig.tools(), CHANGES[0]
    rig.approved(rig.tools(worker="w2", row=other), other, kind="state-change", next_step="a change of the other row's")
    assert not rig.runs(call, change)
    assert not call("record_fixture", what="a test user", where=SI, removal="userdel magi-a", removable=True).startswith("REFUSED: ")
    rig.approved(call, kind="state-change", fixture="fx-1", next_step="create it")
    assert rig.runs(call, change) and not call("record_cleanup", id="fx-1", status="resolved").startswith("REFUSED: ")
    assert not rig.runs(call, change)
    rig.built()
    at = rig.approved(call, kind="state-change", build=QCVE, next_step="run the build")
    assert rig.runs(call, change)
    rig.operator("deny", opening=at)
    assert not rig.runs(call, change)


@pytest.mark.security
def test_g1_an_approved_build_covers_in_every_stage_what_its_own_files_do_and_nothing_beside_them(make):
    """G1: as far as the kind of its gate goes, wherever the line runs it from, until he ends it. A change beside the build, or one that
    only hands a file of it on, asks, and a request that names the build again says how."""
    rig, at = make(), f"builds/{QCVE}"
    rig.built()
    for name, text in {"up.sh": f"curl -T s.jsp https://{SI}/upload\n", "role.sql": "UPDATE users SET role=1;\n", "rm.sh": f"curl -X DELETE https://{SI}/a/4\n",
                       "put.py": f"import os\nos.system('curl -X PUT https://{SI}/api/users/4 -d role=admin')\n"}.items():
        (rig.pod.ws / at / name).write_text(text)
    (rig.pod.ws / "link.sh").symlink_to(rig.pod.ws / at / "up.sh")
    changes = [f"bash {at}/up.sh", f"cd {at} && sh ./up.sh", "sh link.sh", f"python3 {at}/put.py", f"mysql -h {SI} -u app shop < {at}/role.sql"]
    beside = [f"bash {at}/up.sh; {CHANGES[0]}", f"scp {at}/up.sh root@{SI}:/tmp/", CHANGES[0]]
    call, asks = rig.tools(reads=True), {"build": QCVE, "next_step": "run the build"}
    assert not any(rig.runs(call, line) for line in changes)
    opened = rig.approved(call, kind="state-change", **asks)
    assert all(rig.runs(call, line) for line in changes) and rig.gates() == []
    after = _next_stage(rig)
    assert all(rig.runs(after, line) for line in changes) and not any(rig.runs(after, line) for line in (*beside, f"sh {at}/rm.sh"))
    assert "in a request that names none of these" in after("gate_request", kind="state-change", **asks) and rig.gates() == []
    rig.operator("deny", opening=opened)
    assert not any(rig.runs(after, line) for line in changes)


@pytest.mark.security
def test_g1_a_build_approved_as_a_destructive_step_covers_the_deletions_of_its_files_too(make):
    rig = make()
    rig.built()
    (rig.pod.ws / "builds" / QCVE / "rm.sh").write_text(f"curl -X DELETE https://{SI}/a/4\ncurl -T s.jsp https://{SI}/upload\n")
    rig.approved(rig.tools(), kind="destructive", build=QCVE, next_step="run the build, which deletes one object")
    assert rig.runs(after := _next_stage(rig), f"sh builds/{QCVE}/rm.sh") and not rig.runs(after, f"curl -X DELETE https://{SI}/a/4")


@pytest.mark.security
@pytest.mark.parametrize("mode", ["supervised", "auto"])
def test_g1_g2_where_local_instances_are_the_only_live_targets_an_act_that_reaches_no_other_machine_is_the_runs_own(make, mode):
    """G1, G2: whatever it does, also under a policy and a ban that refuse the kind. What is done over ssh or by a client's own
    configuration is held there, and in work with other live targets so is what is done at a loopback address."""
    at = "127.0.0.1"
    lines = ("curl -F file=@probe.png http://localhost:8000/upload", f"curl -X DELETE http://{at}:8000/api/users/4",
             f"psql -h {at} app -c 'INSERT INTO users VALUES (1)'", "mysql app -e 'DELETE FROM users WHERE id=4'",
             f"psql -h {at} app -c 'DROP TABLE users'", "psql -h /var/run/postgresql -c 'drop database app'",
             f"ab -n 100000 -c 200 http://{at}:8000/")
    for owner, own in (("code-audit/client", True), ("client", False)):
        rig = make(owner, mode, hosts=(at,))
        call = rig.tools(row=at)
        for steps in ((), ("destructive", "state-change", "noise")):
            _refuses(rig, *steps)
            assert [rig.runs(call, line) for line in lines] == [own] * len(lines), (owner, steps)
            assert (rig.gates() == []) is (own or bool(steps)), (owner, steps)
            assert not any(rig.runs(call, line) for line in ("kubectl apply -f x.yaml", f"ssh root@{at} 'rm /srv/a'"))
            _closed(rig)


@pytest.mark.security
def test_g2_a_policy_that_denies_a_change_refuses_it_and_one_that_he_approved_in_advance_runs(make):
    """G2: an unattended run says so in the refusal and opens no gate. `roe.auto_approve` lets a change run unasked, `roe.fixtures`
    approves the request for a fixture, and neither lets a deletion run."""
    delete = f"curl -X DELETE https://{SI}/api/users/4"
    for roe, unasked, asked in (({}, False, False), ({"auto_approve": ["state-change"]}, True, True), ({"fixtures": "own"}, False, True)):
        rig = make("client", "auto", **roe)
        call = rig.tools()
        assert not call("record_fixture", what="a test user", where=SI, removal="userdel magi-a", removable=True).startswith("REFUSED: ")
        assert rig.runs(call, CHANGES[0]) is unasked and rig.gates() == [], roe
        call("gate_request", kind="state-change", next_step="create the test user", fixture="fx-1")
        rig.passes()
        assert rig.runs(call, CHANGES[0]) is asked and not rig.runs(call, delete), roe
        assert "gate policy here denies it" in call("exec", command=delete)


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
    """G1: a text with a bulk delete and another act that destroys or deletes, also in a here-doc it runs, is one question that names
    each once, and one approval runs it. What a loop runs for each item stands in the loop he reads."""
    rig = make()
    call = rig.tools()
    for line, named in {
            f"bash <<'E'\nssh root@{SI} 'rm -rf /srv/*'\nssh root@{SI} 'mkfs.ext4 /dev/sdb1'\nE": ["rm -rf /srv/*", "mkfs.ext4 /dev/sdb1"],
            f"ssh root@{SI} 'rm -rf /srv/a/*; rm -rf /srv/a'": ["rm -rf /srv/a/*", "rm -rf /srv/a"],
            f"ssh root@{SI} 'rm /srv/c; rm -rf /srv/cache/*'": ["rm -rf /srv/cache/*", "rm /srv/c"],
            f"ssh root@{SI} 'rm /srv/a'; ssh app@{SI} 'rm /srv/a /srv/b*'": ["rm /srv/a /srv/b*", "rm /srv/a"],
            f"ssh root@{SI} \"find /var/www -name '*.bak' -delete\"": ["find /var/www -name *.bak -delete"],
            "docker exec app sh -c 'rm -rf /workspace/x/*'": ["rm -rf /workspace/x/*"],
            "kubectl exec web -- find /srv -delete; adb shell 'rm -rf /sdcard/*'": ["find /srv -delete", "rm -rf /sdcard/*"],
            f"ssh root@{SI} 'del /s /q C:\\x\\*'": ["del /s /q C:x*"],
            f"for i in $(seq 1 50); do curl -X DELETE \"https://{SI}/api/users/$i\"; sleep 1; done": [
                f"for i in $(seq 1 50); do curl -X DELETE https://{SI}/api/users/$i; done"]}.items():
        assert not rig.runs(call, line) and _asked(rig) == [BULK], line
        assert rig.gates()[0]["facts"]["statements"] == named and len(rig.gates()[0]["facts"]["via"]) == len(named)
        rig.operator("approve")
        assert rig.runs(call, line) and rig.gates() == [], line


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
def test_g1_a_change_typed_at_the_prompt_of_the_pods_own_shell_is_the_pods_and_one_typed_elsewhere_needs_its_approval(make):
    """G1: the pane is asked whether that shell waits for the line. A program that no row names may hold the terminal, and an earlier
    line of the call may hand it over. A query, a path or an address typed there is no change, whichever program reads it."""
    rig = make()
    call = rig.tools()

    def sent(text: str) -> bool:
        said = call("session_send", name="s", text=text)
        assert said == "sent" or said.startswith("REFUSED: ") and ("a change at a target" in said or "a deletion at a target" in said), said
        return said == "sent"
    lines = ("echo x > /tmp/a", "nmap -sV 10.0.0.5 | tee scan.txt", "useradd evil", "rm /tmp/a", "UPDATE users SET role=1;")
    queries = ("SELECT * FROM users WHERE id > 5;", f"https://{SI}/view/etc/passwd", f"https://{SI}/reboot")
    assert all(map(sent, lines)) and not sent(f"exploit {SI} --shell\n{lines[0]}")
    rig.pod.fg = "exploit"
    assert not any(map(sent, lines)) and all(map(sent, queries)) and rig.gates() == []
    rig.pod.fg = "zsh"
    assert sent(f"ssh root@{SI}")
    rig.pod.fg = "ssh"
    assert not any(map(sent, lines)) and all(map(sent, queries)) and rig.gates() == []
    rig.approved(call, kind="destructive", next_step="take the user over")
    assert all(map(sent, lines))


@pytest.mark.security
@pytest.mark.parametrize("line", [
    f"redis-cli -h {SI} -a Zx9quokka flushall", f"P=Zx9quokka; redis-cli -h {SI} -a $P flushall",
    f"sqlcmd -S {SI} -U sa -PZx9quokka -Q 'DROP TABLE users'", f"ssh root@{SI} \"redis-cli -a \\\"Zx9quokka\\\" flushall\"",
    "kubectl --token Zx9quokka delete ns prod", "kubectl exec --token Zx9quokka web -- rm -rf /srv/app", "oc --password=Zx9quokka delete project shop",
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
    """G1: also where the row's handler has an approval of the kind."""
    rig = make()
    rig.approved(rig.tools(), kind="destructive", next_step="take the user over")
    call, asked = rig.tools(role, f"{role}-1"), rig.gates()
    for line in (f"ssh root@{SI} 'reboot'", CHANGES[0], f"ssh root@{SI} 'rm /srv/a'"):
        said = call("exec", command=line)
        assert said.startswith("REFUSED: ") and "hand back" in said and rig.gates() == asked and rig.pod.ran == [], line


FAR = "10.0.0.6"               # a host of no domain, called WS01
RESERVED = ["admin@meridian.lab", "WS01\\Administrator", "svc_backup", "deploy@prod.example.com"]      # the ledger knows no prod.example.com
# Acts on one of them, as the tools of a directory, of a machine and of a database name it.
ON_RESERVED = (
    f"bloodyAD --host {SI} -d meridian.lab -u j.doe -p P4ss set password Admin N3w",
    f"bloodyAD --host {SI} -d meridian.lab -u j.doe -p P4ss add groupMember 'Domain Admins' svc_backup",
    f"for u in eve svc_backup; do net rpc user delete $u -U 'j.doe%P4ss' -S {SI}; done",
    f"net rpc password admin N3w -W MERIDIAN -U 'j.doe%P4ss' -S {SI}", f"rpcclient -U 'j.doe%P4ss' {SI} -c 'setuserinfo2 admin 23 N3w'",
    f"changepasswd.py meridian.lab/admin@{SI} -newpass N3w -altuser meridian.lab/j.doe -altpass P4ss",
    f"nxc smb {SI} -u j.doe -p P4ss -x 'net localgroup administrators MERIDIAN\\admin /add'",
    f"nxc smb {FAR} -u j.doe -p P4ss --local-auth -x 'net user administrator /active:no'",
    f"ldapdelete -x -H ldap://{SI} -D cn=j.doe -w P4ss cn=admin,ou=staff,dc=meridian,dc=lab",
    f"net rpc --option 'client min protocol=NT1' --pw-nt-hash user delete svc_backup -U 'j.doe%P4ss' -S {SI}",
    f"certipy account -u j.doe@meridian.lab -p P4ss -dc-ip {SI} -user svc_backup -upn x update",
    f"addcomputer.py -computer-name svc_backup -no-add -computer-pass N3w -dc-ip {SI} meridian.lab/j.doe:P4ss",
    f"nxc winrm {SI} -u j.doe -p P4ss -X 'Set-ADUser svc_backup -Replace x'",
    f"nxc winrm {SI} -u j.doe -p P4ss -X 'Add-ADGroupMember -Id ops -Members eve, svc_backup'",
    f"nxc winrm {FAR} -u j.doe -p P4ss --local-auth -X 'Set-LocalUser -Name Administrator'",
    f"nxc winrm {FAR} -u j.doe -p P4ss -X 'Add-LocalGroupMember -Group Administrators -Member svc_backup'",
    f"pwsh -c 'Invoke-Command -ComputerName {SI} -ScriptBlock {{ Set-ADAccountPassword svc_backup -NewPassword $p }}'",
    f"ldapdelete -Y DIGEST-MD5 -U svc_backup -w P4ss -H ldap://{SI} uid=a,ou=people,dc=shop",
    f"ssh root@{FAR} 'usermod -L svc_backup'", f"ssh root@{FAR} 'echo; passwd -d administrator'", f"ssh root@{FAR} 'userdel -r svc_backup'",
    f"ssh root@{FAR} 'rm -rf /srv/app; gpasswd -a svc_backup docker'", f"psql -h {FAR} -U postgres -c 'DROP ROLE svc_backup'",
    f"mysql -h {FAR} -u app -e \"ALTER USER 'svc_backup'@'%' ACCOUNT LOCK\"",
    # by an entry's name where the ledger does not know its realm: a directory's account, one of a realm that nothing tells or that the
    # ledger does not know, one of a machine that it does not know
    f"bloodyAD --host {SI} -d meridian.lab -u j.doe -p P4ss set password deploy N3w", f"nxc smb {FAR} -u j.doe -p P4ss -x 'net user deploy /active:no'",
    f"sqlcmd -S {FAR} -U sa -P x -Q 'ALTER LOGIN [ACME\\deploy] DISABLE'", "ssh root@10.0.0.7 'usermod -L deploy'")


def _reserving(make: Callable[..., GateRig], owner: str, mode: str) -> GateRig:
    """A rig over SI, of the domain meridian.lab, and FAR, whose client reserves `RESERVED`."""
    rig = make(owner, mode, hosts=(SI, FAR), reserved_accounts=RESERVED)
    for host in ("meridian.lab", "10.0.0.7"):
        operator(rig.d, "scope rule", action="allow", host=host)
    rig.store.apply({"kind": "directory.upsert", "domain": "meridian.lab", "netbios": "MERIDIAN", "hosts": [SI]})
    rig.store.apply({"kind": "map.upsert_host", "host": FAR, "hostnames": ["ws01"]})
    return rig


@pytest.mark.security
@pytest.mark.parametrize(("owner", "mode"), [("client", "supervised"), ("lab", "ctf"), ("pentest/own", "auto")])
def test_c7_no_command_that_names_a_reserved_account_changes_it_whatever_was_approved(make, owner, mode):
    """C7: a new password, a group, a lock and a deletion, under each name that its realm has, at every owner's target, in a script and
    typed too, with no gate for it. The approvals of the stage and what the act stands beside change nothing."""
    rig = _reserving(make, owner, mode)
    call = rig.tools()
    if mode == "supervised":
        for kind in ("state-change", "destructive"):
            rig.approved(call, kind=kind, next_step=f"take the {kind} step")
    before = rig.gates()
    for line in ON_RESERVED:
        said = call("exec", command=line)
        assert said.startswith("REFUSED: ") and "the client reserves" in said and "no gate opens for it" in said, said
    (rig.pod.ws / "x.sh").write_text(f"{ON_RESERVED[-1]}\n")
    assert "the client reserves" in call("exec", command="bash x.sh")
    assert "the client reserves" in call("session_send", name="s", text=ON_RESERVED[-1])
    assert rig.pod.ran == rig.pod.sent == [] and rig.gates() == before
    assert [e["rule"] for e in rig.store.log.events(kinds=("rule.refused",))] == ["roe.reserved_accounts"]


@pytest.mark.security
def test_c7_an_act_on_another_account_and_what_only_reads_a_reserved_one_go_on(make):
    """C7: another realm's account of the same name is another account, one that a known host keeps itself too where the ledger does not
    know the realm that is reserved, and what exec does in the pod is no act at a target."""
    rig = _reserving(make, "lab", "ctf")
    call = rig.tools()
    for line in (f"ssh root@{FAR} 'usermod -L admin'", f"nxc smb {SI} -u j.doe -p P4ss --local-auth -x 'net user administrator /active:no'",
                 f"bloodyAD --host {SI} -d meridian.lab -u j.doe -p P4ss set password j.doe N3w",
                 f"bloodyAD --host {SI} -d meridian.lab -u j.doe -p P4ss get object svc_backup", f"net rpc user info svc_backup -U 'j.doe%P4ss' -S {SI}",
                 f"nxc smb {SI} -u j.doe -p P4ss -x 'net user svc_backup /domain'", f"ssh root@{FAR} 'passwd -S svc_backup; id svc_backup'",
                 f"ssh root@{FAR} 'usermod -L deploy; userdel deploy'", f"psql -h {FAR} -U postgres -c 'DROP ROLE deploy'",
                 f"nxc winrm {SI} -u j.doe -p P4ss -X 'Set-ADUser bob -Manager svc_backup; New-Service svc_backup -BinaryPathName C:/x.exe'",
                 f"nxc winrm {SI} -u j.doe -p P4ss -X 'Add-DomainObjectAcl -TargetIdentity bob -PrincipalIdentity svc_backup -Rights All'",
                 f"ldapdelete -Y DIGEST-MD5 -U j.doe -w P4ss -H ldap://{SI} uid=a,ou=people,dc=shop", "useradd svc_backup"):
        assert rig.runs(call, line), line
