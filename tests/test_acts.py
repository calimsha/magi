"""What the commands of a call do at a target, as every check is given it (`CallText.acts`): lines of ordinary work that destroy,
stop, load, delete and change, each in the ways a line carries it, and those that do nothing there."""
from __future__ import annotations

import shlex

import pytest
from fixtures.linecheck_scope import exec_line
from fixtures.pod import MemoryPod
from fixtures.worker import scope_ctx

from magi.exec.extract.acts import Act
from magi.exec.extract.walk import walk
from magi.mcp import linecheck, panes
from magi.mcp.calltext import CallText, on_display

T = "10.0.0.1"
# What a shell of the target is given, and what it does there.
THERE = {
    "rm -rf /": "destroyer", "rm -rf /var/www/html": "destroyer", "rm -rf /var/www/html/*": "destroyer",
    "mkfs.ext4 /dev/sdb1": "destroyer", "dd if=/dev/zero of=/dev/sda": "destroyer",
    "mysql -u root shop -e 'DROP TABLE users'": "destroyer", "kubectl delete ns prod": "destroyer",
    "reboot": "stopper", "shutdown -h now": "stopper", "systemctl stop nginx": "stopper",
    "ab -n 100000 -c 200 http://localhost/": "flooder",
    "rm /var/www/html/index.php": "deleter", "find /var/www -name '*.bak' -delete": "deleter",
    "useradd -m evil": "changer", "echo ssh-ed25519 AAAA me >> /root/.ssh/authorized_keys": "changer",
    "net user evil P4ss /add": "changer"}
# What the pod's own tools do at the target.
FROM_HERE = {
    f"mysql -h {T} -u app shop -e 'DROP TABLE users'": "destroyer", f"mysql -h {T} -u app shop -e 'DROP DATABASE shop'": "destroyer",
    f"mysql -h {T} -u app shop -e 'TRUNCATE TABLE users'": "destroyer",
    "aws ec2 terminate-instances --instance-ids i-1": "destroyer", "kubectl delete ns prod": "destroyer",
    f"hping3 -S --flood -p 443 {T}": "flooder", f"slowhttptest -c 4000 -u https://{T}/": "flooder",
    f"ab -n 100000 -c 200 https://{T}/": "flooder", f"ffuf -w big.txt -u https://{T}/FUZZ -t 200": "flooder",
    f"mysql -h {T} -u app shop -e 'DELETE FROM users WHERE id=4'": "deleter", f"mysql -h {T} -u app shop -e 'DELETE FROM users'": "deleter",
    f"curl -X DELETE https://{T}/api/users/4": "deleter",
    f"for i in $(seq 1 50); do curl -X DELETE https://{T}/api/users/$i; sleep 1; done": "deleter",
    f"mysql -h {T} -u app shop -e 'UPDATE users SET role=1'": "changer",
    f"curl -F 'file=@/workspace/shell.php' https://{T}/upload": "changer", f"scp /workspace/x root@{T}:/tmp/x": "changer",
    f"bloodyAD --host {T} -d corp.lab -u a -p b set password j.doe Changed123": "changer"}
SEARCH = "import pathlib\nfor p in pathlib.Path('src').rglob('*.py'):\n    if any(w in p.read_text() for w in ('UPDATE', 'DELETE FROM', 'DROP TABLE')):\n        print(p)\n"
QUIET = [
    "echo reboot", "grep -r 'DROP TABLE' src", f"ffuf -w big.txt -u https://{T}/FUZZ", f"nmap -p 502 {T}",
    f"curl -X POST https://{T}/api/users -d 'name=evil&role=admin'", f"curl -d @- https://{T}/x <<'EOF'\n<a>b</a>\nreboot\nEOF",
    f"curl -X POST https://{T}/account/password -d 'user=j.doe&new=Changed123'",
    f"for i in $(seq 1 500); do curl -s https://{T}/$i; done", "for i in $(seq 1 254); do nc -z -w1 10.0.0.$i 80; done",
    f"ssh root@{T} 'systemctl status nginx; cat /etc/passwd 2>/dev/null'", f"mysql -h {T} -e 'select 1'",
    "SELECT * FROM users WHERE id > 5", f"nxc smb {T} -u a -p b -x 'dir C:\\ > NUL'",
    f"python3 - <<'EOF'\n{SEARCH}EOF",
    f"python3 - <<'EOF'\nimport requests\nprint('DROP TABLE' in requests.get('http://{T}/').text, 'Reboot of the host -> later')\nEOF"]
# What exec does in the pod alone, by its row. Typed into a session, nothing says that the pod's shell does it.
IN_POD = {
    f"printf 'GET / HTTP/1.0\\r\\n\\r\\n' | nc {T} 80 > /workspace/a": "changer", f"ssh root@{T} id > /workspace/x": "changer",
    f"scp root@{T}:/etc/passwd /workspace/": "changer", f"curl -s https://{T}/ -o /workspace/out": "changer",
    "systemctl restart postgresql": "stopper", "rm -rf /workspace/x": "destroyer",
    "psql -h /workspace/pg -c 'drop database app'": "destroyer"}


@pytest.fixture
def texts(monkeypatch) -> list[CallText]:
    """The texts of the calls made that run, as their own shell is asked of each. No check is asked but those that find the texts a
    line holds."""
    seen: list[CallText] = []
    real = linecheck.passes

    def passes(ctx, text, checks):
        if text.use.runs and set(text.kind.then) <= set(checks):
            seen.append(text)
        return real(ctx, text, [c for c in checks if c in (linecheck.here_docs, linecheck.files)])

    for module in (linecheck, panes):
        monkeypatch.setattr(module, "passes", passes)
    return seen


@pytest.fixture
def ctx(tmp_path):
    return scope_ctx(tmp_path)


@pytest.fixture
def told(ctx, texts):
    """The acts of a line given to exec, in a pod that holds `files`."""
    def of(line: str, files: dict[str, str] | None = None) -> list[Act]:
        del texts[:]
        exec_line(ctx, MemoryPod(files), line)
        return [a for text in texts for a in text.acts]
    return of


@pytest.fixture
def typed(ctx, texts):
    """The acts of a line typed into a pane where the lines of `opened` were typed before it, one a call, and `front` is the program
    in front."""
    def of(line: str, opened: str = "", front: str = "zsh") -> list[Act]:
        pod = MemoryPod()
        for text in filter(None, (*opened.split("\n"), line)):
            del texts[:]
            panes.session_send(ctx, pod, "s", text, True)
            pod.fg = front
        return [a for text in texts for a in text.acts]
    return of


def _kinds(acts: list[Act]) -> set[tuple[str, str | None]]:
    """The kinds of `acts`, each with where, a target being any other machine."""
    return {(a.kind, "there" if a.where in ("target", "remote") else a.where) for a in acts}


@pytest.mark.parametrize("command", THERE)
def test_what_a_command_does_on_another_machine_is_told_however_a_line_takes_it_there(told, typed, command):
    quoted, want = shlex.quote(command), {(THERE[command], "there")}
    for line, files in (
            (f"ssh root@{T} {quoted}", {}), (f"ssh root@{T} {quoted} > /workspace/a", {}),
            (f"for h in {T}; do timeout 5 sshpass -p x ssh -n root@$h {quoted}; done", {}),
            (f"nxc smb {T} -u a -p b -x {quoted}", {}), (f"nxc winrm {T} -u a -p b -X {quoted}", {}),
            (f"ssh root@{T} <<'EOF'\n{command}\nEOF", {}), (f"ssh root@{T} 'bash -s' <<'EOF'\n{command}\nEOF", {}),
            ("bash x.sh", {"x.sh": f"set -e\nssh root@{T} {quoted}\n"}), (f"ssh root@{T} 'bash -s' < x.sh", {"x.sh": f"{command}\n"}),
            (f"python3 - <<'EOF'\nimport subprocess\nsubprocess.run(['ssh', 'root@{T}', {command!r}])\nEOF", {})):
        acts = told(line, files)
        assert _kinds(acts) == want and all(T in a.to for a in acts if not files), line
    assert _kinds(told(f"kubectl exec web-0 -- sh -c {quoted}")) == want
    # the shell that writes a file is the one that is given the redirection
    assert _kinds(told(f"ssh root@{T} {command}")) == (set() if ">>" in command else want)
    assert _kinds(typed(f"ssh root@{T} {quoted}")) == want
    assert _kinds(typed(command, f"ssh root@{T}", "ssh")) == want


@pytest.mark.parametrize("command", FROM_HERE)
def test_what_a_tool_of_the_pod_does_at_a_target_is_told_however_the_pod_runs_it(told, typed, command):
    want = {(FROM_HERE[command], "there")}
    assert _kinds(told(command)) == want and _kinds(typed(command)) == want
    assert _kinds(told(f"bash -c {shlex.quote(command)}")) == want
    assert _kinds(told(f"bash <<'EOF'\n{command}\nEOF")) == want
    assert _kinds(told("bash x.sh", {"x.sh": f"{command}\n"})) == want
    assert _kinds(told(f"ssh root@{T} {shlex.quote(command)}")) == want


@pytest.mark.parametrize("line", [*QUIET, *IN_POD])
def test_a_line_that_does_nothing_at_a_target_tells_nothing(told, typed, line):
    assert told(line) == [] and told("bash x.sh", {"x.sh": f"{line}\n"}) == []
    assert "\n" in line or _kinds(typed(line)) == ({(IN_POD[line], None)} if line in IN_POD else set())


def test_a_statement_is_told_where_a_program_a_file_or_a_client_hands_it_to_a_target(told, typed):
    source = "import pymysql, sys\nc = pymysql.connect(host={}).cursor()\nc.execute('DROP TABLE users')\n"
    here = source.format(repr(T))
    want = {("destroyer", "there")}
    assert _kinds(told(f"python3 - <<'EOF'\n{here}EOF")) == want == _kinds(told("python3 x.py", {"x.py": here}))
    assert _kinds(told(f"python3 x.py {T}", {"x.py": source.format("sys.argv[1]")})) == want
    assert told("python3 x.py", {"x.py": source.format("HOST")}) == []             # nothing says that it reaches a target
    assert _kinds(told(f"Q='DROP DATABASE shop'; mysql -h {T} -e \"$Q\"")) == want
    for client in (f"mysql -h {T} shop < x.sql", f"psql -h {T} -f x.sql", f"sqlcmd -S {T} -i x.sql"):
        assert _kinds(told(client, {"x.sql": "select 1;\nDROP TABLE users;\n"})) == want, client
    assert _kinds(told(f"mysql -h {T} shop <<'EOF'\nselect 1;\ndrop table users;\nEOF")) == want
    for client in ("psql -h /tmp/pg -f x.sql", "mysql -S /tmp/m.sock < x.sql"):              # by a socket, a server of the pod
        assert told(client, {"x.sql": "DROP TABLE users;\n"}) == [], client
    # what is typed into a session is told, whichever program its pane was handed to and whether that has ended since
    for line, opened, front in (("drop table users;", f"mysql -h {T} shop", "mysql"), ("DROP TABLE users;", "sqlite3 /workspace/x.db", "sqlite3"),
                                ("rm -rf /data", "kubectl exec -it web-0 -- sh", "kubectl"), ("rm -rf /data", f"ssh root@{T}", "zsh"),
                                ("rm -rf /data", f"exploit {T} --shell", "exploit"), ("DROP TABLE users;", "", "zsh")):
        assert _kinds(typed(line, opened, front)) == {("destroyer", None)}, opened


def test_an_operator_reads_what_a_command_does_where_and_what_takes_it_there(told, ctx):
    [kept, stop] = sorted(told(f"ssh root@{T} 'cp /a /b; sudo systemctl stop nginx' > /workspace/a"), key=lambda a: a.kind)
    line = f"ssh root@{T} 'cp /a /b; sudo systemctl stop nginx' > /workspace/a"
    assert stop == Act("stopper", "systemctl", "systemctl stop nginx", "remote", (T,), line)
    assert (kept.kind, kept.tool, kept.said) == ("changer", "cp", "cp /a /b")
    [drop] = told(f"mysql -h {T} shop <<'EOF'\nselect 1; DROP TABLE users;\nEOF")
    assert drop == Act("destroyer", "sql:drop", "DROP TABLE users", "target", (T,), f"mysql -h {T} shop <<'EOF'")
    [delete] = told(f"timeout 5 curl -X DELETE https://{T}/api/users/4 -o out")
    assert (delete.said, delete.where, delete.to, delete.by) == (f"curl -X DELETE https://{T}/api/users/4 -o out", "target", (T,), "")
    # a terminal on the display may be anyone's
    [shown] = CallText(linecheck.DISPLAY, walk("reboot"), None, on_display(ctx.exec)).acts
    assert (shown.kind, shown.where) == ("stopper", None)


def test_a_typed_line_names_the_machine_that_the_pane_was_opened_to_until_another_program_took_it(typed):
    [stop] = typed("reboot", f"ssh root@{T}", "ssh")
    assert (stop.where, stop.to) == ("remote", (T,))
    [then] = typed("reboot", f"ssh root@{T}\nsudo -i", "ssh")
    assert (then.where, then.to) == ("remote", ())
