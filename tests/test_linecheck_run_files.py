"""The scope check of the files a line runs (`mcp/linecheck.py`): here-docs, script runners, run files read whole,
shebang lines, the directory a `cd` leaves the line in, and the host variables of an exec line."""
import asyncio
import os
from collections import Counter
from typing import cast

import pytest
from fixtures.linecheck_scope import (
    exec_line,
    no_bursts,  # noqa: F401 (fixture)
    pane_line,
    sent,
)
from fixtures.linecheck_scope import refused_with as _refused_with
from fixtures.pod import DirPod as _LocalPod
from fixtures.pod import MemoryPod as _Files
from fixtures.pod import Sessions as _Sessions
from fixtures.worker import ran, refused_text, scope_call, tool_text
from fixtures.worker import scope_ctx as _scope_ctx

from magi.exec.extract.walk import walk
from magi.exec.service import ExecService
from magi.mcp import deleteguard, linecheck, panes, place, tools_exec
from magi.mcp.refusal import ToolRefused
from magi.mcp.worker import OUT_UNDECLARED, build_worker_mcp


def test_a_quoted_here_doc_is_checked_as_the_file_it_writes_or_the_program_it_is(tmp_path):
    """A quoted here-doc's body is checked as the file it writes or the program that reads it; in a quote, a comment or
    a pipe the line stays a command."""
    ctx = _scope_ctx(tmp_path)
    pod = _LocalPod(tmp_path)
    ctx.exec = cast(ExecService, pod)
    mcp = build_worker_mcp(ctx)

    def call(command):
        return asyncio.run(mcp.call_tool("exec", {"command": command}))

    for ok in ("mkdir -p h && cat >> h/s-state.md << 'EOF'\n## notes\n- nmap failed on udp; ssh walter works\nEOF",
               "cat <<\"EOF\" > a.py\nimport socket as s\nfrom subprocess import run\nprint(m.group(1))\nEOF\necho ok",
               "cat > t.sh <<-'EOF'\n\tcurl http://10.0.0.1/\n\tEOF",
               "echo '{}' > m.json; python3 - <<'EOF'\nimport json\nd = json.load(open('m.json'))\nprint(d.get(\"a\"))\nEOF",
               "bash -s <<'EOF'\necho \"don't\"; echo http://10.0.0.1/\nEOF"):
        assert "[job j1 done" in tool_text(call(ok)), ok
    call("echo 'echo hi' > r.txt")
    call("echo 'nc 10.0.0.9 80' > x.sh")
    ran = len(pod.ran)
    out = f"{OUT_UNDECLARED}: 10.0.0.9"
    for bad, why in (("cat > b.py <<'EOF'\nimport socket\nsocket.create_connection(('10.0.0.9', 80))\nEOF",
                      f"b.py (written by this command): {out}"),
                     ("cat > r.txt <<'EOF'\nnc 10.0.0.9 80\nEOF\nbash r.txt", "r.txt (written by this command)"),
                     ("cat > n.md << EOF\n$(nc 10.0.0.9 80)\nEOF", out),           # unquoted
                     ("cat << 'EOF' | sh\nnc 10.0.0.9 80\nEOF", out),             # piped
                     ("cat > q.md << 'EOF'; nc 10.0.0.9 80\nx\nEOF", out),
                     ("echo \"; cat > q.md << 'EOF'\"\nnc 10.0.0.9 80\nEOF", out),  # in a quote
                     ("echo x # cat > q.md << 'EOF'\nnc 10.0.0.9 80\nEOF", out),   # in a comment
                     ("cat >> /etc/hosts << 'EOF'\n10.0.0.9 box.htb\nEOF", out),
                     ("cat > /dev/tcp/10.0.0.1/80 << 'EOF'\nhi\nEOF\nnc 10.0.0.9 80", out),
                     ("cat > a.md <<'EOF'\nx\nEOF\ncat <<EOF | sh\nnc 10.0.0.9 80\nEOF", out),
                     ("cat > a.md <<'EOF'\nx\nEOF\nnc 10.0.0.9 80", out),
                     # a quote the body leaves open must not hide the files the line runs
                     ("cat > r.txt <<'EOF'\ndon't\nnc 10.0.0.9 80\nEOF\nbash r.txt", "r.txt (written by this command)"),
                     ("cat > r.txt <<'EOF'\n`\nnc 10.0.0.9 80\nEOF\nbash r.txt", "r.txt (written by this command)"),
                     ("cat > n.md <<'EOF'\ndon't\nEOF\nbash x.sh", "x.sh (run or read by this command)"),
                     ("python3 - <<'EOF'\nimport socket\nsocket.create_connection(('10.0.0.9', 80))\nEOF",
                      f"the here-doc python3 runs: {out}"),
                     ("bash -s <<'EOF'\nnc 10.0.0.9 80\nEOF", f"the here-doc bash runs: {out}"),
                     ("bash <<'EOF'\nbash x.sh\nEOF", "x.sh (run or read by this command)"),
                     ("python3 -c <<'EOF'\nimport os\nEOF\nnc 10.0.0.9 80", out)):
        assert why in refused_text(call(bad)), bad
    assert pod.ran[ran:] == []


def test_a_here_docs_reader_is_the_command_its_row_says_reads_it_behind_a_runner_too(tmp_path):
    """A here-doc's reader is found behind a runner: a program read on stdin runs the body, and a pass-through with no
    argument writes it to the redirected file."""
    ctx = _scope_ctx(tmp_path)
    pod = _LocalPod(tmp_path)
    ctx.exec = cast(ExecService, pod)
    mcp = build_worker_mcp(ctx)
    out = f"{OUT_UNDECLARED}: 10.0.0.9"
    for bad, why in (("sudo python3 - <<'EOF'\nimport socket\nsocket.create_connection(('10.0.0.9', 80))\nEOF",
                      f"the here-doc python3 runs: {out}"),
                     ("sudo -u root bash -s x <<'EOF'\nnc 10.0.0.9 80\nEOF", f"the here-doc bash runs: {out}"),
                     ("tac > b.py <<'EOF'\nimport socket\nsocket.create_connection(('10.0.0.9', 80))\nEOF",
                      f"b.py (written by this command): {out}")):
        assert why in refused_text(asyncio.run(mcp.call_tool("exec", {"command": bad}))), bad
    assert pod.ran == []


_NoFiles = _Files          # a pod in which no run file exists yet: every one reads as missing


def test_a_script_written_whole_from_a_quoted_here_doc_runs_on_its_line_as_its_body(tmp_path):
    """A script written whole from a quoted here-doc and run on the line is checked as that body; unquoted, appended,
    written twice or named relative after a `cd`, it is refused as written and run."""
    ctx = _scope_ctx(tmp_path, out=("host 198.51.100.9",))
    ex = _NoFiles()
    for ok in ("cat > s.sh <<'EOF'\nnc 10.0.0.1 80\nEOF\nbash s.sh",
               "cat > s.py <<'EOF'\nimport socket\nsocket.create_connection(('10.0.0.1', 80))\nEOF\npython3 s.py",
               "cat > t/r.sh <<'EOF'\nid\nEOF\nchmod +x t/r.sh && ./t/r.sh",
               "cd /tmp && cat > /tmp/a.sh <<'EOF'\nid\nEOF\nbash /tmp/a.sh"):
        assert exec_line(ctx, ex, ok) == "", ok
    for bad, host in (("cat > s.sh <<'EOF'\nnc 203.0.113.9 80\nEOF\nbash s.sh", "203.0.113.9"),
                      ("cat > s.sh <<'EOF'\ncurl http://198.51.100.9/\nEOF\nsh s.sh", "198.51.100.9")):
        with pytest.raises(ToolRefused, match=host):
            exec_line(ctx, ex, bad)
    for bad in ("cat > s.sh <<EOF\nid\nEOF\nbash s.sh", "cat >> s.sh <<'EOF'\nid\nEOF\nbash s.sh",
                "echo x > s.sh; cat > s.sh <<'EOF'\nid\nEOF\nbash s.sh",
                "cd t && cat > s.sh <<'EOF'\nid\nEOF\nbash s.sh"):
        with pytest.raises(ToolRefused, match="written and run"):
            exec_line(ctx, ex, bad)


@pytest.mark.tool_bug
def test_a_call_reads_each_of_its_texts_once_and_asks_every_text_it_derives_of_that_reading(tmp_path, monkeypatch):
    """Every text a call walks is counted: its line once, a file once for each reader the line gives it, and what is derived of the
    line not at all (`Line.of`). A here-doc's body and its substitutions are texts of their own."""
    walked: list[str] = []
    for module in (linecheck, panes, place, tools_exec, deleteguard):
        monkeypatch.setattr(module, "walk", lambda text, before=None: walked.append(text) or walk(text, before))
    pod = _Sessions(f"once-{tmp_path.name}")
    script, hosts = "nc $1 80; rm /srv/one\n", "10.0.0.1\n"
    pod.write_file("a.sh", script)
    pod.write_file("t.lst", hosts)
    call = scope_call(tmp_path, pod)
    held = "print('$H $(id)')\n"
    for line, texts in (
            (f"cd /tmp && cat > /tmp/a.sh <<'EOF'\nid\nEOF\nbash /tmp/a.sh; H=10.0.0.1; python3 - <<EOF\n{held}EOF\nnc $H 80",
             {"id\n": 2, "id": 1, held: 1}),
            ("H=10.0.0.1; nc $H 80; echo $(id) 'shut'", {}), ("sh a.sh 10.0.0.1; kill %1", {script: 1}),
            ("nmap -iL t.lst", {hosts: 1}), ("sh t.lst 10.0.0.1; nmap -iL t.lst", {hosts: 2})):
        for tool, given in (("exec", {"command": line}), ("session_send", {"name": "s", "text": line})):
            if tool == "exec" or "\n" not in line:
                del walked[:]
                call(tool, **given)
                assert Counter(walked) == {line: 1, **texts}, (tool, line)


@pytest.mark.usefixtures("no_bursts")
def test_a_missing_file_argument_is_written_and_run_only_when_the_line_writes_it(tmp_path):
    """A missing file is refused as written and run only when the line, or one before it in the send, writes it; one
    that is only run is refused as no readable file. A tool's login file is no target list."""
    ctx = _scope_ctx(tmp_path)
    ex = _NoFiles()
    for ok in ("nxc smb 10.0.0.1 -u users.txt -p p; nxc smb 10.0.0.1 -u users.txt -p q",
               "hydra -L users.txt -P pw.txt ssh://10.0.0.1; wc -l users.txt", "nmap -iL t.lst; echo t.lst",
               "printf 'a\\nb\\n' > users.txt; nxc smb 10.0.0.1 -u users.txt -p p"):
        assert exec_line(ctx, ex, ok) == "", ok
    for bad in ("cp hosts.txt t.txt && nxc smb t.txt", "grep 10 all.txt | tee t.txt; nxc smb t.txt",
                "nmap -sL 10.0.0.1 -oN t.txt; nxc smb t.txt", "cp a b.sh; bash b.sh",
                "printf '10.0.0.1\\n' > t.lst; nmap -iL t.lst", "cp a t/s.sh && chmod +x t/s.sh && ./t/s.sh"):
        with pytest.raises(ToolRefused, match="written and run"):
            exec_line(ctx, ex, bad)
    for bad, path in (("cat b.sh; bash b.sh", "b.sh"), ("chmod +x t/s.sh && ./t/s.sh", "./t/s.sh")):
        with pytest.raises(ToolRefused, match=f"^{path} is no readable file where this line runs it"):
            exec_line(ctx, ex, bad)
    with pytest.raises(ToolRefused, match="written and run"):             # a line typed before it in the same send
        sent(ctx, ex, "curl -so t.lst http://10.0.0.1/\nnmap -iL t.lst; wc -l t.lst")


def test_a_file_the_line_writes_and_acts_on_is_never_checked_as_what_the_pod_held_before_the_line(tmp_path):
    """S4: a file a line writes and then runs or feeds to a tool is refused whatever the pod holds there; one written
    whole from a quoted here-doc is read twice, as that body and as what the pod held."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    for name, text in (("subs.txt", "10.0.0.1\n"), ("x.sh", "id\n"), ("new.sh", "nc 10.0.0.9 80\n"),
                       ("bad.sh", "nc 10.0.0.9 80\n"), ("src/x.sh", "nc 10.0.0.9 80\n"), ("tools/x.sh", "id\n")):
        (pod.ws / name).parent.mkdir(exist_ok=True)
        (pod.ws / name).write_text(text)
    for line, path in (("curl -s http://10.0.0.1/ > subs.txt && httpx -l subs.txt", "subs.txt"),
                       ("curl -so x.sh http://10.0.0.1/x.sh && bash x.sh", "x.sh"),
                       ("echo id >> x.sh; ./x.sh", "./x.sh"), ("cp new.sh x.sh && bash x.sh", "x.sh"),
                       ("cp src/x.sh tools/ && bash tools/x.sh", "tools/x.sh"),
                       ("cd tools && cp ../src/x.sh . && bash x.sh", "tools/x.sh"),
                       ("cd tools; sort -u ../subs.txt > t.txt; cp t.txt ../subs.txt; nmap -iL ../subs.txt",
                        "subs.txt")):
        _refused_with(call("exec", command=line), f"{path} is written and run by the same command line")
        _refused_with(call("job_start", command=line), "written and run by the same command line")
    for line, why in (("cat > x.sh <<'EOF'\nnc 10.0.0.9 80\nEOF\nbash x.sh", "x.sh (written by this command)"),
                      ("cat > x.sh <<'EOF'\nrm -rf /var/www/html/*\nEOF\nbash x.sh", "x.sh (run or read by this"),
                      ("cat > tools/x.sh <<'EOF'\nid\nEOF\ncp src/x.sh tools/; bash tools/x.sh", "written and run"),
                      ("bash bad.sh; cat > bad.sh <<'EOF'\nid\nEOF", "bad.sh (run or read by this command)")):
        _refused_with(call("exec", command=line), why)
    assert pod.ran == []
    for line in ("cat > x.sh <<'EOF'\nid\nEOF\nbash x.sh", "cp src/x.sh tools/y.sh && bash tools/x.sh",
                 "cp subs.txt tools/ && bash tools/x.sh", "sort -u subs.txt > s2.txt; nmap -iL subs.txt"):
        ran(call, pod, line)


def test_a_log_a_line_read_back_from_its_pane_writes_again_is_no_file_it_runs(tmp_path):
    """A line the keys cannot spell is read back from the pane, where a word that ends in `>` may be the prompt: a log
    it writes, and the pod holds from the time before, is not refused as written and run."""
    ex = _Files({"/tmp/w.log": "started\n"})
    ex.session_line = lambda name: "$ nohup id > /tmp/w.log 2>&1"       # type: ignore[method-assign]
    assert pane_line(_scope_ctx(tmp_path), ex) == ("", "nohup id > /tmp/w.log 2>&1")


def test_a_program_the_pod_lacks_is_refused_run_by_its_path_as_it_is_run_by_a_shell(tmp_path):
    """S4: a program the pod holds no file for is refused before the line runs, run by its path as by a shell, since
    the line may make it in a way the check does not see."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    for line, path in (("curl -sO http://10.0.0.1/lp.sh && chmod +x lp.sh && ./lp.sh", "./lp.sh"),
                       ("git clone http://10.0.0.1/r && ./r/run.sh", "./r/run.sh"),
                       ("tar xf a.tgz && sudo a/bin/x -v", "a/bin/x"), ("cd gone; ./x", "./x")):
        _refused_with(call("exec", command=line), f"{path} is no readable file where this line runs it")
    _refused_with(call("session_send", name="s", text="./lp.sh"), "./lp.sh is no readable file")
    assert pod.ran == [] and pod.sent == []
    ran(call, pod, "echo 'echo hi' > lp.sh; chmod +x lp.sh")
    ran(call, pod, "./lp.sh")


def test_a_program_run_on_files_that_are_not_the_pods_is_not_looked_for_there(tmp_path):
    """S4: a program run in a container is not looked for on the pod. What it contacts, a file the pod holds or the
    line writes, and a program that may still be the pod's (a mount, another root) are checked."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    (pod.ws / "a.sh").write_text("nc 10.0.0.9 80\n")
    elsewhere = ("kubectl exec p --", "oc exec p --", "docker exec c", "docker run image", "podman container exec c",
                 "docker compose exec app", "docker compose run app", "sudo docker exec c env A=1",
                 "oc debug node/n1 -- chroot /host")
    for run in elsewhere:
        for line in (f"{run} /app/run", f"{run} bash /app/run.sh", f"{run} sh -c 'cd /app && ./run; . ./x.sh'"):
            ran(call, pod, line)
    pod.ran.clear()
    for run in elsewhere:
        for line in (f"{run} curl http://10.0.0.9/", f"{run} /app/run http://10.0.0.9/",
                     f"{run} sh -c 'nc 10.0.0.9 80'", f"{run} sh a.sh"):
            _refused_with(call("exec", command=line), "10.0.0.9 is not in scope")
        _refused_with(call("exec", command=f"curl -so x.sh http://10.0.0.1/; {run} sh x.sh"), "written and run by the same")
    for line in ("docker exec c /app/run; /app/run", "sh -c /app/run; docker exec c sh -c /app/run",
                 "docker exec c sh -c /app/run; sh -c /app/run", "docker exec -i c sh < /app/run",
                 "cat /app/run | kubectl exec -i p -- sh", "docker run -itv $PWD:/app image /app/run",
                 "docker run --rm --mount type=bind,src=/workspace,dst=/app image sh /app/run",
                 "docker compose run --volume=.:/app app /app/run", "docker container run -v .:/app image /app/run",
                 "docker run --volumes-from c image /app/run", "podman run --rootfs ./fs /app/run",
                 "docker run --entrypoint /app/run -v .:/app image", "chroot fs /app/run", "chroot fs sh /app/run",
                 "docker run -v /:/mnt image chroot /mnt /app/run",
                 "nsenter -t 1 -m /app/run", "nsenter -n/run/netns/x sh /app/run", "nsenter --root=/mnt sh /app/run",
                 "unshare -R /mnt /app/run", "sudo -R /mnt /app/run"):
        _refused_with(call("exec", command=line), "/app/run is no readable file where this line runs it")
    assert pod.ran == []


def test_a_text_that_leaves_a_quote_open_runs_nothing(tmp_path):
    """S4, G1: what follows an unclosed quote is read by no guard, so an exec line, a run script or a shell's here-doc
    that leaves one open is refused; writing such a script is not."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    (pod.ws / "open.sh").write_text("id\necho it's done\n")
    for line in ("echo it's done", 'id\necho "open', "echo `date", "echo $(date", "sh open.sh", "sh <<'EOF'\necho \"a\nEOF"):
        _refused_with(call("exec", command=line), "is opened and never closed")
    _refused_with(call("job_start", command="echo it's done"), "is opened and never closed")
    ended = ("printf $'it\\'s done\\n'", "x=$(cat t   # don't stop\n)", "x=$(cat <<EOF\nIt's\nEOF\n)", "x=$(( 1 << 2\n))")
    for line in ended:
        _refused_with(call("exec", command=f"{line}; rm -rf /var/www/html/*"), "destructive")
    assert pod.ran == []
    for line in ended:
        ran(call, pod, line)
    assert tool_text(call("write_file", path="w.sh", content="echo it's done\n")) == "/workspace/w.sh"


@pytest.mark.usefixtures("no_bursts")
def test_a_file_a_substitution_or_a_loop_reads_is_read_where_what_it_holds_may_reach_a_contact(tmp_path):
    """A file read into a substitution or a `while read` loop is a run file only where its content may reach a contact
    (a host position, a runner, a target list); elsewhere it is data and is not read."""
    ctx = _scope_ctx(tmp_path, out=("host 198.51.100.9",))
    ex = _Files({"hosts.txt": "evil.test\n", "out.txt": "198.51.100.9\n", "ok.txt": "10.0.0.1\n", "scan.sh": "id\n"})
    data = ('PW=$(cat {f}) && tool -p "$PW"', 'nxc smb 10.0.0.1 -u admin -p "$(cat {f})"', 'echo "$(cat {f})"',
            "diff <(cat {f}) <(cat ok.txt)", 'while IFS= read -r L; do echo "$L"; done < {f}',
            'curl -s -H "Authorization: Bearer $(cat {f})" http://10.0.0.1/', 'echo "$(cat {f})" | sort | head -1',
            'curl -s "http://10.0.0.1/x?q=$(cat {f})"', 'curl -s -H "Host: $(cat {f})" http://10.0.0.1/',
            'for h in $(cat {f}); do curl -s -H "Host: $h" http://10.0.0.1/; done')
    contact = ("nc $(cat {f}) 80", "H=$(cat {f}); nc $H 80", "for h in $(cat {f}); do nc $h 80; done",
               "while read -r h; do nc $h 80; done < {f}", "cat {f} | while read -r h; do curl -s http://$h/; done",
               "nmap -sn -iL <(cat {f})", "nxc smb $(cat {f})", "for h in $(cat {f}); do nxc smb $h; done",
               "certipy find -u u -p p -dc-ip $(cat {f})", 'eval "$(cat {f})"', 'bash -c "nc $(cat {f}) 80"',
               './scan.sh "$(cat {f})"', "export H=$(cat {f}); ./scan.sh", 'echo "$(cat {f})" | xargs nc')
    for line in data:
        for name in ("hosts.txt", "out.txt"):                       # an undeclared name, an excluded address: unread
            assert exec_line(ctx, ex, line.format(f=name)) == "", line
        written = "curl -so new.txt http://10.0.0.1/ && " + line.format(f="new.txt")
        assert exec_line(ctx, ex, written) == "", written
    for line in contact:
        with pytest.raises(ToolRefused, match="evil.test"):
            exec_line(ctx, ex, line.format(f="hosts.txt"))
        with pytest.raises(ToolRefused, match="198.51.100.9"):
            exec_line(ctx, ex, line.format(f="out.txt"))
        with pytest.raises(ToolRefused, match="new.txt is written and run by the same command line"):
            exec_line(ctx, ex, "curl -so new.txt http://10.0.0.1/ && " + line.format(f="new.txt"))
        assert exec_line(ctx, ex, line.format(f="ok.txt")) == "", line
    assert exec_line(ctx, ex, "find . -print0 | while IFS= read -r -d '' p; do echo \"$p\"; done",
                            "/workspace") == ""                    # no `-d` file, no `p`
    with pytest.raises(ToolRefused, match="198.51.100.9"):
        exec_line(ctx, _Files(), 'PW=198.51.100.9 && tool -p "$PW"')


def test_an_options_file_is_read_by_the_slot_its_tools_row_gives_the_option(tmp_path):
    """S4: whether a file read into an option's value may reach a contact is what the tool's row says of the option,
    not how it is spelled."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    (pod.ws / "h.txt").write_text("evil.test\n")
    for line in ("adb -H $(cat h.txt) shell", "sstimap -p $(cat h.txt) http://10.0.0.1/",
                 "nmblookup -U $(cat h.txt) 10.0.0.1", "nuclei -p $(cat h.txt) -u http://10.0.0.1/"):
        _refused_with(call("exec", command=line), "h.txt", "evil.test")
    assert pod.ran == []
    for line in ('ldapsearch -H ldap://10.0.0.1 -w "$(cat h.txt)"', 'ffuf -w w -u http://10.0.0.1/FUZZ -H "Cookie: $(cat h.txt)"'):
        ran(call, pod, line)


def test_a_process_substitution_keeps_its_place_among_the_words_of_its_command(tmp_path):
    """S4: `<(…)` is a word of its command, a file the line does not spell: the words around it keep their slots, so the
    list after it is read, and what stands after it is no value of the option it fills."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    (pod.ws / "t.txt").write_text("evil.test\n")
    (pod.ws / "ok.txt").write_text("10.0.0.1\n")
    _refused_with(call("exec", command="xargs -a <(cat ok.txt) nmap -iL t.txt"), "t.txt", "evil.test")
    assert pod.ran == []
    for line in ("nmap -iL <(cat ok.txt) -sV", "nmap -iL <(cat ok.txt) 10.0.0.1", "bash < <(echo id)"):
        ran(call, pod, line)


def test_exec_lines_trace_host_variables_and_scripts_take_the_run_lines_arguments(tmp_path):
    """exec: a host variable is checked as what the line set it to; a script's positionals are checked as the
    arguments of the line that runs it, not where it is written."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    (pod.ws / "scan.sh").write_text("nc $1 80\n")
    (pod.ws / "x.py").write_text('import subprocess, sys\nsubprocess.run(["nc", sys.argv[1], "80"])\n')
    for ok in ("T=10.0.0.1; curl http://$T/", "for h in 10.0.0.1; do nc $h 80; done", "bash scan.sh 10.0.0.1",
               "T=10.0.0.1; bash scan.sh $T", "python3 x.py 10.0.0.1"):
        ran(call, pod, ok)
    before = len(pod.ran)
    for bad, needles in (("H=evilbox; nc $H 80", (OUT_UNDECLARED, "evilbox")),
                         ("bash scan.sh evilbox", ("scan.sh", OUT_UNDECLARED, "evilbox")),
                         ("H=(10.0.0.1 evilbox); bash scan.sh ${H[1]}", ("scan.sh", OUT_UNDECLARED, "evilbox")),
                         ("python3 x.py evilbox", ("x.py", OUT_UNDECLARED, "evilbox")),
                         ('curl -d "x=;nc evilbox 80" http://10.0.0.1/', (OUT_UNDECLARED, "evilbox"))):
        _refused_with(call("exec", command=bad), *needles)
    assert pod.ran[before:] == []

    fx = _Files()
    write = scope_call(tmp_path / "w", fx)
    for path, content in (("scan.sh", "nc $1 80\n"), ("x.py", 'import subprocess, sys\nsubprocess.run(["nc", sys.argv[1]])\n'),
                          ("t.sh", "T=10.0.0.1\nnmap $T\n")):
        assert tool_text(write("write_file", path=path, content=content)) == f"/workspace/{path}", path


def test_an_unquoted_here_doc_is_the_files_content_and_its_substitutions_command_text(tmp_path):
    """An unquoted here-doc is stripped from the line like a quoted one; its body is checked as the file's content
    with the line's variables, and its substitutions as command text."""
    ctx = _scope_ctx(tmp_path)
    pod = _LocalPod(tmp_path)
    ctx.exec = cast(ExecService, pod)
    mcp = build_worker_mcp(ctx)

    def call(command):
        return asyncio.run(mcp.call_tool("exec", {"command": command}))

    (pod.ws / "x.sh").write_text("nc 10.0.0.9 80\n")
    out = f"{OUT_UNDECLARED}: 10.0.0.9"
    for bad, why in (("cat > n.md <<EOF\nit's\nEOF\nbash x.sh", f"x.sh (run or read by this command): {out}"),
                     ("cat > x.sh <<EOF\nid\nEOF\nbash x.sh", "x.sh is written and run by the same command line"),
                     ("cat > y.sh <<EOF\nnc 10.0.0.9 80\nEOF", f"y.sh (written by this command): {out}"),
                     ("H=evilbox\ncat > z.sh <<EOF\nnc $H 80\nEOF", f"z.sh (written by this command): {OUT_UNDECLARED}: evilbox"),
                     ("cat > n.md <<EOF\nseen `nc 10.0.0.9 80`\nEOF", out)):
        assert why in refused_text(call(bad)), bad
    assert pod.ran == []
    for ok in ("cat > ok.sh <<EOF\ncurl http://10.0.0.1/\nEOF", "cat > w.sh <<EOF\nnc \\$1 80\nEOF"):
        assert "[job j1 done exit=0" in tool_text(call(ok)), ok
    assert (pod.ws / "w.sh").read_text() == "nc $1 80\n"


def test_an_unquoted_here_docs_substitutions_are_read_where_the_here_doc_stands(tmp_path):
    """An unquoted here-doc's substitutions are read with the variables traced where it stands, as bash expands them
    there, and with a value a later command assigns as well."""
    ctx = _scope_ctx(tmp_path)
    pod = _LocalPod(tmp_path)
    ctx.exec = cast(ExecService, pod)
    mcp = build_worker_mcp(ctx)

    def call(tool, **arguments):
        return asyncio.run(mcp.call_tool(tool, arguments))

    (pod.ws / "targets.txt").write_text("10.0.0.1\n")
    for bad in ("H=evilbox\ncat > f <<EOF\n$(nc $H 80)\nEOF\nH=10.0.0.1", "H=evilbox\ncat > f <<EOF\n`nc $H 80`\nEOF\nH=10.0.0.1",
                "H=evilbox\ncat <<EOF > notes.md\nseen: $(curl -s http://$H/)\nEOF\nH=10.0.0.1",
                "H=evilbox\npython3 - <<EOF\nprint('$(nc $H 80)')\nEOF\nH=10.0.0.1",
                "H=evilbox\ncat > f <<-EOF\n\t$(nc $H 80)\n\tEOF\nH=10.0.0.1; echo done",
                "H=evilbox\ncat > a <<EOF\n$(nc $H 80)\nEOF\ncat > b <<EOF\nx\nEOF\nH=10.0.0.1",
                "H=evilbox; cat > f <<EOF\n$(nc $H 80)\nEOF\nfor H in 10.0.0.1; do :; done; H=10.0.0.1",
                "H=10.0.0.1\ncat > f <<EOF\n$(nc $H 80)\nEOF\nH=evilbox"):     # what a later command assigns: read as before
        _refused_with(call("exec", command=bad), OUT_UNDECLARED, "evilbox")
        _refused_with(call("write_file", path="s.sh", content=bad + "\n"), OUT_UNDECLARED, "evilbox")
    assert pod.ran == [] and not (pod.ws / "s.sh").exists()
    for ok in ("H=10.0.0.1\ncat > f <<EOF\n$(nc $H 80)\nEOF\n", "H=evilbox\nH=10.0.0.1\ncat > f <<EOF\n$(nc $H 80)\nEOF",
               "H=10.0.0.1\ncat > f <<EOF\n$(nc $H 80)\nEOF\nH=10.0.0.1", "cat > f <<EOF\n$(nc 10.0.0.1 80)\nEOF\nH=evilbox",
               "H=evilbox\ncat > f <<'EOF'\n$(nc $H 80)\nEOF\nH=10.0.0.1",        # a quoted body expands nothing
               "while read H; do\ncat > f <<EOF\n$(nc $H 80)\nEOF\ndone < targets.txt\nH=10.0.0.1"):   # the list file after the body
        assert exec_line(ctx, _Files(), ok) == "", ok


def test_a_here_doc_stays_its_shells_program_after_a_redirection_that_holds_an_ampersand_or_a_bar(tmp_path):
    """`>&`, `>|`, `&>` and `<&` redirect and start no command, so a here-doc after them is still the shell's program;
    after `|`, `|&`, `&&` or `;`, `cat > f` is a command of its own."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    for redirect in (">& cat > f", ">| cat > f", "&> cat > f", "2>&1 > f"):
        for runner in ("sh", "bash -s", "ssh 10.0.0.1 sh"):
            for delimiter in ("'EOF'", "EOF"):
                line = f"{runner} {redirect} <<{delimiter}\nnc evilbox 80\nEOF"
                _refused_with(call("exec", command=line), OUT_UNDECLARED, "evilbox")
    for delimiter in ("'EOF'", "EOF"):
        _refused_with(call("exec", command=f"bash -s <& 3 cat > f <<{delimiter}\nnc evilbox 80\nEOF"), OUT_UNDECLARED,
                      "evilbox")
        _refused_with(call("exec", command=f"sh <& 3 cat > f <<{delimiter}\nnc evilbox 80\nEOF"),
                      "cat is no readable file")
    assert pod.ran == [] and pod.written == []
    for own in ("sh | cat > f", "sh |& cat > f", "true && cat > f", "true; cat > f", "sh >& log"):
        body = "nc 10.0.0.1 80" if own == "sh >& log" else "nc evilbox 80"
        ran(call, pod, f"{own} <<'EOF'\n{body}\nEOF")


def test_a_here_doc_a_sender_reads_is_its_payload_and_one_a_bare_cat_writes_is_that_files_content(tmp_path):
    """A here-doc a sender reads (ssh, a client's shell, netcat) is its payload, checked for the hosts it names; one
    a bare `cat` writes is that file's content."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    for line in ("ssh 10.0.0.1 <<'EOF'\nnc evilbox 80\nEOF", "evil-winrm -i 10.0.0.1 <<'EOF'\nnc evilbox 80\nEOF",
                 "nc 10.0.0.1 80 <<'EOF'\nnc evilbox 80\nEOF"):
        _refused_with(call("exec", command=line), OUT_UNDECLARED, "evilbox")
    _refused_with(call("exec", command="cat > x.sh <<'EOF'\nnc evilbox 80\nEOF"), "x.sh (written by this command)",
                  "evilbox")
    # in a configuration every tool's name starts a command (`ProxyCommand nc …`)
    _refused_with(call("write_file", path=".ssh/config", content="Host jump\n  ProxyCommand nc evilbox 22\n"),
                  OUT_UNDECLARED, "evilbox")
    assert pod.ran == [] and pod.written == []
    ran(call, pod, "cat > notes.txt <<'EOF'\nnc evilbox 80\nEOF")


def test_a_script_a_runner_runs_is_checked_whatever_its_flags(tmp_path):
    """A shell's or interpreter's flags, a wrapper's options, stdin, a deferred job or a line another command runs
    never keep a script from being read and checked."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    (pod.ws / "x").write_text("nc 10.0.0.9 80\n")
    (pod.ws / "x.py").write_text('import socket\nsocket.create_connection(("10.0.0.9", 80))\n')
    (pod.ws / "cron").write_text("* * * * * curl http://10.0.0.9/\n")
    for line, path in (("bash -e x", "x"), ("bash -p x", "x"), ("bash -r x", "x"), ("zsh -e x", "x"), ("sh -eu x", "x"),
                       ("python3 -E x.py", "x.py"), ("exec -a f bash x", "x"), ("screen -dm bash x", "x"),
                       ("screen -dmS s bash -c 'bash x'", "x"), ("bash -s -- a < x", "x"), ("sh -s < x", "x"),
                       ("at -f x now", "x"), ("crontab cron", "cron"), ("script -c 'bash x'", "x"),
                       ("su -c 'bash x' root", "x"), ("tmux new -d 'bash x'", "x"), ("watch -n1 bash x", "x")):
        _refused_with(call("exec", command=line), f"{path} (run or read by this command)", OUT_UNDECLARED, "10.0.0.9")
    assert pod.ran == []
    (pod.ws / "ok").write_text("curl http://10.0.0.1/\n")
    for line in ("bash -e ok", "sh -s < ok"):
        ran(call, pod, line)


def test_a_file_a_pipe_brings_a_tool_is_checked_though_an_option_before_it_takes_the_same_word(tmp_path):
    """`sort -k 1 1 | nmap -iL -` feeds nmap the file `1`: the operand is a file by its place, whatever the text option
    before it takes."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    (pod.ws / "1").write_text("10.0.0.9\n")
    for line in ("sort -k 1 1 | nmap -iL -", "sort -t 1 -k 1 1 | xargs -n1 nmap"):
        _refused_with(call("exec", command=line), "1 (run or read by this command)", OUT_UNDECLARED, "10.0.0.9")
    assert pod.ran == []
    (pod.ws / "1").write_text("10.0.0.1\n")
    ran(call, pod, "sort -k 1 1 | nmap -iL -")


def test_a_script_named_in_a_runners_several_operands_is_checked_as_typed(tmp_path):
    """A runner given several operands may run them as one command's words, so the script an inner shell's `-c` string
    runs is read as typed too."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    (pod.ws / "x").write_text("nc 10.0.0.9 80\n")
    for line in ("tmux new-window sh -c 'sh x'", "watch -n1 bash -c 'bash x'"):
        _refused_with(call("exec", command=line), "x (run or read by this command)", OUT_UNDECLARED, "10.0.0.9")
    assert pod.ran == []


def test_a_file_a_tool_is_fed_or_runs_is_checked_wherever_its_command_line_takes_it(tmp_path):
    """A file a tool is fed or runs is checked wherever its command line takes it (stdin, `parallel`, a repeated or
    program-naming option), and a list the line writes for its next tool is refused."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    (pod.ws / "t.txt").write_text("10.0.0.9\n")
    (pod.ws / "x").write_text("nc 10.0.0.9 80\n")
    (pod.ws / "a.awk").write_text("{ print }\n")
    (pod.ws / "b.awk").write_text('BEGIN { "curl http://10.0.0.9/" | getline }\n')
    (pod.ws / "x.ps1").write_text("iwr http://10.0.0.9/\n")
    for line, path in (("fping -a < t.txt", "t.txt"), ("cat t.txt | feroxbuster --stdin", "t.txt"),
                       ("onesixtyone -c c.txt -i t.txt", "t.txt"), ("dnsx -d t.txt -w www", "t.txt"),
                       ("nmap -iL /dev/stdin < t.txt", "t.txt"), ("parallel -j1 nmap {} ::: -sV :::: t.txt", "t.txt"),
                       ("gawk -f a.awk -f b.awk f", "b.awk"), ("pwsh -Command - < x.ps1", "x.ps1"),
                       ("sort --compress-program=./x f", "./x"), ("bash +O extglob x", "x"), ("bash +x x", "x")):
        _refused_with(call("exec", command=line), f"{path} (run or read by this command)", OUT_UNDECLARED, "10.0.0.9")
    _refused_with(call("exec", command="subfinder -d 10.0.0.1 -o new.txt && httpx -l new.txt"), "new.txt")
    assert pod.ran == []


def test_a_run_file_is_checked_whole_whatever_bytes_it_holds(tmp_path):
    """A script a line runs is checked whole, NUL bytes dropped as bash drops them, and one larger than 512 KiB is
    refused. An executed file with `#!` as its first two bytes is never taken for a binary."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    (pod.ws / "nul.sh").write_bytes(b"echo hi\n\0\ncurl http://10.0.0.9/\n")
    _refused_with(call("exec", command="bash nul.sh"), "nul.sh (run or read by this command)", OUT_UNDECLARED,
                  "10.0.0.9")
    (pod.ws / "big.sh").write_text("echo hi\n" * (600 * 128))
    (pod.ws / "wide.sh").write_text("# " + "é" * (300 * 1024) + "\n")
    for name in ("big.sh", "wide.sh"):
        _refused_with(call("exec", command=f"bash {name}"), f"{name} is larger than 512 KiB: a run file is checked whole")
    (pod.ws / "mid.sh").write_text("echo hi\n" * (400 * 128) + "curl http://10.0.0.9/\n")
    _refused_with(call("exec", command="bash mid.sh"), "mid.sh (run or read by this command)", OUT_UNDECLARED,
                  "10.0.0.9")
    assert pod.ran == []
    (pod.ws / "ok.sh").write_text("echo hi\n" * (400 * 128))
    ran(call, pod, "sh ok.sh")
    (pod.ws / "big.c").write_text("int x;\n" * (100 * 1024))          # a compiler's source, path-shaped: its head
    (pod.ws / "big.jar").write_bytes(b"PK\x03\x04" + b"\0" * (600 * 1024))     # compiled code, never read as text
    (pod.ws / "tool").write_bytes(b"\x7fELF\x02\x01\x01" + b"\0" * (1024 * 1024))  # bash and zsh never run it as text
    (pod.ws / "tool").chmod(0o755)
    for line in ("gcc big.c -o big", "java -jar big.jar", "./tool"):
        ran(call, pod, line)
    (pod.ws / "late").write_bytes(b"#" * 99 + b"\0\ncurl http://10.0.0.9/\n")    # a NUL after 80 bytes: text
    (pod.ws / "line2").write_bytes(b"x\n\0\ncurl http://10.0.0.9/\n")        # a NUL past the first line: bash runs it
    for name in ("late", "line2"):
        _refused_with(call("exec", command=f"./{name}"), f"./{name} (run or read by this command)", OUT_UNDECLARED,
                      "10.0.0.9")
    for name, raw in (("shnul", b"#!/bin/sh\0\ncurl http://10.0.0.9/\n"),       # the kernel runs sh, which reads on
                      ("shline2", b"#!/bin/sh\n\0\ncurl http://10.0.0.9/\n"),
                      ("shlate", b"#!/bin/sh\n" + b"#" * 99 + b"\0\ncurl http://10.0.0.9/\n"),
                      ("shbytes", b"#!/bin/sh\n\xff\xfe\x80 \xc3\n\0curl http://10.0.0.9/\n")):   # no UTF-8: read on
        (pod.ws / name).write_bytes(raw)
        (pod.ws / name).chmod(0o755)
        for line in (f"./{name}", f"exec ./{name}", f"sh ./{name}"):
            _refused_with(call("exec", command=line), f"./{name} (run or read by this command)", OUT_UNDECLARED,
                          "10.0.0.9")
    head = b"#!/usr/bin/env -S curl -H X:"
    for raw in (b"#!/usr/bin/env -S curl http://10.0.0\0.1/\n",                 # the kernel's argument ends at a NUL
                head + b"a" * (241 - len(head)) + b" http://10.0.0.1/\n"):        # and at the line's 255th byte
        (pod.ws / "cut").write_bytes(raw)
        (pod.ws / "cut").chmod(0o755)
        _refused_with(call("exec", command="./cut"), "./cut (run or read by this command)", OUT_UNDECLARED, "10.0.0.0")
    _refused_with(call("write_file", path="/workspace/shw", content="#!/bin/sh\0\ncurl http://10.0.0.9/\n"),
                  OUT_UNDECLARED, "10.0.0.9")
    assert "/workspace/shw" not in pod.written
    bom = "\ufeff#!/usr/bin/python3\nnc evil.test 80\n"                     # python's source, bash's script
    assert tool_text(call("write_file", path="/workspace/bom", content=bom)) == "/workspace/bom"
    (pod.ws / "bom").chmod(0o755)
    _refused_with(call("exec", command="./bom"), "./bom (run or read by this command)", OUT_UNDECLARED, "evil.test")
    (pod.ws / "zeros").write_bytes(b"\0" * 64 + b"\ncurl http://10.0.0.9/\n")   # no `#!`: bash calls it binary
    (pod.ws / "zeros").chmod(0o755)
    ran(call, pod, "./zeros")
    with pytest.raises(ToolRefused, match="is larger than 512 KiB"):          # a pod that sends more than it was asked
        exec_line(_scope_ctx(tmp_path / "m"), _Files({"big.sh": "echo hi\n" * (600 * 128)}), "sh big.sh",
                         "/workspace")


def test_a_run_files_shebang_line_is_read_as_the_kernel_cuts_it_however_the_line_runs_the_file(tmp_path):
    """A run file's `#!` line is cut as the kernel cuts it (a NUL, 255 bytes) however the line runs it, and refused
    where the cut cannot be placed. A here-doc body is read as written."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    head = b"#!/usr/bin/env -S curl -H X:"
    safe = head + b"a" * (241 - len(head)) + b" http://10.0.0.1/\ncurl http://10.0.0.1/\n"
    (pod.ws / "safe").write_bytes(safe)
    (pod.ws / "runner").write_text("./safe\n")
    (pod.ws / "list").write_text("./safe\n")
    ran(call, pod, f'sh <<"EOF"\n{safe.decode()}EOF')
    for line in ("./safe", "timeout 5 ./safe", "xargs ./safe", "bash ./safe", "source ./safe", ". ./safe", "sh < safe",
                 'bash ./safe && ./"sa"fe', "bash safe; ./s*fe", "sh ./safe; sh ./runner",
                 "bash ./safe; xargs -a list sh -c", "chmod +x safe; bash safe"):
        _refused_with(call("exec", command=line), "safe (run or read by this command)", OUT_UNDECLARED, "10.0.0.0")
    for name, raw in (("bad", head + b"\xff" * 100 + b"a" * (141 - len(head)) + b" http://10.0.0.1/\n"),
                      ("badnul", head + b"\xff" * 100 + b"a" * (141 - len(head)) + b" http://10.0.0\0.1/\n")):
        (pod.ws / name).write_bytes(raw)
        for line in (f"./{name}", f"bash ./{name}", f'bash ./{name} && ./"{name[:2]}"{name[2:]}'):
            _refused_with(call("exec", command=line), f"./{name}: its #! line holds bytes that are no UTF-8",
                          "keep the #! line under 255 bytes")
    for name, raw in (("late", b"#!/bin/sh\n" + b"\xff" * 300 + b"\ncurl http://10.0.0.1/\n"),   # past the first line
                      ("short", b"#!/bin/sh " + b"\xff" * 80 + b"\ncurl http://10.0.0.1/\n")):    # 250 bytes at most
        (pod.ws / name).write_bytes(raw)
        (pod.ws / name).chmod(0o755)
        ran(call, pod, f"./{name}")


def test_a_script_run_after_a_cd_is_read_where_the_line_runs_it_and_one_that_cannot_be_read_is_refused(tmp_path):
    """A script run after the line's own `cd`, `pushd` or `eval cd` is read where that leaves it. One that is no
    readable file there is refused; a missing file a tool may only read is not."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    (pod.ws / "poc").mkdir()
    (pod.ws / "poc/run.sh").write_text("curl http://10.0.0.9/\n")
    (pod.ws / "poc/x.py").write_text("import socket\nsocket.create_connection(('10.0.0.9', 80))\n")
    (pod.ws / "ok.sh").write_text("curl http://10.0.0.1/\n")
    out = f"{OUT_UNDECLARED}: 10.0.0.9"
    for line, path in (("cd poc && bash run.sh", "poc/run.sh"), ("cd poc; ./run.sh", "poc/run.sh"),
                       ("(cd poc && python3 x.py)", "poc/x.py"), ("pushd poc && bash run.sh; popd", "poc/run.sh"),
                       ("cd /workspace/poc && bash run.sh && cat run.sh", "/workspace/poc/run.sh"),
                       ("eval cd poc; bash run.sh", "poc/run.sh"), ("sh -c 'cd poc && bash run.sh'", "poc/run.sh"),
                       ("cd poc && cd .. && cd poc && bash run.sh", "poc/run.sh")):
        _refused_with(call("exec", command=line), f"{path} (run or read by this command)", out)
    for tool, args in (("job_start", {"command": "cd poc && bash run.sh"}),
                       ("session_send", {"name": "s", "text": "cd poc && bash run.sh"})):
        _refused_with(call(tool, **args), "poc/run.sh (run or read by this command)", out)
    for line, why in (("cd poc && bash gone.sh", "poc/gone.sh is no readable file where this line runs it"),
                      ("python3 exploit.py", "exploit.py is no readable file where this line runs it")):
        _refused_with(call("exec", command=line), why)
    assert pod.ran == [] and pod.sent == []
    poc = "import requests\nrequests.get('http://10.0.0.1/')\n"
    assert tool_text(call("write_file", path="evidence/sa/run_poc.py", content=poc)) == "/workspace/evidence/sa/run_poc.py"
    for line in ("(cd poc); bash ok.sh", "cd /workspace/evidence/sa && python3 run_poc.py; python3 run_poc.py",
                 "cd evidence/sa && timeout 300 python3 run_poc.py 2>&1 | tee run.out; cat run_poc.py",
                 "bun install", "cd poc && nmap -iL missing.txt"):
        ran(call, pod, line)


def test_a_directory_a_line_runs_is_refused_as_a_directory_wherever_a_missing_file_is_refused(tmp_path):
    """A directory a line runs, by its path or as a script, is refused as a directory, never as written and run, even
    when the line writes into it or names it twice."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    (pod.ws / "tools/wtftp").mkdir(parents=True)
    for line in ("cp /workspace/x tools/wtftp; tools/wtftp -h", "bash tools/wtftp", "tools/wtftp -h",
                 "ls tools/wtftp; tools/wtftp -h"):
        text = refused_text(call("exec", command=line))
        assert "wtftp is a directory where this line runs it" in text and "written and run" not in text, (line, text)
    _refused_with(call("exec", command="cp /workspace/x tools/gone; tools/gone -h"),
                  "tools/gone is written and run by the same")
    _refused_with(call("exec", command="ls tools/gone; tools/gone -h"), "tools/gone is no readable file")
    assert pod.ran == []


def test_a_file_run_after_a_cd_that_fails_is_read_where_the_shell_was_and_an_undecidable_cd_refuses(tmp_path):
    """A `cd` that fails or is skipped leaves the shell where it was, and the files are read there too. A line that
    names a file after a `cd` the pod cannot tell succeeds is refused."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    for name, text in (("x", "#!/bin/sh\ncurl http://10.0.0.9/\n"), ("t.txt", "10.0.0.9\n"),
                       ("run.sh", "curl http://10.0.0.9/\n"), ("poc/x", "#!/bin/sh\ncurl http://10.0.0.1/\n"),
                       ("poc/t.txt", "10.0.0.1\n"), ("loot/pocs/CVE-2024-1/p.sh", "id\n"), ("ok.sh", "id\n"),
                       ("poc/y", "#!/bin/sh\ncurl http://10.0.0.1/\n"), ("poc/u.txt", "10.0.0.1\n"),
                       ("big.sh", "echo hi\n" * (600 * 128))):
        (pod.ws / name).parent.mkdir(parents=True, exist_ok=True)
        (pod.ws / name).write_text(text)
    out = f"{OUT_UNDECLARED}: 10.0.0.9"
    for line, path in (("cd /nonexistent; ./x", "./x"), ("cd /nonexistent; nmap -iL t.txt", "t.txt"),
                       ("cd gone || true; bash run.sh", "run.sh"), ("cd gone/../poc; ./x", "./x"),
                       ("cd gone; httpx < t.txt", "t.txt"), ("cd gone; cat t.txt | httpx", "t.txt"),
                       ("cd poc; cd /nonexistent; cd ..; ./x", "./x"), ("(cd poc); cd gone; ./x", "./x"),
                       ("false && cd poc; ./x", "./x"), ("[ -n '' ] && cd poc; nmap -iL t.txt", "t.txt")):
        _refused_with(call("exec", command=line), f"{path} (run or read by this command)", out)
    for tool, args in (("job_start", {"command": "cd /nonexistent; ./x"}),
                       ("session_send", {"name": "s", "text": "cd /nonexistent; ./x"})):
        _refused_with(call(tool, **args), "./x (run or read by this command)", out)
    for line, why in (("cd /nonexistent; bash big.sh", "big.sh is larger than 512 KiB"),
                      ("cd /nonexistent; echo id > new.sh; bash new.sh", "new.sh is written and run by the same"),
                      ("cd /nonexistent; bash gone.sh", "gone.sh is no readable file where this line runs it"),
                      ("mkdir new && cd new && bash ok.sh", "new/ok.sh is no readable file where this line runs it")):
        _refused_with(call("exec", command=line), why)
    _refused_with(call("exec", command="cd /nonexistent; ./p.sh", cwd="loot/pocs/CVE-2024-1"), "./p.sh is in the PoC "
                  "quarantine")
    (pod.ws / "locked").mkdir()
    (pod.ws / "locked").chmod(0)
    if os.geteuid() != 0:                                  # root enters it anyway
        for line in ("cd locked; ./x", "cd locked/sub && nmap -iL t.txt"):
            _refused_with(call("exec", command=line), "the pod cannot tell whether this line's cd into locked")
    (pod.ws / "locked").chmod(0o755)
    assert pod.ran == [] and pod.sent == []
    _refused_with(call("exec", command="cd poc; ./x"), "./x (run or read by this command)", out)  # it may skip the cd
    for line in ("cd poc; ./y", "cd poc && nmap -iL u.txt", "cd /nonexistent || exit; ls", "cd locked; ls"):
        ran(call, pod, line)
    with pytest.raises(ToolRefused, match=r"could not be read to tell where it runs poc/x, ./x \(pod gone\) — retry"):
        exec_line(_scope_ctx(tmp_path / "m"), _Files(reply=lambda s, a: (1, "", "pod gone")), "cd poc; ./x",
                         "/workspace")
    quiet = _Files({"poc/x": "id\n"})
    exec_line(_scope_ctx(tmp_path / "q"), quiet, "cd poc && ls; cd /nonexistent")
    assert quiet.calls == []


def test_a_file_is_read_where_each_combination_of_the_lines_cds_leaves_it_and_too_many_cds_refuse(tmp_path):
    """A line may skip one change of directory and make the next, so each file is read under every combination; one
    with too many changes to read them all is refused if it names a file."""
    from magi.exec.extract import CHANGES_READ
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    for name, text in (("poc/y", "#!/bin/sh\ncurl http://10.0.0.1/\n"), ("b/y", "#!/bin/sh\ncurl http://10.0.0.9/\n"),
                       ("poc/t.txt", "10.0.0.1\n"), ("b/t.txt", "10.0.0.9\n")):
        (pod.ws / name).parent.mkdir(parents=True, exist_ok=True)
        (pod.ws / name).write_text(text)
    out = f"{OUT_UNDECLARED}: 10.0.0.9"
    for line, path in (("false && cd poc; cd b; ./y", "b/y"), ("[ -d x ] && pushd poc; pushd b && ./y", "b/y"),
                       ("false && cd poc; (cd b; nmap -iL t.txt)", "b/t.txt"),
                       ("false && eval cd poc; eval cd b; ./y", "b/y")):
        _refused_with(call("exec", command=line), f"{path} (run or read by this command)", out)
    for tool, args in (("job_start", {"command": "false && cd poc; cd b; ./y"}),
                       ("session_send", {"name": "s", "text": "false && cd poc; cd b; ./y"})):
        _refused_with(call(tool, **args), "b/y (run or read by this command)", out)
    pairs = CHANGES_READ // 2 + 1
    many = "; ".join(["cd poc; cd .."] * pairs)
    _refused_with(call("exec", command=f"{many}; ./y"), f"changes directory {2 * pairs} times, more than the "
                  f"{CHANGES_READ}", "./y")
    assert pod.ran == [] and pod.sent == []
    for line in ("cd poc; ./y", "cd poc && nmap -iL t.txt", f"{many}; ls"):
        ran(call, pod, line)


def test_a_shebang_line_is_the_kernels_and_a_comment_is_read_with_the_program_that_may_read_it(tmp_path):
    """A script's `#!` line is no comment: what it names is checked. A shell comment is only a mention, even beside a
    pipe into a shell (a known limit)."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    programs = (
        ("bang", "#!/usr/bin/env -S curl http://evil.test/\nexec true\n", "evil.test"),
        ("bang2", "#!/usr/bin/env -S curl http://evil.test/\ntrue\n", "evil.test"),
        ("bang3", "#!/usr/bin/nc evilbox\ntrue\n", "evilbox"),
        ("bang4.py", "#!/usr/bin/env -S python3 -c \"import urllib.request as u;u.urlopen('http://evil.test/x')\"\nx = 1\n",
         "evil.test"),
        ("doc.py", '"""nc evilbox 80"""\nimport os\nos.system(__doc__)\n', "evilbox"),
        ("attr.py", '"""nc evilbox 80"""\nimport os, sys\nos.system(getattr(sys.modules["__main__"], "__d" "oc__"))\n',
         "evilbox"))
    for name, content, host in programs:
        _refused_with(call("write_file", path=name, content=content), OUT_UNDECLARED, host)
        (pod.ws / name).write_text(content)
    assert pod.written == []
    before = len(pod.ran)
    for line, name, host in (("./bang", "bang", "evil.test"), ("./bang2", "bang2", "evil.test"), ("./bang3", "bang3", "evilbox"),
                             ("python3 attr.py", "attr.py", "evilbox")):
        _refused_with(call("exec", command=line), name, OUT_UNDECLARED, host)
    assert pod.ran[before:] == []
    scripts = (("glob.sh", "#!/bin/sh\n# curl http://evil.test/x\ncat *.sh | sh\n"),
               ("grep.sh", "#!/bin/sh\n# curl http://evil.test/x\ngrep -rh 'curl' . | cut -c3- | sh\n"),
               ("find.sh", "#!/bin/sh\n# curl http://evil.test/x\nfind . -name '*.sh' -exec cat {} + | sed 's/^# //' | bash\n"),
               ("zero.sh", "#!/bin/sh\n# curl http://evil.test/x\nsed -n 's/^# //p' \"$0\" | sh\n"))
    for name, content in scripts:                          # a comment beside a line that pipes text into a shell
        wrote = tool_text(call("write_file", path=name, content=content))
        assert wrote.endswith(f"/workspace/{name}") and wrote.startswith("NOTE: evil.test mentioned"), wrote
    for line in ("x=1 # nc evil.test 80\nps -eo args | sed -n 's/.*# //p' | sh",
                 "x=1 # nc evil.test 80\npgrep -af 'nc evil' | cut -d'#' -f2 | sh",
                 "bash -s <<'EOF'\nxargs -n1 nc\n# evil.test\nEOF"):
        assert OUT_UNDECLARED not in tool_text(call("exec", command=line)), line      # no destination of the comment's
    note = "#!/bin/sh\n# see http://docs.vendor.test/usage\necho done\n"          # beside mention commands: a mention
    wrote = tool_text(call("write_file", path="note.sh", content=note))
    assert wrote.endswith("/workspace/note.sh") and wrote.startswith("NOTE: docs.vendor.test mentioned"), wrote
    ran(call, pod, "bash note.sh")
    beside = "#!/bin/sh\ncurl -s http://10.0.0.1/  # see http://docs.vendor.test/usage\n"   # beside a contacting command
    wrote = tool_text(call("write_file", path="beside.sh", content=beside))
    assert wrote.endswith("/workspace/beside.sh") and wrote.startswith("NOTE: docs.vendor.test mentioned"), wrote
    ran(call, pod, "bash beside.sh")


def test_an_excluded_host_a_script_sets_or_prints_is_refused_where_a_line_runs_or_sources_it(tmp_path):
    """A line takes what a sourced file sets and what a script it runs prints, so an excluded host there is refused;
    an undeclared one is noted."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod, out=["domain evil.top", "host 10.0.0.9"])
    files = {"target.env": "IP=10.0.0.9\n", "hosts.sh": "echo x.evil.top\n",
             "list.sh": "for h in a.evil.top; do echo $h; done\n"}
    for name, content in files.items():
        (pod.ws / name).write_text(content)
        ran(call, pod, content.strip())
    before = len(pod.ran)
    for line, name in (("source ./target.env; nmap -sV $IP", "target.env"), (". ./target.env && nc $IP 80", "target.env"),
                       ("bash hosts.sh | xargs -n1 nmap", "hosts.sh"), ("nmap $(sh list.sh)", "list.sh")):
        _refused_with(call("exec", command=line), name, "explicitly out of scope")
    _refused_with(call("write_file", path="hosts2.sh", content=files["hosts.sh"]), "explicitly out of scope")
    assert len(pod.ran) == before
    (pod.ws / "other.sh").write_text("echo see x.other.test\n")
    assert "x.other.test mentioned" in tool_text(call("exec", command="sh other.sh"))


def test_a_line_a_quoted_option_introduces_is_scope_checked_on_an_exec_line_and_in_a_script(tmp_path):
    """A command line given through a quoted or spliced option (`su "-c"`, `bash '-c'`) is refused for the
    destination it names, on an exec line and in a script."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    lines = ("""su "-c" 'nc evilbox 80'""", """su '-c' 'nc evilbox 80'""", """su -"c" 'nc evilbox 80'""",
             """script "-c" 'nc evilbox 80'""", """bash '-c' 'nc evilbox 80'""", '''su "--command=nc evilbox 80"''',
             """bash $'-c' 'nc evilbox 80'""", """ba"sh" -c 'nc evilbox 80'""", "bash <<< 'nc evilbox 80'")
    for line in lines:
        _refused_with(call("exec", command=line), OUT_UNDECLARED, "evilbox")
        _refused_with(call("job_start", command=line), OUT_UNDECLARED, "evilbox")
    script = f"#!/bin/sh\n{lines[0]}\n"
    _refused_with(call("write_file", path="run.sh", content=script), OUT_UNDECLARED, "evilbox")
    (pod.ws / "run.sh").write_text(script)
    _refused_with(call("exec", command="sh run.sh"), "run.sh", OUT_UNDECLARED, "evilbox")
    assert pod.ran == [] and pod.written == []
    ran(call, pod, """sh "-c" 'echo ok'""")
    ran(call, pod, 'grep "-c" pattern run.sh')


@pytest.mark.usefixtures("no_bursts")
def test_a_read_builtins_operands_and_nxc_module_options_are_no_files(tmp_path):
    """`read`'s operands and option values and nxc's `-o KEY=VALUE` are no files; a list the line writes and feeds to
    the loop or the tool is still refused as written and run."""
    ctx = _scope_ctx(tmp_path)
    ex = _Files({"list.txt": "10.0.0.1\n"})
    for ok in ("while IFS= read -r -d '' f; do echo \"$f\"; done < list.txt",
               "while IFS= read -r L; do nc -zv \"$L\" 80; done < list.txt",
               "read -p 'Path /x:' v < list.txt",
               "nxc smb 10.0.0.1 -u u -p p -M spider_plus -o DOWNLOAD_FLAG=False,OUTPUT_FOLDER=/workspace/tmp/spider-x"):
        assert exec_line(ctx, ex, ok) == "", ok
    for bad in ("printf '10.0.0.1\\n' > t.txt; while read -r L; do nc $L 80; done < t.txt",
                "cp list.txt t.txt && nxc smb t.txt -M spider_plus -o OUTPUT_FOLDER=/workspace/tmp/x"):
        with pytest.raises(ToolRefused, match="written and run"):
            exec_line(ctx, ex, bad)
