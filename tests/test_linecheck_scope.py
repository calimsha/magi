"""The scope check of the files a line touches (`mcp/linecheck.py`): the content a write_file, edit_file or verdict
leaves, the files an exec, job or session line writes and later runs, and the resolver and tool configurations it
writes."""
import asyncio
from typing import cast

import pytest
from fixtures.linecheck_scope import exec_line
from fixtures.linecheck_scope import refused_with as _refused_with
from fixtures.pod import DirPod as _LocalPod
from fixtures.pod import MemoryPod as _Files
from fixtures.worker import ran, refused_text, scope_call, tool_text
from fixtures.worker import scope_ctx as _scope_ctx

from magi.exec.service import ExecService
from magi.mcp.refusal import ToolRefused
from magi.mcp.worker import OUT_UNDECLARED, build_worker_mcp


def test_written_scripts_configs_and_target_lists_are_scope_checked(tmp_path):
    ctx = _scope_ctx(tmp_path)
    fx = _Files()
    ctx.exec = cast(ExecService, fx)
    mcp = build_worker_mcp(ctx)

    def write(path, content):
        return asyncio.run(mcp.call_tool("write_file", {"path": path, "content": content}))

    for path, content in (("x.sh", "curl http://10.0.0.9/x\n"),
                          ("exploit.py", "import requests\nrequests.get('http://evil.top/')\n"),
                          ("run", "#!/usr/bin/env bash\nnc 10.0.0.9 80\n"),
                          (".curlrc", 'url = "http://evil.top/"\n'),
                          ("proxychains.conf", "[ProxyList]\nsocks5 10.0.0.9 1080\n"),
                          (".ssh/config", "Host jump\n  HostName 10.0.0.9\n"),
                          ("evidence/../.wgetrc", "http_proxy = http://10.0.0.9:3128/\n")):
        assert "out of scope" in refused_text(write(path, content)), path
    assert fx.files == {}                                             # nothing refused reached the pod

    assert tool_text(write("x.sh", "curl http://10.0.0.1/x\n")) == "/workspace/x.sh"
    assert tool_text(write("targets.txt", "10.0.0.1\n")) == "/workspace/targets.txt"
    r = tool_text(write("targets.txt", "10.0.0.1\n10.0.0.9\n"))       # a target list is read where a line feeds it
    assert "NOTE: 10.0.0.9 mentioned, not contacted" in r and r.endswith("/workspace/targets.txt")
    r = tool_text(write("probe.sh", "echo 'not 10.0.0.9'\ncurl http://10.0.0.1/\n"))     # a mention is a note
    assert r.startswith("NOTE: 10.0.0.9 mentioned, not contacted") and r.endswith("/workspace/probe.sh")
    notes = "10.0.0.9 and http://evil.top are out of scope: do not touch them.\n"
    assert tool_text(write("notes.md", notes)) == "/workspace/notes.md"                 # notes contact nothing
    assert tool_text(write("users.txt", "admin\nroot\n")) == "/workspace/users.txt"     # a wordlist, not targets
    # a program's identifiers name no host (math.pi, m.group, o.email, i.name); its string literals still do
    py = "import math, re\nx = 2 * math.pi\nm = re.search('a', 'a')\nprint(m.group(0))\nuser.name = 'x'\n"
    assert tool_text(write("calc.py", py)) == "/workspace/calc.py"
    js = "var o={}; f.forEach(function(i){if(i.name)o[i.name]=i.value}); o.email='bkops@example.com';\n"
    assert tool_text(write("form.js", js)) == "/workspace/form.js"
    assert "out of scope" in refused_text(write("leak.py", "HOST = 'evil.com'\n"))

    ctx.scope_unknown = "gate"                                        # the type's policy applies to content too
    assert "scope gate is open" in refused_text(write("y.sh", "curl https://evil.top/\n"))
    assert [g["host"] for g in ctx.store.state["gates"]["open"] if g["kind"] == "scope"] == ["evil.top"]
    assert "/workspace/y.sh" not in fx.files


_NAMESPACES = {
    "java": "import java.io.*;\nimport java.net.*;\nimport static vendor.net.Tools.*;\npackage com.vendor.io;\n",
    "csharp": "using System.Net.Http;\nusing Io = System.IO;\nnamespace Vendor.Net {\n",
    "kotlin": "import java.io.*\nimport kotlin.io.println as out\n",
    "python": "from java.net import URL\nimport os.path, java.io\n",
}


@pytest.mark.parametrize("lang", sorted(_NAMESPACES))
def test_namespace_statements_in_embedded_source_are_not_destinations(tmp_path, lang):
    """Package paths of another language's source carried in a string literal name no host (`java.io`, `System.Net`,
    `kotlin.io`): a TLD-looking label of a namespace statement is syntax, whatever the language."""
    ctx = _scope_ctx(tmp_path)
    fx = _Files()
    ctx.exec = cast(ExecService, fx)
    mcp = build_worker_mcp(ctx)
    source = _NAMESPACES[lang]
    content = f'TEMPLATE = """\n{source}"""\n'
    result = asyncio.run(mcp.call_tool("write_file", {"path": "exploit.py", "content": content}))
    assert tool_text(result) == "/workspace/exploit.py"
    assert fx.files["/workspace/exploit.py"] == content


@pytest.mark.parametrize("text, host", [
    ('import java.io.*;\nString endpoint = "https://java.io/";', "java.io"),
    ('import java.io.*;\ncurl java.io', "java.io"),
    ('import java.io.*; curl other.net', "other.net"),
    ('/dev/tcp/java.io/443', "java.io"),
])
def test_namespace_statements_do_not_hide_destinations_in_embedded_source(tmp_path, text, host):
    """A namespace statement hides no URL, tool host or `/dev/tcp` host of the source it stands in."""
    ctx = _scope_ctx(tmp_path)
    fx = _Files()
    ctx.exec = cast(ExecService, fx)
    mcp = build_worker_mcp(ctx)
    content = f'TEMPLATE = """\n{text}\n"""\n'
    result = asyncio.run(mcp.call_tool("write_file", {"path": "exploit.py", "content": content}))
    assert f"{host} is not in scope" in refused_text(result)
    assert fx.files == {}


def test_a_name_beside_a_namespace_statement_in_embedded_source_is_a_mention_an_exclusion_in_which_is_refused(tmp_path):
    """A name a namespace statement leaves standing in another language's source carried in a program's string
    literal (`import evil.io; trailing_word`) is a mention of the outer program: the write passes with the note that
    names it, and the same text naming an excluded name is refused before the pod is written."""
    ctx = _scope_ctx(tmp_path, out=("domain evil.top",))
    fx = _Files()
    ctx.exec = cast(ExecService, fx)
    mcp = build_worker_mcp(ctx)

    def write(text):
        return tool_text(asyncio.run(mcp.call_tool("write_file", {"path": "exploit.py",
                                                                   "content": f'TEMPLATE = """\n{text}\n"""\n'})))
    noted = write("import evil.io; trailing_word")
    assert noted.startswith("NOTE: evil.io mentioned") and noted.endswith("/workspace/exploit.py"), noted
    fx.files.clear()
    assert "x.evil.top" in write("import x.evil.top; trailing_word") and fx.files == {}


def test_edit_file_checks_the_content_the_edit_leaves(tmp_path):
    ctx = _scope_ctx(tmp_path)
    fx = _Files({"/workspace/a.sh": "nc 10.0.0.1 80\n", "/workspace/b.sh": "nc 10.0.0.X 80\n",
                 "/workspace/notes.md": "seen: 10.0.0.1\n"})
    ctx.exec = cast(ExecService, fx)
    mcp = build_worker_mcp(ctx)

    def edit(path, old, new):
        return asyncio.run(mcp.call_tool("edit_file", {"path": path, "old": old, "new": new}))

    assert "out of scope" in refused_text(edit("a.sh", "10.0.0.1", "10.0.0.9"))
    assert "out of scope" in refused_text(edit("b.sh", "X", "9"))    # a host only the edited whole names
    assert fx.files["/workspace/a.sh"] == "nc 10.0.0.1 80\n" and fx.files["/workspace/b.sh"] == "nc 10.0.0.X 80\n"
    edit("b.sh", "X", "1")
    edit("notes.md", "10.0.0.1", "10.0.0.9 (out of scope)")
    assert fx.files["/workspace/b.sh"] == "nc 10.0.0.1 80\n" and "10.0.0.9" in fx.files["/workspace/notes.md"]


def test_a_verdict_writes_no_file_and_its_review_is_checked_like_a_write_of_the_file_it_judges(tmp_path):
    """`verdict` writes no file. Its review is checked as a write of the file it judges, read whole (however long it
    is): a draft takes any text, a tool config or script the reviewer names gets no destination out of scope."""
    long = "".join(f"line {i}\n" for i in range(100_005))
    fx = _Files({"/workspace/findings/a.md": "# SQLi on /login\n", "/workspace/findings/long.md": long,
                 "/workspace/.curlrc": 'url = "http://10.0.0.1/"\n'})
    ctx = _scope_ctx(tmp_path, "reviewer")
    ctx.reviews = frozenset({".curlrc", "findings/a.md", "findings/long.md"})
    ctx.exec = cast(ExecService, fx)
    mcp = build_worker_mcp(ctx)

    def verdict(file, reasoning):
        return asyncio.run(mcp.call_tool("verdict", {"file": file, "verdict": "accept", "reasoning": reasoning}))

    assert OUT_UNDECLARED in refused_text(verdict(".curlrc", 'proxy = "http://evil.top:3128/"'))
    assert fx.files["/workspace/.curlrc"] == 'url = "http://10.0.0.1/"\n'            # nothing refused reached it
    assert "findings/a.md" in tool_text(verdict("findings/a.md", "reproduced; evil.top is out of scope"))
    assert "recorded accept" in tool_text(verdict(".curlrc", "in scope: nothing to fix"))
    assert "findings/long.md" in tool_text(verdict("findings/long.md", "ok"))
    assert fx.files == {"/workspace/findings/a.md": "# SQLi on /login\n", "/workspace/findings/long.md": long,
                        "/workspace/.curlrc": 'url = "http://10.0.0.1/"\n'}


def test_a_mention_in_a_program_or_a_typed_line_comes_back_as_a_note_and_an_exclusion_there_is_refused(tmp_path):
    """A program written or run, and a line typed into a session, that only mention an undeclared destination (a
    comment, prose in a string literal, an `echo` operand) pass with the note that names it; the same text naming an
    excluded destination is refused, and nothing it would type reaches the pod."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod, out=["domain evil.top"])
    wrote = tool_text(call("write_file", path="p.py", content="# docs: http://third.test/x\nprint('== third.test ==')\n"))
    assert wrote.startswith("NOTE: third.test mentioned") and wrote.endswith("/workspace/p.py"), wrote
    assert "NOTE: third.test mentioned" in tool_text(call("exec", command="python3 p.py"))
    sent = tool_text(call("session_send", name="s", text="echo see third.test now"))
    assert sent.startswith("NOTE: third.test mentioned") and sent.endswith("sent"), sent
    assert pod.sent == [("s", "echo see third.test now", True)]
    assert "x.evil.top" in refused_text(call("write_file", path="q.py", content="print('== x.evil.top ==')\n"))
    assert "x.evil.top" in refused_text(call("session_send", name="s", text="echo see x.evil.top now"))
    assert len(pod.sent) == 1


def test_a_file_a_compound_pipes_to_a_shell_is_checked_like_one_a_command_pipes(tmp_path):
    """A written file a subshell, a group or a loop writes to the pipe a shell or a list reader reads is checked
    before the line runs, as `cat x.sh | sh` is; nothing refused reaches the pod."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    for write in ("echo 'nc 10.0.0.9 80' > x.sh", "echo 10.0.0.9 > hosts.txt"):
        ran(call, pod, write)
    before = len(pod.ran)
    for line, path in (("(cat x.sh) | sh", "x.sh"), ("{ echo id; cat x.sh; } | bash -s", "x.sh"),
                       ("if true; then cat x.sh; fi | sh", "x.sh"), ("for n in 1 2; do cat x.sh; done | sh", "x.sh"),
                       ("(cat hosts.txt) | xargs -n1 nc", "hosts.txt")):
        _refused_with(call("exec", command=line), path, OUT_UNDECLARED, "10.0.0.9")
    assert pod.ran[before:] == []
    ran(call, pod, "(cat x.sh > copy.sh) | sh")           # the subshell's output goes to a file: the shell reads none


def test_the_text_an_echo_or_a_printf_pipes_to_a_program_names_no_run_file(tmp_path):
    """What `echo` or `printf` writes down a pipe is the text of its operands, no file: piped to a shell, an
    interpreter or `at` it names no run file, and the pod is asked for none. A file `cat` pipes there is still read,
    and one that is missing is refused."""
    ctx, quiet = _scope_ctx(tmp_path), _Files()
    for line in ("echo 'id' | sh", "printf 'id\\n' | bash", "echo 'print(1)' | python3", "echo 'id' | at now",
                 "echo 'nc 10.0.0.1 80' | sh"):
        assert exec_line(ctx, quiet, line) == "", line
    assert quiet.calls == []
    with pytest.raises(ToolRefused, match="x.sh is no readable file where this line runs it"):
        exec_line(ctx, _Files(), "cat x.sh | sh")


def test_a_short_name_under_a_tld_that_is_also_a_word_is_a_destination_where_it_is_listed_or_piped(tmp_path):
    """A two-label name whose last label doubles as a property name (`evil.info`, `evil.id`, `evil.name`) is a host
    like any other in a written target list, in a list a later line feeds to a tool and in text piped into one."""
    for k, host in enumerate(("evil.info", "evil.id", "evil.name")):
        (tmp_path / str(k)).mkdir()
        pod = _LocalPod(tmp_path / str(k))
        call = scope_call(tmp_path / str(k), pod)
        assert f"NOTE: {host} mentioned" in tool_text(call("write_file", path="targets.txt", content=f"{host}\n"))
        ran(call, pod, f"echo {host} > hosts.txt")
        before = len(pod.ran)
        for line in ("nmap -iL hosts.txt", "cat hosts.txt | xargs -n1 nc"):
            _refused_with(call("exec", command=line), "hosts.txt", OUT_UNDECLARED, host)
        _refused_with(call("exec", command="nmap -iL targets.txt"), "targets.txt", OUT_UNDECLARED, host)
        for line in ("nxc smb hosts.txt", f"echo {host} | xargs -n1 nc"):
            _refused_with(call("exec", command=line), host)
        assert pod.ran[before:] == []


def test_a_target_list_or_a_configuration_by_its_extension_is_read_where_a_line_feeds_it_not_where_it_is_written(
        tmp_path):
    """A target list (one token a line) and a configuration known by its extension alone are read where a line feeds
    them to a tool, every destination counting there, an exclusion included; their write, by write_file or a here-doc
    nothing on the line feeds, notes what they name. Notes and evidence name hosts and contact none. A script, and a
    configuration a tool reads by its name or place, are still checked where they are written."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod, out=("host 203.0.113.7",))
    for path, content, host in (("evidence/hosts-seen.txt", "203.0.113.9\n", "203.0.113.9"),
                                ("evidence/env.txt", "# env of the target\nHOST=203.0.113.9\n", "203.0.113.9"),
                                ("poc/config.yaml", "target: http://203.0.113.9/\n", "203.0.113.9"),
                                ("poc/curl.cfg", 'url = "http://203.0.113.9/"\n', "203.0.113.9"),
                                ("excluded.txt", "203.0.113.7\n", "203.0.113.7")):
        r = tool_text(call("write_file", path=path, content=content))
        assert f"NOTE: {host} mentioned, not contacted" in r and r.endswith(f"/workspace/{path}"), path
    for path in ("evidence/notes.md", "evidence/notes.txt"):
        notes = "203.0.113.9 answered on 80; evil.top is a third party. Do not touch 203.0.113.7.\n"
        assert tool_text(call("write_file", path=path, content=notes)) == f"/workspace/{path}", path
    ran(call, pod, "cat > listed.txt <<'EOF'\n203.0.113.9\nEOF")
    assert (pod.ws / "listed.txt").read_text() == "203.0.113.9\n"
    before = len(pod.ran)
    for line, path, host in (("nmap -iL evidence/hosts-seen.txt", "evidence/hosts-seen.txt", "203.0.113.9"),
                             ("curl -K poc/curl.cfg", "poc/curl.cfg", "203.0.113.9"),
                             ("nmap -sn -iL listed.txt", "listed.txt", "203.0.113.9"),
                             ("nmap -iL excluded.txt", "excluded.txt", "203.0.113.7")):
        _refused_with(call("exec", command=line), path, host)
    _refused_with(call("exec", command="cat > fed.txt <<'EOF'\n203.0.113.9\nEOF\nnmap -iL fed.txt"), "fed.txt",
                  "203.0.113.9")
    assert pod.ran[before:] == []
    for path, content, host in (("scan.sh", "nmap 203.0.113.9\n", "203.0.113.9"),
                                ("scan.py", "import requests\nrequests.get('http://203.0.113.9/')\n", "203.0.113.9"),
                                ("proxychains.conf", "[ProxyList]\nsocks5 203.0.113.9 1080\n", "203.0.113.9"),
                                ("/etc/x.conf", "server 203.0.113.9\n", "203.0.113.9"),
                                ("run.sh", "nmap 203.0.113.7\n", "203.0.113.7")):
        _refused_with(call("write_file", path=path, content=content), host)
    assert not (pod.ws / "scan.sh").exists() and not (pod.ws / "proxychains.conf").exists()


def test_a_here_doc_whose_body_holds_an_ansi_c_quote_is_still_taken_out_of_the_line(tmp_path):
    """A `$'` in a here-doc's body is the body's text: the here-doc is still taken out, a notes file it writes is no
    command text and the program a shell reads from it is checked as that program. A `$'` on the line outside the
    bodies keeps every here-doc of the line command text."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    ran(call, pod, "cat > notes.txt <<'EOF'\nHOST$'s banner names 203.0.113.9\nEOF")
    ran(call, pod, "cat > notes2.txt <<EOF\nHOST$'s banner names 203.0.113.9\nEOF\necho done")
    before = len(pod.ran)
    for line in ("echo $'x'; cat > notes3.txt <<'EOF'\nbanner names 203.0.113.9\nEOF",
                 "bash <<'EOF'\necho $'x'\nnc 203.0.113.9 80\nEOF",
                 "cat > s.sh <<'EOF'\necho $'x'\nnc 203.0.113.9 80\nEOF"):
        _refused_with(call("exec", command=line), OUT_UNDECLARED, "203.0.113.9")
    assert pod.ran[before:] == []


def test_a_script_under_any_shell_or_an_unknown_interpreter_is_checked_as_a_shell_script(tmp_path):
    """A `#!` line naming a shell (rbash, fish, tcsh, `busybox sh`) or a program that is no known language is checked
    as a shell script where it is written and where it runs: a bare tool host in it is a destination. A known
    language's program stays code: its identifiers name no host."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    for k, bang in enumerate(("#!/bin/rbash", "#!/bin/busybox sh", "#!/usr/bin/env fish", "#!/bin/tcsh",
                              "#!/opt/bin/lsh -e")):
        _refused_with(call("write_file", path=f"w{k}", content=f"{bang}\nnc evilbox 80\n"), OUT_UNDECLARED, "evilbox")
        call("exec", command=f"printf '%s\\nnc evilbox 80\\n' '{bang}' > r{k}")       # a mention where it is written
        _refused_with(call("exec", command=f"./r{k}"), f"./r{k}", OUT_UNDECLARED, "evilbox")
    _refused_with(call("write_file", path="e.fish", content="nc evilbox 80\n"), OUT_UNDECLARED, "evilbox")
    assert pod.written == []
    assert tool_text(call("write_file", path="c", content="#!/usr/bin/env -S python3 -u\nx = math.pi\n")) == "/workspace/c"


def test_code_in_literals_inline_programs_and_non_network_urls_name_no_destination(tmp_path):
    """The scope check of program text (write_file, a here-doc an interpreter runs, `python3 -c`) reads an f-string
    field's expression, a call a literal writes and an inline program's identifiers as code, and an `s3://`, `gs://`
    or `file://` URL as naming no host; a quoted host, a network URL and a tool's host argument are still refused."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    for path, content in (("scan.py", 'for fn in fns:\n    print(f"fn={fn.name} {node.name}")\n'),
                          ("s5.py", 'GS = "gs://poc-bucket/x.pdf"\nU = "s3://bucket/victim"\nF = "file:///etc/x"\n')):
        assert tool_text(call("write_file", path=path, content=content)) == f"/workspace/{path}", path
    for line in ('python3 -c "\nfrom m import proxy_server as p\nregister_all_features(p.app)\n"',
                 "python3 - <<'EOF'\ns = '''with TestClient(ps.app, raise_server_exceptions=False) as c:'''\nEOF"):
        ran(call, pod, line)
    for tool, args, host in (("write_file", {"path": "h.py", "content": "HOST = 'evil.app'\n"}, "evil.app"),
                             ("write_file", {"path": "u.py", "content": 'get(f"https://evil.app/{fn.name}")\n'},
                              "evil.app"),
                             ("exec", {"command": "curl http://p.app/ s3://bucket/x"}, "p.app"),
                             ("exec", {"command": "python3 -c \"import socket; socket.create_connection(('fn.name', "
                                                  "80))\""}, "fn.name")):
        _refused_with(call(tool, **args), OUT_UNDECLARED, host)


def test_a_resolver_or_tool_configuration_is_written_only_from_literal_text(tmp_path):
    """A line that writes a path under /etc/ (hosts, resolv.conf, nsswitch.conf, a proxychains config) or a tool's
    dotfile (`~/.curlrc`, `.ssh/config`) from anything but its own literal text (a copy, a link, a download, any
    command's `-o`/`--output` in any spelling, `tee < f`, a program's or a compound's output) is refused: what it writes
    cannot be checked; a path with a variable is read as the values the line traces it to. An echo/printf of literal
    words, a here-doc and a here-string are checked as text of the line. Any other file — a dotfile no tool reads, a
    path whose parts the line does not spell out stay inside a name no configuration has — is a tool's output, written
    as ever."""
    ctx = _scope_ctx(tmp_path)
    for bad in ("cp h /etc/hosts", "tee /etc/resolv.conf < x", "curl -s -o /etc/hosts http://10.0.0.1/h",
                "install h /etc/hosts", "cat h | sudo tee -a /etc/hosts", "sudo sh -c 'cp h /etc/nsswitch.conf'",
                "mv p.conf /etc/proxychains4.conf", "ln -sf /tmp/r /etc/resolv.conf", "grep -v x h > ~/.curlrc",
                'printf "%s\\n" "$IP box" >> /etc/hosts', "cat >> /etc/hosts <<EOF\n$(curl -s http://10.0.0.1/h)\nEOF",
                "{ cat h; } > /etc/hosts", "su -c 'cp h /etc/hosts' root", 'F=/etc/hosts; cp h "$F"',
                "cat tmp/hosts.new > /etc/hosts", "cp cfg /root/.ssh/config", "cp p.conf ~/.proxychains/proxychains.conf",
                "cp -t /etc/ hosts", "cp -t/etc/ hosts", "curl -so/etc/hosts http://10.0.0.1/h",
                "curl --output=/etc/hosts http://10.0.0.1/h", "sort -o /etc/hosts h", "sort -uo /etc/hosts h",
                "sort --output=/etc/resolv.conf h"):
        with pytest.raises(ToolRefused) as e:
            exec_line(ctx, _Files(), bad)
        assert "is a resolver or tool configuration: write it from literal text on the line" in str(e.value), bad
    for ok in ("echo '10.0.0.1 box' >> /etc/hosts", "echo '10.0.0.1 box' | sudo tee -a /etc/hosts > /dev/null",
               "printf 'nameserver 10.0.0.1\\n' > /etc/resolv.conf", "cat >> /etc/hosts <<'EOF'\n10.0.0.1\nEOF",
               "tee -a /etc/hosts <<< '10.0.0.1'", "cp h /workspace/notes/hosts", "grep -o 'admin.*$' f",
               'OUT=/workspace/scans; nmap -oA "$OUT/full" 10.0.0.1',            # a traced path is read as its value
               "for h in a b; do curl -so out_$h.html http://10.0.0.1/; done",
               # tool output whose unspelled parts stay inside a name, a dotfile no tool reads, `~`
               "for p in / /a; do curl -sS -o /tmp/b.$$ -D /tmp/h.$$ http://10.0.0.1$p; done",
               "for p in a/b; do curl -s -o vip_$(basename $p).html http://10.0.0.1/$p; done",
               "ffuf -s -w w.txt -u http://10.0.0.1/FUZZ -o \"/workspace/recon/f-$(echo $pre|tr / -).json\"",
               "cp /tmp/a.tar.gz /var/restore_work/.pl_${H}.tar.gz", "rm -f /var/restore_work/.swp",
               "cp a /tmp/.hidden", "curl -o ~/x.sh http://10.0.0.1/x.sh", "nmap -oN ~/scan.txt 10.0.0.1"):
        exec_line(ctx, _Files(), ok)
    for bad in ("printf 'nameserver 10.0.0.9\\n' > /etc/resolv.conf", "cat >> /etc/hosts <<'EOF'\n10.0.0.9 box\nEOF"):
        with pytest.raises(ToolRefused) as e:                              # literal text is checked as the line
            exec_line(ctx, _Files(), bad)
        assert f"{OUT_UNDECLARED}: 10.0.0.9" in str(e.value), bad


def test_a_configuration_written_through_a_variable_or_into_its_directory_is_named_as_the_file_it_is(tmp_path):
    """S4: a text a command holds sees the variables that command sees, whichever command holds it; an assignment whose
    declaration quotes it whole binds as any other; and a copy into a directory writes the copied file's name there."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    for line, path in (('F=/etc/hosts; bash -c "cp x $F"', "/etc/hosts"), ('F=/etc/hosts; eval "cp x $F"', "/etc/hosts"),
                       ("export F=/etc/hosts; bash -c 'cp x $F'", "/etc/hosts"),
                       ("F=/etc/hosts; bash -c \"sh -c 'cp x $F'\"", "/etc/hosts"),
                       ("F=/etc/hosts; echo $(cp x $F)", "/etc/hosts"),
                       ("F=a; sh -c 'cp x $F'; F=/etc/hosts; sh -c 'cp x $F'", "/etc/hosts"),
                       ('export "F=/etc/hosts"; cp x $F', "/etc/hosts"), ('declare "F=/etc/hosts"; cp x $F', "/etc/hosts"),
                       ("cp config ~/.ssh", "~/.ssh/config"), ("cp -t ~/.ssh k/config", "~/.ssh/config"),
                       ("rsync -a k/config ~/.ssh/", "~/.ssh/config")):
        _refused_with(call("exec", command=line), f"{path} is a resolver or tool configuration")
    _refused_with(call("exec", command='export "H=evilbox"; nc $H 80'), "evilbox")
    assert pod.ran == []
    for line in ('F=/tmp/x; bash -c "cp x $F"', "cp x.txt ~/.ssh", "cp -t /tmp/d a b"):
        ran(call, pod, line)


def test_a_configuration_written_after_a_cd_is_named_where_the_line_writes_it(tmp_path):
    """A file a line writes from anything but its own text is named from where the line runs the command that writes it,
    in every combination of the line's changes of directory made or not (exec, job_start, session_send) and from exec's
    `cwd` or the session pane's directory: `cd /etc && curl -o hosts …` and `cp h ../etc/hosts` from /workspace write
    `/etc/hosts`, and a skipped or failed `cd keys` after `cd ~/.ssh` leaves `config` as `~/.ssh/config`. One that
    climbs above the home may lie anywhere and is refused too. Literal text, a file written where no reading makes it
    a configuration, and a configuration's name written outside one, run."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    for line, path in (("cd /etc && curl -s -o hosts http://10.0.0.1/h", "/etc/hosts"),
                       ("cd /etc; cp /tmp/x hosts", "/etc/hosts"),
                       ("cd /tmp && cd ../etc && sort -o resolv.conf h", "/etc/resolv.conf"),
                       ("cd ~/.ssh; cd keys; cp k config", "~/.ssh/config"),
                       ("cd /etc; cd /tmp && cp h hosts", "/etc/hosts"),
                       ("pushd /etc && ln -sf /tmp/r resolv.conf", "/etc/resolv.conf"),
                       ("cd /etc && sh -c 'cp h hosts'", "/etc/hosts"), ("cd /etc; x=$(cp h hosts)", "/etc/hosts"),
                       ("cp h ../etc/hosts", "/etc/hosts"), ("cd ~/.. && cp h etc/hosts", "~/../etc/hosts")):
        _refused_with(call("exec", command=line), f"{path} is a resolver or tool configuration")
    for tool, args, why in (("job_start", {"command": "cd /etc && cp h hosts"}, "/etc/hosts is a resolver"),
                            ("session_send", {"name": "s", "text": "cd /etc && cp h hosts"}, "/etc/hosts is a resolver"),
                            ("session_send", {"name": "t", "text": "cp h ../etc/hosts"}, "/etc/hosts is a resolver")):
        _refused_with(call(tool, **args), why)
    assert pod.ran == [] and not any(enter for _, _, enter in pod.sent)     # `t`, a pane nobody opened, is read at its Enter
    for line in ("cd /etc && echo '10.0.0.1 box' >> hosts", "cd /workspace/recon && curl -s -o hosts http://10.0.0.1/",
                 "cd $D && echo '10.0.0.1 box' > hosts", "cd /workspace; cd recon && cp h hosts", "cp h hosts",
                 "cd evidence && cp h ../notes.txt"):
        ran(call, pod, line)


def test_a_quote_left_open_hides_no_file_or_write_of_the_commands_before_it(tmp_path):
    """A line typed into a session may leave a quote open (`echo "open`, `echo it's` after its commands; an exec line
    that does is refused whole) and is read up to the word that opens it, as the shell runs the commands before that
    one: the script a command before it runs is read and checked, a resolver configuration a command before it writes
    from anything but the line's text is refused, the commands on the open word's own line included. One whose files
    and writes before the quote are in scope is sent. A text the line holds, a here-doc's substitution or a `-c` string,
    is read the same way, on an exec line too."""
    from fixtures.pod import Sessions
    from fixtures.worker import send_tool
    fx = Sessions(f"pod-s-{tmp_path.name}", {"evil.sh": "curl http://10.0.0.9/\n", "ok.sh": "curl http://10.0.0.1/\n"})
    ctx = _scope_ctx(tmp_path)
    send = send_tool(ctx, fx)
    for line in ('bash evil.sh\necho "open', "bash evil.sh\necho it's", 'bash evil.sh; echo "open',
                 "cd /workspace && ./evil.sh\necho `date", 'sh -c "bash evil.sh"\necho $(date'):
        _refused_with(send(line), f"evil.sh (run or read by this command): {OUT_UNDECLARED}: 10.0.0.9")
    for line in ('curl -s http://10.0.0.1/h -o /etc/hosts\necho "open', "cp h /etc/hosts\necho it's",
                 'cd /etc && cp h hosts; echo "open'):
        _refused_with(send(line), "/etc/hosts is a resolver or tool configuration")
    assert fx.sent == []
    for line in ('bash ok.sh\necho "open', 'curl -s http://10.0.0.1/h -o page.txt; echo "open'):
        assert tool_text(send(line)) == "sent", line
        send("\x03", enter=False)
    held = ("cat <<E\n`{}\necho 'open`\nE", "sh -c \"{}; echo 'open\"", "eval \"{}\necho 'open\"")
    pod = _Files({"/workspace/evil.sh": "curl http://10.0.0.9/\n", "/workspace/ok.sh": "curl http://10.0.0.1/\n"})
    for text in held:
        for command, why in (("bash /workspace/evil.sh", f"{OUT_UNDECLARED}: 10.0.0.9"),
                             ("cp h /etc/hosts", "/etc/hosts is a resolver or tool configuration")):
            with pytest.raises(ToolRefused) as e:
                exec_line(ctx, pod, text.format(command))
            assert why in str(e.value), (text, command)
        exec_line(ctx, pod, text.format("bash /workspace/ok.sh"))


def test_a_session_lines_write_is_named_from_its_panes_directory(tmp_path):
    """A file a line typed into a session writes from anything but its own text is named from the pane's directory,
    which the check asks of the pod: `cp x ../y` from a pane in /workspace/a writes /workspace/y and is sent, the same
    line from /etc/ssh writes /etc/y and `cp h hosts` from /etc writes /etc/hosts, both refused. When the pane's
    directory cannot be read the line's start is unknown, and a write climbing above it may lie anywhere: refused."""
    from fixtures.pod import Sessions
    from fixtures.worker import send_tool
    fx = Sessions(f"pod-{tmp_path.name}")
    send = send_tool(_scope_ctx(tmp_path), fx)
    fx.path = "/workspace/a"
    assert tool_text(send("cp x ../y")) == "sent"
    for path, line, named in (("/etc/ssh", "cp x ../y", "/etc/ssh/../y"), ("/etc", "cp h hosts", "/etc/hosts"),
                              (None, "cp x ../y", "$PWD/../y lies under a directory the line does not spell out")):
        fx.path = path
        assert named in refused_text(send(line)), line
    assert fx.sent == [("s", "cp x ../y", True)]


def test_a_write_the_line_does_not_spell_out_is_refused_where_it_may_name_a_configuration(tmp_path):
    """A file a line writes from anything but its own text under /etc/, its name through an untraced variable, a
    substitution, a glob or a brace (`/etc/x_$N`), is refused: the name may be a configuration's. One whose literal
    parts rule every configuration out is a tool's output, written as ever."""
    ctx = _scope_ctx(tmp_path)
    name = "is a file name the line does not spell out"
    for bad, why in (("cp h /etc/x_$N", f"/etc/x_$N {name}"),):
        with pytest.raises(ToolRefused) as e:
            exec_line(ctx, _Files(), bad)
        assert why in str(e.value), bad
    for ok in ("curl -o out_$N.html http://10.0.0.1/", "cp h /workspace/x_*.txt",
               "for p in a/b; do curl -s -o vip_$(basename $p).html http://10.0.0.1/$p; done",
               "cp /tmp/a.tar.gz /var/restore_work/.pl_${H}.tar.gz", "curl -o /tmp/b.$$ http://10.0.0.1/"):
        exec_line(ctx, _Files(), ok)


def test_a_session_line_is_held_to_the_same_rules_but_in_a_remote_pane(tmp_path):
    """session_send: a line that writes a resolver or tool configuration from anything but its own text is refused as
    on exec; in a remote pane it is the other machine's."""
    from fixtures.pod import Sessions
    from fixtures.worker import send_tool
    fx = Sessions(f"pod-{tmp_path.name}")
    send = send_tool(_scope_ctx(tmp_path), fx)
    for line, why in (("cp h /etc/hosts", "/etc/hosts is a resolver or tool configuration"),):
        assert why in refused_text(send(line)), line
        send("\x15", enter=False)
    assert tool_text(send("echo '10.0.0.1 box' >> /etc/hosts")) == "sent"
    assert tool_text(send("sshpass -p pw ssh u@10.0.0.1")) == "sent"
    fx.fg = "sshpass"
    for line in ("cp h /etc/hosts", "bash $F", "cd $D; ./x"):
        assert tool_text(send(line)) == "sent", line


def test_a_fuzzers_word_list_holds_labels_only_where_its_keyword_stands_in_no_host_position(tmp_path):
    """A word list the image ships holds a dotted entry (`www.test`), which reads as a target list. Where the fuzzer's
    line shows its words going into a header, a body or past the host of the address asked, a variable there traced, or
    the tool puts them nowhere else (gobuster, feroxbuster), they are sent to the target and the list is not read. Where the
    line does not show it (no keyword, a request file, a host in an untraced variable, a port), or where another tool reads
    the same file as a target list, its hosts are still refused."""
    pod = _LocalPod(tmp_path)
    call = scope_call(tmp_path, pod)
    (pod.ws / "lists").mkdir()
    (pod.ws / "lists/subdomains.txt").write_text("www\nmail\nwww.test\nns1.dev\n")
    for line in ("ffuf -u http://10.0.0.1/ -H 'Host: FUZZ.lab.htb' -w lists/subdomains.txt -mc all -fs 0 -of json",
                 "ffuf -u http://10.0.0.1/ -H 'Host: FUZZ' -w lists/subdomains.txt -fs 0",
                 "cd lists; ffuf -u http://10.0.0.1/W1 -w subdomains.txt:W1",
                 "wfuzz -w lists/subdomains.txt -H 'Host: FUZZ.lab.htb' http://10.0.0.1/",
                 "ffuf -u 'http://10.0.0.1/?q=FUZZ' -d 'name=FUZZ' -w lists/subdomains.txt",
                 "ffuf -u http://10.0.0.1/ -d 'u=http://FUZZ/' -H 'X-U: http://FUZZ/' -w lists/subdomains.txt",
                 "U=http://10.0.0.1; ffuf -u $U/FUZZ -w lists/subdomains.txt",
                 "gobuster vhost -u http://10.0.0.1 -w lists/subdomains.txt",
                 "feroxbuster -u http://10.0.0.1/ -w lists/subdomains.txt"):
        ran(call, pod, line)
    before = len(pod.ran)
    for line in ("ffuf -u http://10.0.0.1/ -w lists/subdomains.txt",
                 "ffuf -request req.txt -H 'Host: FUZZ' -w lists/subdomains.txt",
                 "U=$(cat u); ffuf -u $U/FUZZ -w lists/subdomains.txt",
                 "ffuf -u http://10.0.0.1:FUZZ/ -w lists/subdomains.txt",
                 "ffuf -u http://10.0.0.1/W2 -H 'Host: x' -w lists/subdomains.txt:W1",
                 "wfuzz -w lists/subdomains.txt --recipe r.json -H 'Host: FUZZ' http://10.0.0.1/",
                 "nmap -iL lists/subdomains.txt"):
        _refused_with(call("exec", command=line), "lists/subdomains.txt", OUT_UNDECLARED, "www.test")
    for line, host in (("ffuf -u http://FUZZ/ -w lists/subdomains.txt", "fuzz"),         # the placeholder host itself
                       ("ffuf -u http://10.0.0.1/ -x http://FUZZ:8080 -w lists/subdomains.txt", "fuzz"),
                       ("wfuzz -w lists/subdomains.txt http://FUZZ.lab.htb/", "fuzz.lab.htb")):
        _refused_with(call("exec", command=line), OUT_UNDECLARED, host)
    assert pod.ran[before:] == []


def test_a_written_script_reads_a_value_its_command_never_contacts_as_the_line_does(tmp_path):
    """A shell script `write_file` leaves is read in the same walk as a line an exec call hands bash: a value its
    command never contacts (osslsigncode's `-i`, tshark's `-e`, curl's cookie file, ping's and netcat's source, an ssh
    setting naming a file, the destination `ip route get` looks up) is a mention, which the write writes and notes,
    and the same token where a tool contacts it is refused before the pod is written."""
    ctx = _scope_ctx(tmp_path)
    fx = _Files()
    ctx.exec = cast(ExecService, fx)
    mcp = build_worker_mcp(ctx)

    def write(path, content):
        return asyncio.run(mcp.call_tool("write_file", {"path": path, "content": content}))

    for ok, bad in (("osslsigncode sign -i https://www.evil.top/ -in a.exe -out b.exe\n",
                     "osslsigncode sign -ts https://www.evil.top/ -in a.exe -out b.exe\n"),
                    ("tshark -r c.pcap -T fields -e dns.qry.name\n", "nc dns.qry.name 53\n"),
                    ("curl -c jar.app -b jar.app http://10.0.0.1/\n", "curl -c jar.app http://jar.app/\n"),
                    ("ping -I eth0.prod 10.0.0.1\n", "ping -I eth0.prod eth0.prod\n"),
                    ("nc -s 192.0.2.5 10.0.0.1 80\n", "nc -s 192.0.2.5 evilbox 80\n"),
                    ("ssh -o IdentityFile=key.app 10.0.0.1 id\n", "ssh -o ProxyJump=evilbox 10.0.0.1 id\n"),
                    ("ip route get 203.0.113.5\n", "ping -c 1 203.0.113.5\n")):
        assert "out of scope" in refused_text(write("bad.sh", bad)), bad
        assert fx.files == {}, bad
        assert tool_text(write("ok.sh", ok)).endswith("/workspace/ok.sh"), ok
        assert set(fx.files) == {"/workspace/ok.sh"}, ok
        fx.files.clear()
