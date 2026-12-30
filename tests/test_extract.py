"""Destination extraction read directly (`magi.exec.extract`): the lexer's two modes, program text, the files and
paths a line writes, the sources a copy reads. The same code through the scope check is `test_scope.py`."""
from magi.exec.extract.tables import Reader


def test_a_here_doc_body_is_a_word_of_the_lexer_that_says_what_its_delimiter_does():
    """With `bodies`, the exact lexer adds each here-doc body as a word that says whether its delimiter was quoted,
    drops tabs and was closed; the walk feeds each command its own bodies."""
    from magi.exec.extract.shell import shell_words
    from magi.exec.extract.walk import walk
    text = "cat <<A <<-'B' | nc h 80\na $x\nA\n\tb\n\tB\nsh <<\\C\nc"
    lexed = shell_words(text, bodies=True)
    assert [w for w in lexed if w.here is None] == shell_words(text)
    bodies = [(w, w.here) for w in lexed if w.here is not None]
    assert all(text[w.start:w.end] == w.text for w, _ in bodies)
    assert [(w.text, h.delimiter, h.quoted, h.tabs, h.closed) for w, h in bodies] == [
        ("a $x\n", "A", False, False, True), ("\tb\n", "B", True, True, True), ("c", "C", True, False, False)]
    assert [text[h.word:].split()[0] for _, h in bodies] == ["A", "'B'", "\\C"]
    assert [text[h.past:] for _, h in bodies] == ["\tb\n\tB\nsh <<\\C\nc", "sh <<\\C\nc", ""]
    assert [(c.words[0].text, [(r.fed, r.literal) for r in c.redirections]) for c in walk(text).itself.kept()] == [
        ("cat", [("a $x", False), ("\tb", True)]), ("nc", []), ("sh", [("c", True)])]


def test_code_in_a_literal_an_inline_program_and_a_non_network_url_name_no_host():
    """Identifier chains in code (also inside f-strings, templates and calls in a literal) and URLs of non-network
    schemes name no host; quoted names, prose, network URLs and a network tool's host argument still do."""
    from fixtures.scope import destinations

    from magi.exec.extract import KNOWN_TLDS
    tl = set(KNOWN_TLDS)
    for code in ('print(f"{path}:{node.lineno} {node.name}")\n', 'print(f"fn={fn.name} len={fn.end_lineno-fn.lineno}")\n',
                 "s = rf'{self.x}'\n", "t = `${obj.attr}`\n", "s = '''with TestClient(ps.app, raise_server=False):'''\n",
                 "q = 'SELECT count(t.name) FROM t'\n", 'GS = "gs://litellm-poc-bucket/files/victim-doc.pdf"\n',
                 'u = {"storage_url": "s3://bucket/victim"}\n', 'f = "file:///etc/passwd"\n',
                 'pip = "git+file:///tmp/repo.app"\n', 'body = {"params": {"uri": "resource://super-secret"}}\n',
                 'cb = "myapp://victim0001/cb"\n'):
        assert destinations(code, tl, reader=Reader.PROGRAM) == ([], []), code
    for line in ('python3 -c "\nfrom litellm.proxy import proxy_server as p\nregister_all_features(p.app)\n"',
                 "python3 -c 'x = obj.attr'; s5cmd cp s3://bucket/k .",
                 """call '{"method":"resources/read","params":{"uri":"resource://flag"}}'""", "mcp read resource://flag"):
        assert destinations(line, tl) == ([], []), line
    assert destinations("U=s3://bucket/k; curl $U", tl, {})[1] == []
    for code, host in (('print(f"connect to evil.app now {x}")\n', "evil.app"), ("H = 'evil.name'\n", "evil.name"),
                       ("s = '''connect(\"evil.com\")'''\n", "evil.com"), ('print("see (evil.com)")\n', "evil.com"),
                       ('x = "{evil.com}"\n', "evil.com"), ('u = "gopher://evilbox/"\n', "evilbox"),
                       ('u = "git+https://evil.top/r"\n', "evil.top"), ('t = `${o.host} and evil.app`\n', "evil.app"),
                       ('base = "http://testserver/"\n', "testserver"),
                       ('NO_PROXY = "http://127.0.0.1*"\n', "127.0.0.1*")):
        assert destinations(code, tl, reader=Reader.PROGRAM)[1] == [host], code
    for line, host in (("python3 -c \"import socket; socket.create_connection(('evil.com', 80))\"", "evil.com"),
                       ("nc fn.name 80", "fn.name"), ("curl http://p.app/ && curl s3://bucket/x", "p.app"),
                       ("curl http://evil.example.com/", "evil.example.com")):
        assert destinations(line, tl)[1] == [host], line


def test_copied_sources_are_the_operands_a_copy_reads_from():
    """cp, mv, install and rsync sources as written, each once, through wrappers, `-c`, `eval` and substitutions; `-t
    DIR` is a destination to cp, mv and install, a plain flag to rsync. An unsplittable line has none."""
    from fixtures.walked import copied_sources
    assert copied_sources("cp loot/pocs/CVE-2024-1/p.py builds/CVE-2024-1/; sudo mv -f a b; install -m 755 -o root c d"
                          ) == ["loot/pocs/CVE-2024-1/p.py", "a", "c"]
    assert copied_sources("cp -t out x y; cp -vt out z; mv --target-directory=out w; cp --target-directory out v; "
                          "cp -tout u") == ["x", "y", "z", "w", "v", "u"]
    assert copied_sources("rsync -avze ssh --exclude tmp src/ h:/x; rsync -t a b; cp -S .bak -- -f g") == \
        ["src/", "a", "-f"]
    assert copied_sources("bash -c 'cp x y'; eval cp p q; z=$(cp r s); cp \"a b\" c; cp only") == ["r", "x", "p", "a b"]
    assert copied_sources("cat a > b; dd if=c of=d; tar -cf e.tar f") == []
    assert copied_sources("cp 'unclosed") is None


def test_a_lines_cd_names_the_files_its_commands_run_where_it_leaves_them():
    """A named path is taken from where the line starts, under the directory its `cd`s leave the command in. A
    directory the line does not spell out (`cd $D`) leaves the files a command there names unreadable."""
    from fixtures.walked import copied_sources, run_files, script_envs
    cases = {
        "cd poc && bash run.sh": [("poc/run.sh", "shell")], "cd poc; ./run.sh": [("poc/run.sh", "exec")],
        "(cd poc && python3 x.py); bash y.sh": [("poc/x.py", "code"), ("y.sh", "shell")],
        "pushd poc && bash a.sh; popd; bash b.sh": [("poc/a.sh", "shell"), ("b.sh", "shell")],
        "cd /w/poc && bash a.sh && cd .. && bash b.sh": [("/w/poc/a.sh", "shell"), ("/w/b.sh", "shell")],
        "cd a; cd ../b; cd -; bash x.sh": [("a/x.sh", "shell")], "chdir q && sh x": [("q/x", "shell")],
        "pushd a; pushd b; pushd; bash x": [("a/x", "shell")], "pushd -n a; bash x": [("x", "shell")],
        "cd ~/w && bash x.sh": [("~/w/x.sh", "shell")], "cd && bash x.sh": [("~/x.sh", "shell")],
        "cd poc | bash r.sh": [("r.sh", "shell")], "cd poc & bash r.sh": [("r.sh", "shell")],
        "eval cd q; bash x.sh": [("q/x.sh", "shell")], "bash -c 'cd q'; bash x.sh": [("x.sh", "shell")],
        "cd loot && bash -c 'cd pocs; python3 C/poc.py'": [("loot/pocs/C/poc.py", "code")],
        "cd p && sh -c \"$(cat x.sh)\"": [("p/x.sh", "all")], "cd p && cat x.sh | sh": [("p/x.sh", "shell")],
        "cd p && sh < x.sh": [("p/x.sh", "shell")], "cd p && nmap -iL t.txt": [("p/t.txt", "all")],
        "cd p && bash /tmp/x.sh": [("/tmp/x.sh", "shell")], "x=$(cd p && bash y.sh) && bash z.sh":
            [("z.sh", "shell"), ("p/y.sh", "shell")],
        "cd $D && bash x.sh": [("$D/x.sh", "unreadable")], "cd - && bash x.sh": [("$OLDPWD/x.sh", "unreadable")],
        "popd && bash x.sh": [("${DIRSTACK[1]}/x.sh", "unreadable")], "cd x* && sh y": [("x*/y", "unreadable")],
        "cd $D && cd /tmp && bash x.sh": [("/tmp/x.sh", "shell")], "cd $D && nmap -iL t.txt": [("$D/t.txt", "unreadable")],
        "cd $D; ./x": [("$D/x", "unreadable")], "cd $D; httpx < t.txt": [("$D/t.txt", "unreadable")],
        "cd $D; cat t.txt | httpx": [("$D/t.txt", "unreadable")], "cd $D && gcc a.c": [],
        "cd $D; grep x t.txt | httpx": [], "cd poc; cd ''; ./x": [("poc/x", "exec")],
        # an interpreter's subcommand names no file; one that runs a file is read past
        "bun install": [], "bun run dev": [], "deno task build": [], "deno run -A x.ts": [("x.ts", "code")],
        "command -v node npm": [], "command -V python3 x.py": [],
        "bun src/x.ts": [("src/x.ts", "code")],
    }
    for cmd, want in cases.items():
        assert run_files(cmd) == want, (cmd, run_files(cmd))
    assert copied_sources("cd /workspace/loot && cp pocs/C/p.py /tmp/; (cd x; cp a b); cp c d") == \
        ["/workspace/loot/pocs/C/p.py", "/workspace/loot/x/a", "/workspace/loot/c"]
    assert set(script_envs("cd poc && bash scan.sh 10.0.0.1", {})) == {"poc/scan.sh"}


def test_a_cd_the_shell_cannot_make_leaves_the_commands_after_it_where_the_shell_was():
    """A change into a directory `enters` rejects fails as in the shell, so later files are named from where it was.
    Without `enters` every change succeeds. It is asked once per change, with the directories that change needs."""
    from fixtures.walked import copied_sources, run_files, script_envs
    missing = {"/nonexistent", "gone", "b/gone"}

    def enters(_place, dirs):
        return not missing.intersection(dirs)

    cases = {
        "cd /nonexistent; ./x": [("./x", "exec")], "cd /nonexistent && nmap -iL t.txt": [("t.txt", "all")],
        "cd /nonexistent; bash run.sh": [("run.sh", "shell")], "chdir gone; sh x": [("x", "shell")],
        "cd gone; httpx < t.txt": [("t.txt", "all")], "cd gone; cat t.txt | httpx": [("t.txt", "all")],
        "cd gone; sh -c \"$(cat x.sh)\"": [("x.sh", "all")], "cd gone && x=$(./y)": [("./y", "exec")],
        "cd gone; cd b; ./x": [("b/x", "exec")], "cd b; cd gone; ./x": [("b/x", "exec")],
        "cd b && cd /nonexistent; ./x": [("b/x", "exec")], "cd gone/../b; ./x": [("./x", "exec")],
        "cd c/../b; ./x": [("b/x", "exec")], "(cd /nonexistent; ./x); ./y": [("./x", "exec"), ("./y", "exec")],
        "eval cd gone; ./x": [("./x", "exec")], "bash -c 'cd gone; ./x'": [("./x", "exec")],
        "cd b && bash -c 'cd gone; ./x'": [("b/x", "exec")],
        "pushd gone; ./x; popd; ./y": [("./x", "exec"), ("${DIRSTACK[1]}/y", "unreadable")],
        "pushd -n gone; pushd; ./x; popd; ./y": [("./x", "exec"), ("${DIRSTACK[1]}/y", "unreadable")],
        "cd b && bash run.sh": [("b/run.sh", "shell")],
    }
    for cmd, want in cases.items():
        assert run_files(cmd, enters=enters) == want, (cmd, run_files(cmd, enters=enters))
    assert run_files("cd /nonexistent; ./x") == [("/nonexistent/x", "exec")]
    assert copied_sources("cd /nonexistent && cp p.py /tmp/; cd b; cp q.py /tmp/", enters=enters) == ["p.py", "b/q.py"]
    assert set(script_envs("cd gone && bash scan.sh 10.0.0.1", {}, enters)) == {"scan.sh"}
    asked: list[tuple[int, list[str]]] = []
    run_files("cd /w/poc && cd .. && cd $D && ./x", enters=lambda k, ds: asked.append((k, ds)) or True)
    assert asked == [(0, ["/w/poc"]), (1, ["/w/poc", "/w"]), (2, [])]     # each change, the directories it needs


def test_every_combination_of_a_lines_changes_names_the_files_where_it_leaves_them():
    """`combinations` lists each way of making some of a line's changes of directory and not others, for up to
    `CHANGES_READ` changes; a skipped `pushd -n` or `popd -n` leaves the stack as it was."""
    from fixtures.walked import run_files

    from magi.exec.extract import CHANGES_READ, combinations
    line = "false && cd a; cd b; ./x"
    assert [run_files(line, enters=made) for made in combinations(2) or []] == [
        [("./x", "exec")], [("a/x", "exec")], [("b/x", "exec")], [("a/b/x", "exec")]]
    assert run_files("pushd -n a; pushd; ./x", enters=lambda k, _ds: k != 0) == [("${DIRSTACK[1]}/x", "unreadable")]
    assert len(combinations(CHANGES_READ) or []) == 2 ** CHANGES_READ and combinations(CHANGES_READ + 1) is None


def test_an_option_is_read_in_every_spelling_its_tool_reads():
    """`tables.OPTION_SYNTAX`: a list option joined to its value or ending a getopt cluster counts, and so does an
    abbreviated long option where the tool takes prefixes. Single-dash whole words (httpx, ffuf) are no cluster."""
    from fixtures.walked import config_writes, run_files, written_paths
    for line, want in (("curl -sKcfg http://10.0.0.1/", [("cfg", "all")]), ("nmap -iLx -sV", [("x", "all")]),
                       ("xargs -0a hosts.lst curl", [("hosts.lst", "all")]),
                       ("httpx -silent -l hosts.txt", [("hosts.txt", "all")]),
                       ("ffuf -rate 5 -w w.txt -u http://FUZZ/", [("w.txt", "auto")]),          # its list alone
                       ("ffuf -u http://10.0.0.1/FUZZ -rate 5 -w w.txt", []),                   # labels: none
                       ("wget --input=t.txt", [("t.txt", "all")]), ("curl --c c.txt http://10.0.0.1/", [("c.txt", "all")]),
                       ("su --com 'bash x.sh' root", [("x.sh", "shell")]), ("curl -sko out.html -K c http://h/",
                                                                           [("c", "all")])):
        assert run_files(line) == want, (line, run_files(line))
    for line, want in (("sort --out=/tmp/s h", ["/tmp/s"]), ("curl --outp=/tmp/x http://10.0.0.1/", ["/tmp/x"]),
                       ("rsync --out=f a b", [])):
        assert written_paths(line) == want, line
    assert config_writes("cp --target=/etc hosts") == ["/etc"]


def test_ssh_option_assignments_name_no_written_file():
    """`-o` is a setting to ssh, scp and sftp and only-matching to grep, never a file to write."""
    from fixtures.walked import config_writes, written_paths
    line = "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/root/.ssh/known_hosts u@10.0.0.1 id"
    assert config_writes(line, at="/workspace") == [] and written_paths(line) == []
    assert written_paths("scp -vo UserKnownHostsFile=/dev/null a u@10.0.0.1:b") == []
    assert config_writes("grep -o '$2y$[^)]*' dump.sql", at="/workspace") == []
    assert config_writes("curl -o /root/.ssh/known_hosts http://10.0.0.1/") == ["/root/.ssh/known_hosts"]


def test_a_host_inside_a_longer_word_is_read_where_its_row_says_and_nowhere_else():
    """The general forms of a slot (`specs.Slot`): a pattern inside a longer value, a subcommand's own slots, an
    option of several words, a `number` that is no address. An address's suffix up to 32 is its prefix."""
    from fixtures.scope import destinations

    from magi.exec.extract import KNOWN_TLDS
    for line, hosts in (
            ('H=db01; psql "host=$H user=x"', {"db01"}), ("H=vcs01; git clone $H:x/y.git", {"vcs01"}),
            ("NS=ns01; dig @$NS x", {"ns01"}), ('T=dbg01; gdb -ex "target remote $T:1234" ./x', {"dbg01"}),
            ("git fetch origin main:main", set()), ("git show 1234567890", set()), ("docker logs 1684277701", set()),
            ("docker -H box:2375 exec c nc evilbox 80", {"box", "evilbox"}),
            ("nxc smb --put-file a b --shares read dc01 web02", {"dc01", "web02"}),
            ("snmpwalk -c x sw01 1.3.6.1 && nc 1.3.6.1 80", {"sw01", "1.3.6.1"}),
            ("bash testssl.sh web01", {"web01"}), ("bash host files mounted", set()),
            ("curl -H 'Host:x.evil.io' http://10.0.0.1/", {"x.evil.io", "10.0.0.1"}),
            ("printf 'GET / HTTP/1.1\\r\\nHost:x.evil.io\\r\\n\\r\\n' | nc 10.0.0.1 80", {"x.evil.io", "10.0.0.1"}),
            ("curl -H 'X-Forwarded-Host:x.evil.io' http://10.0.0.1/", {"10.0.0.1"}),
            ("nmap 10.0.0.1/80 10.0.0.2/32 10.1.0.0/9", {"10.0.0.1", "10.0.0.2", "10.0.0.0/9"}),
            ("echo 10.0.0.0/08 10.0.1.1/99", {"10.0.0.0/8", "10.0.1.1"})):
        ips, names = destinations(line, set(KNOWN_TLDS), {})
        assert {tok for tok, _ in ips} | set(names) == hosts, line


def test_a_scripts_configuration_writes_are_read_off_its_text_once(monkeypatch):
    """The text is lexed once, ten times the writes follow the changes of directory no more often, and a write under a
    `cd /etc` that may be skipped is still named."""
    from fixtures.walked import config_writes

    from magi.exec.extract import files, shell
    lexed: list[str] = []
    followed: list[str] = []
    lex, directions = shell._lex, files._directions
    monkeypatch.setattr(shell, "_lex", lambda text, *args: lexed.append(text) or lex(text, *args))
    monkeypatch.setattr(files, "_directions", lambda program, cwd: followed.append(cwd.at) or directions(program, cwd))

    def follows(each: int) -> int:
        """How often the changes of a script of five `cd`s, `each` downloads after each, are followed."""
        lines = [line for run in range(5) for line in (f"cd /workspace/run{run}", *(
            f"curl -s -o scans/out_{i:05d}.html http://10.0.0.1/p/{i:05d}" for i in range(each)))]
        script = "\n".join(lines) + "\nfalse && cd /etc; curl -o hosts http://10.0.0.1/h\n"
        lexed.clear()
        followed.clear()
        assert config_writes(script) == ["/etc/hosts"] and lexed == [script]
        return len(followed)
    assert follows(100) == follows(10) > 0
