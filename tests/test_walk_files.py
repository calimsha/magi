"""The files of a line asked of the walk's product (`magi.exec.extract.files`: `run_files`, `written_paths`,
`copied_sources`, `config_writes`)."""
import pytest
from fixtures.walked import pairs

from magi.exec.extract import files, shell
from magi.exec.extract.shell import Combination
from magi.exec.extract.walk import Line


def run_files(line: Line, **reading) -> list[tuple[str, str]]:
    return pairs(files.run_files(line, **reading))

RUN_FILES = [
    ("cd poc && bash run.sh; ./x a; python3 -E tool.py < in.txt",
     [("poc/run.sh", "shell"), ("poc/x", "exec"), ("poc/tool.py", "code")]),
    ("nmap -iL t.txt $(<u.txt); gcc -o x x.c; at -f job now; crontab tab; source env.sh",
     [("u.txt", "all"), ("t.txt", "all"), ("x.c", "auto"), ("job", "shell"), ("tab", "all"), ("env.sh", "shell")]),
    # a line a command is given is a text of its own that starts where the command runs; a looked-up program runs none
    ("eval 'cd b; ./x'; su -c 'bash y.sh' root; command -v ./z", [("b/x", "exec"), ("b/y.sh", "shell")]),
    # under a directory the line does not spell out no file can be read: one a command names as a file is unreadable
    ("cd $D && ./x; cat t.txt | httpx; bash $F; cat $F | crontab -",
     [("$D/x", "unreadable"), ("$D/t.txt", "unreadable"), ("$D/$F", "unreadable")]),
    # of a line that leaves a quote open, and outside every word, what a substitution reads
    ("sh -c \"$(cat x.sh)\" 'open", [("x.sh", "all")]),
    ("cat <<EOF | sh\n$(cat body.txt)\nEOF", [("body.txt", "all")]),
]


@pytest.mark.parametrize(("text", "found"), RUN_FILES)
def test_the_run_files_of_a_line_are_named_from_where_it_starts_each_with_how_it_is_checked(text, found):
    assert run_files(Line(text)) == found


PIPED = [
    ("cat a.sh | sh", [("a.sh", "shell")]),
    ("cat a.sh | sort | sh", [("a.sh", "shell")]),
    ("cat a.sh | python3 -", [("a.sh", "code")]),
    ("cat job | at now", [("job", "shell")]),
    ("cat tab | crontab -", [("tab", "all")]),
    ("cat t.txt | httpx", [("t.txt", "all")]),
    ("cat < a.sh | sh", [("a.sh", "shell")]),
    # every command of a compound writes to the pipe after its close, and each command after one reads it
    ("{ cat a.sh; sort b.sh; } | sh", [("a.sh", "shell"), ("b.sh", "shell")]),
    ("{ cat a.sh; } | { sh; python3; }", [("a.sh", "shell")]),
    ("cat a.sh | { cat | sh; }", [("a.sh", "shell")]),
    # a command that passes some lines on brings its operands too, to a program alone: a list reader reads whole files
    ("cat a.sh | grep id | sh", [("id", "shell"), ("a.sh", "shell")]),
    ("cat a.sh | tee log | sh", [("log", "shell"), ("a.sh", "shell")]),
    ("grep x t.txt | httpx", []),
    # a word is an option's value by its place, not by its text
    ("sort -k 1 1 | nmap -iL -", [("1", "all")]),
    ("sort -k 1 | nmap -iL -", []),
    # its own stdin redirection is read beside the pipe, and a program given its script reads neither
    ("cat a.sh | sh < b.sh", [("b.sh", "shell"), ("a.sh", "shell")]),
    ("cat a.sh | bash x.sh", [("x.sh", "shell")]),
    ("cat a.sh; sh", []),
    ("cat /dev/null | sh", []),
    # a pipe whose reader is no kept command feeds the next command of the list
    ("cat c.sh | > out; sh", [("c.sh", "shell")]),
    ("cat a.sh | 2>&1 | sh", [("a.sh", "shell")]),
    # a file a pass-through command reads under an unspelled directory is unreadable where a program runs it
    ("cd $D && cat a.sh | sh", [("$D/a.sh", "unreadable")]),
    ("cd $D && grep x a.sh | sh", []),
    ("cd $D; cat a.sh | grep id | sh; sort a.sh | sh", [("$D/a.sh", "unreadable")]),
    # an `echo` or a `printf` writes the text of its operands, no file
    ("echo 'id' | sh", []),
    ("printf 'id\\n' | bash", []),
    ("echo 'print(1)' | python3", []),
    ("echo id | at now", []),
    ("{ echo id; cat a.sh; } | sh", [("a.sh", "shell")]),
]


@pytest.mark.parametrize(("text", "found"), PIPED)
def test_a_pipe_brings_the_files_of_each_command_that_writes_to_it_to_the_command_that_reads_it(text, found):
    assert run_files(Line(text)) == found


def test_a_run_file_is_named_under_the_directory_a_reading_of_the_changes_leaves_its_command_in():
    line = Line("cd poc && bash run.sh; (cd b; ./x); ./y")

    def under(made: int) -> tuple[list[tuple[str, str]], list[str]]:
        enters = Combination(made)
        found = run_files(line, at="/w", enters=enters)
        assert enters.changes == 2
        return found, list(enters.met)

    assert under(0) == ([("/w/run.sh", "shell"), ("/w/x", "exec"), ("/w/y", "exec")], [])
    assert under(1) == ([("/w/poc/run.sh", "shell"), ("/w/poc/x", "exec"), ("/w/poc/y", "exec")], ["/w/poc"])
    assert under(2) == ([("/w/run.sh", "shell"), ("/w/b/x", "exec"), ("/w/y", "exec")], ["/w/b"])
    assert under(3) == ([("/w/poc/run.sh", "shell"), ("/w/poc/b/x", "exec"), ("/w/poc/y", "exec")],
                        ["/w/poc", "/w/poc/b"])
    assert run_files(line) == [("poc/run.sh", "shell"), ("poc/b/x", "exec"), ("poc/y", "exec")]


def test_the_written_paths_of_a_line_are_its_redirections_and_what_each_command_writes_itself():
    text = ("echo a > out.txt 2>&1; id | tee 'b c' -a d; curl -so/tmp/e http://x/; x=$(ls > f); bash -c 'id > g'; "
            "echo '$(id > h)'; sort -o i j; ssh -o K=k h; dd of=l; cp m n; echo > \"\"; echo a >&2 >&-")
    found = files.written_paths(Line(text))
    # the redirections of the line first, then those of the substitutions its text spells, a quoted one too, then
    # each command's own; a duplicated descriptor, `ssh -o` and an empty name are no file
    assert found == ["out.txt", "f", "h", "b c", "d", "/tmp/e", "g", "i", "l", "n"]
    assert files.written_paths(Line("echo 'open > f")) is None
    assert files.written_paths(Line("id")) == []


def test_a_runner_named_with_its_version_runs_its_command_as_the_runner_does():
    assert run_files(Line("xargs4 bash x.sh < f; sudo2 bash y.sh")) == [
        ("f", "all"), ("x.sh", "shell"), ("y.sh", "shell")]


def test_the_copied_sources_of_a_line_are_the_operands_a_copier_reads_from_named_where_it_runs():
    text = "cd a && cp x y; cp -t out z w; x=$(mv r s); bash -c 'cd b; rsync -a t h:/u'; echo '$(cp q1 q2)'; cp only"
    line = Line(text)
    # a substitution the text spells is read from where the line starts, and as a command of the line where it runs
    assert files.copied_sources(line) == ["r", "q1", "a/x", "a/z", "a/w", "a/b/t", "a/r"]
    none, both = Combination(0), Combination(3)
    assert files.copied_sources(line, at="", enters=none) == ["r", "q1", "x", "z", "w", "t"] and not none.met
    assert files.copied_sources(line, at="/w", enters=both) == [
        "/w/r", "/w/q1", "/w/a/x", "/w/a/z", "/w/a/w", "/w/a/b/t", "/w/a/r"]
    assert list(both.met) == ["/w/a", "/w/a/b"]          # the line a command runs inline counts its changes from 0
    # a remote's colon stands before any slash
    assert files.copied_sources(Line("rsync -a ./out/14:30.txt d/; rsync -a h:/x d/")) == ["./out/14:30.txt"]
    assert files.copied_sources(Line("cp 'open")) is None
    assert files.copied_sources(Line("cat a > b; dd if=c of=d")) == []


CONFIG_WRITES = [
    # text of the line is no write: an echo of literal words, a cat of such text, tee of it, a command that writes
    # nothing; a redirection that makes no command leaves the pipe's text what it was
    ("echo a > .curlrc; echo $H > .wgetrc; echo a | cat > .netrc; id | cat > .bashrc; cat x > .profile", None,
     ["/w/.wgetrc", "/w/.bashrc", "/w/.profile"]),
    ("echo a | tee .curlrc; tee .wgetrc < f; echo a | 2>&1 | cat > .netrc; : > .zshrc", None, ["/w/.wgetrc"]),
    ("cd /etc && tee -- -x < f && echo a | tee -- -y", None, ["/etc/-x"]),
    ("cp -t /etc/ h; rsync h box:/etc/hosts; rsync h /etc/passwd; ln -s a ~/.netrc; dd of=.wgetrc", None,
     ["/etc/", "/etc/passwd", "~/.netrc", "/w/.wgetrc"]),
    # a relative path is named in every way the changes of directory before its command may go
    ("cd sub; cp h .curlrc; cp h notes.txt", None, ["/w/sub/.curlrc", "/w/.curlrc"]),
    ("cd sub && cd /etc; cp h hosts", None, ["/etc/hosts"]),
    # the changes after the last command that writes are not read; past those read, a path lies anywhere
    ("cp h .curlrc; cd a; cd b; cd c; cd d; cd e; cd f; cd g", None, ["/w/.curlrc"]),
    ("cd a; cd b; cd c; cd d; cd e; cd f; cd g; cp h out.txt; cp h /tmp/x; cp h /etc/hosts", None,
     ["$PWD/out.txt", "/etc/hosts"]),
    # a variable is each value traced, on top of those traced before the line; an untraced one names no configuration
    ("cp h $F; cp h $G", {"F": ("/etc/hosts", "a")}, ["/etc/hosts"]),
    ("F=.curlrc; cp h $F; G=b; cp h $G", None, ["/w/.curlrc"]),
    # a text a command holds is a shell of its own, started where the command runs, its variables its own
    ("bash -c 'cd /etc; cp h hosts'; x=$(cd ~; cp h .curlrc); eval 'F=.netrc; cp h $F'", None,
     ["/etc/hosts", "~/.curlrc", "/w/.curlrc", "/w/.netrc"]),
    ("cd /etc; bash -c 'cp h hosts'", None, ["/etc/hosts"]),
    # a path that climbs out of the home may lie anywhere; one under an unspelled directory names none
    ("cp h ../x; cp h ~/../etc/x; cd $D; cp h out.txt", None, ["~/../etc/x"]),
]


@pytest.mark.parametrize(("text", "env", "found"), CONFIG_WRITES)
def test_the_config_writes_of_a_line_are_what_it_writes_there_from_anything_but_its_own_text(text, env, found):
    assert files.config_writes(Line(text), env, "/w") == found


def test_where_a_line_starts_is_asked_once_and_only_when_it_writes_a_relative_path():
    calls: list[str] = []

    def start() -> str:
        calls.append("asked")
        return "/w"

    assert files.config_writes(Line("cat x > /etc/hosts; cp h ~/.curlrc; id"), None, start) == [
        "/etc/hosts", "~/.curlrc"]
    assert files.config_writes(Line("cp h .curlrc; echo 'open"), None, "/w") == ["/w/.curlrc"] and calls == []
    assert files.config_writes(Line("cd a; cp h .curlrc; cd b && cp h .netrc"), None, start) == [
        "/w/a/.curlrc", "/w/.curlrc", "/w/a/b/.netrc", "/w/.netrc", "/w/a/.netrc", "/w/b/.netrc"]
    assert calls == ["asked"]
    # from a start no caller knows, a path that climbs above it may lie anywhere
    assert files.config_writes(Line("cp h ../x; cd $D; cp h out.txt"), None, "") == ["$PWD/../x"]


def test_a_line_starts_where_each_reading_of_the_lines_before_it_leaves_the_shell():
    """`config_writes` names relative writes from where the lines before (`after`) may leave the shell; with more
    directory changes than are read, a path lies anywhere (`$PWD`)."""
    before = Line("cd a; (cd b); cd c | cat\npushd /etc")
    assert before.leaves() == "/etc" and before.leaves(Combination(0b011), "/w") == "/w/a"
    assert files.config_writes(Line("cp h hosts"), None, "/w", before) == ["/etc/hosts"]
    assert files.config_writes(Line("cd keys; cp k config"), None, "/w", Line("false && cd ~/.ssh")) == ["~/.ssh/config"]
    assert files.config_writes(Line("cd d && cp h .curlrc"), None, "/w", Line("cd /opt")) == [
        "/opt/d/.curlrc", "/w/.curlrc", "/opt/.curlrc", "/w/d/.curlrc"]
    assert files.config_writes(Line("cp h ../x"), None, "", Line("cd d")) == ["$PWD/../x"]
    many = Line("; ".join(["cd a"] * shell.CHANGES_READ))
    assert files.config_writes(Line("cd b; cp h out.txt"), None, "/w", many) == ["$PWD/out.txt"]
    assert files.config_writes(Line("cp h out.txt"), None, "/w", many) == []


def test_the_files_of_a_line_are_read_off_one_lex_of_it_and_of_each_text_it_holds(monkeypatch):
    lexed: dict[str, int] = {}
    lex = shell._lex

    def counted(text, *args):
        lexed[text] = lexed.get(text, 0) + 1
        return lex(text, *args)

    monkeypatch.setattr(shell, "_lex", counted)
    text = "cd a && bash -c 'cd b; cp h .curlrc; ./x' > out.txt; x=$(cat f | sh); cp $(cat g) /etc/hosts"
    line = Line(text)
    for made in (None, Combination(), *(shell.combinations(line.changes) or [])):
        assert run_files(line, at="/w", enters=made)
        assert files.copied_sources(line, at="/w", enters=made)
    assert files.written_paths(line) == ["out.txt", ".curlrc", "/etc/hosts"]
    assert files.config_writes(line, {"H": ("a",)}, "/w") == ["/w/a/b/.curlrc", "/w/.curlrc", "/etc/hosts"]
    # the line, the line `bash -c` runs and each substitution: every answer under every reading read them once
    assert lexed == dict.fromkeys([text, "cd b; cp h .curlrc; ./x", "cat f | sh", "cat g"], 1)


def test_what_a_consumer_does_to_a_files_answer_changes_no_later_answer_for_the_line():
    text = "cd poc && cat a.sh | sh > out.txt; cp x .curlrc"
    line = Line(text)
    commands = line.itself.commands
    asked = (lambda: run_files(line), lambda: files.written_paths(line), lambda: files.copied_sources(line),
             lambda: files.config_writes(line))
    first = [ask() for ask in asked]
    assert first == [[("poc/a.sh", "shell")], ["out.txt", ".curlrc"], ["poc/x"], ["poc/.curlrc", ".curlrc"]]
    for answer in first:
        assert answer is not None
        answer.clear()
    assert [ask() for ask in asked] == [[("poc/a.sh", "shell")], ["out.txt", ".curlrc"], ["poc/x"],
                                        ["poc/.curlrc", ".curlrc"]]
    assert line.itself.commands is commands and line.runs() == Line(text).runs()


def _nested(line: str, depth: int) -> str:
    """`line` held `depth` texts deep, each text the line a shell runs and a substitution of that shell's word."""
    for _ in range(depth):
        line = f'bash -c "$({line})"'
    return line


def test_a_text_many_commands_reach_is_answered_once_for_each_directory_it_starts_in(monkeypatch):
    held = "cd d && cp a .curlrc > c; ./x"
    shallow = _nested(held, 5)
    line = Line(shallow)
    assert files.written_paths(line) == ["c", ".curlrc"]
    assert files.copied_sources(line) == ["d/a"]
    assert run_files(line) == [("d/x", "exec")]
    assert files.config_writes(line, None, "/w") == ["/w/d/.curlrc", "/w/.curlrc"]
    # sixteen texts deep each text is reached in more ways than can be read one by one: each is read once
    read: list[tuple[str, str]] = []
    placed = files._placed
    monkeypatch.setattr(files, "_placed", lambda line, text, enters, at: read.append((text, at)) or placed(
        line, text, enters, at))
    deep = Line(_nested(held, 16))
    asked = Combination()
    assert files.written_paths(deep) == ["c", ".curlrc"]
    assert len(read) == len(set(read)) <= 3 * 16         # a few texts at each depth, none of them twice
    del read[:]
    every = files.each_write(deep)                       # a write counted once for each text, never once per way in
    assert every is not None and every.count("c") == 1 and len(every) <= 4 * 16
    del read[:]
    assert files.copied_sources(deep, at="/w", enters=asked) == ["/w/d/a"]
    assert len(read) == len(set(read)) <= 3 * 16
    del read[:]
    assert run_files(deep, at="/w", enters=asked) == [("/w/d/x", "exec")]
    assert len(read) == len(set(read)) <= 3 * 16
    assert list(asked.met) == ["/w/d"] and asked.changes == 1
    wrote: list[str] = []
    writes = files._Writes._read
    monkeypatch.setattr(files._Writes, "_read", lambda self, text: wrote.append(text) or writes(self, text))
    assert files.config_writes(deep, None, "/w") == ["/w/d/.curlrc", "/w/.curlrc"]
    assert len(wrote) == len(set(wrote)) <= 3 * 16
