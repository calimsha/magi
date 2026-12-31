"""The tool rows (`exec/extract/specs`): what the tables computed from them may not gain or lose, and each row's examples,
read through today's readers (`facts`)."""
import re
import shlex
from typing import cast, get_args

import pytest
from fixtures.walked import pairs

from magi.exec.extract import readings, specs
from magi.exec.extract import tables as T
from magi.exec.extract.acts import KINDS, acts
from magi.exec.extract.arguments import lowers
from magi.exec.extract.assembly import found
from magi.exec.extract.files import run_files, written_paths
from magi.exec.extract.resolve import resolve, row, slots
from magi.exec.extract.session import remote_shell, shell_changes
from magi.exec.extract.shell import command_name
from magi.exec.extract.tables import (
    Reader,
)
from magi.exec.extract.walk import walk
from magi.mcp import noiseguard

# --- the commands a table computed from the rows may not gain, or lose, unseen ---------------------------------------
MENTION_TOOLS = frozenset({"echo", "printf", "grep", "egrep", "fgrep", "rg", "cat", "less", "tcpdump", "head", "tail",
                           "wc", "which", "whereis", "type", "command", "sort", "uniq", "cut", "tr", "ls", "find",
                           "sed"})
FILE_DB_CLIENTS = frozenset({"sqlite3", "sqlite"})
INLINE_RUNNERS = frozenset({"su", "runuser", "script", "flock", "tmux", "screen", "env", "watch", "cmd",
                            "eval", "trap", "sg", "git", "sh", "bash", "codeql",
                            "nc", "ncat", "netcat", "pwncat", "pwncat-cs", "pwncat.py", "socat",
                            "afl-fuzz", "sox", "play", "rec",
                            "rbash", "zsh", "ksh", "dash", "ash", "mksh", "fish", "csh", "tcsh"})
INLINE_FIRST_POSITIONAL = dict.fromkeys(("node", "nodejs", "bun"), 0)
PASS_THROUGH = frozenset({"cat", "tac", "sort", "uniq"})
CRACKERS = frozenset({"hydra", "medusa", "ncrack", "patator", "patator.py", "crowbar"})     # the noise guard's own
NAMED = 795                                         # commands the rows name, at the least: a tool added changes nothing here


def test_no_command_joins_those_whose_words_are_mentions_or_whose_deletes_stay_in_the_pod():
    """Each is read more loosely than another command: a host it prints is no contact, a statement it reads acts on a file."""
    assert T.MENTION_TOOLS <= MENTION_TOOLS and T.FILE_DB_CLIENTS <= FILE_DB_CLIENTS


def test_no_command_a_check_reads_more_closely_is_lost():
    """A command that leaves its table is read as any other: the line it runs, the list it passes on or the guesses it makes go unseen."""
    assert T.INLINE_RUNNERS >= INLINE_RUNNERS and T.PASS_THROUGH >= PASS_THROUGH and noiseguard.CRACKERS >= CRACKERS
    assert T.INLINE_FIRST_POSITIONAL.items() >= INLINE_FIRST_POSITIONAL.items()


def test_no_row_is_lost():
    """A row's examples go with its file, so nothing else fails: the hosts its command names are then not read."""
    names = sum(len(r.names) for r in specs.rows())
    assert names >= NAMED, f"the rows name {names} commands: a row went. A tool taken out on purpose lowers NAMED"


def test_a_directory_with_no_row_is_refused(tmp_path):
    with pytest.raises(ValueError, match=str(tmp_path)):
        specs.load(tmp_path)


def test_the_rows_load_and_name_each_command_once(tmp_path):
    assert len(specs.by_name()) == sum(len(r.names) for r in specs.rows())
    (tmp_path / "a.yaml").write_text("names: [x]\noptions:\n  -1: {kind: text}\n")
    with pytest.raises(ValueError, match="no string"):
        specs.load(tmp_path)
    (tmp_path / "a.yaml").write_text("names: [x]\noptions:\n  -a: {kind: text}\noptions:\n  -b: {kind: text}\n")
    with pytest.raises(ValueError, match="(?s)a.yaml.*duplicate key 'options'"):
        specs.load(tmp_path)
    (tmp_path / "a.yaml").write_text("names: [x]\noptions:\n  -a: {kind: text}\n  -a: null\n")
    with pytest.raises(ValueError, match="(?s)a.yaml.*duplicate key '-a'"):
        specs.load(tmp_path)
    (tmp_path / "a.yaml").write_text("names: [x\n")
    with pytest.raises(ValueError, match="a.yaml"):
        specs.load(tmp_path)
    (tmp_path / "a.yaml").write_bytes(b"names: [\xff]\n")
    with pytest.raises(ValueError, match="a.yaml"):
        specs.load(tmp_path)
    (tmp_path / "a.yaml").write_text("names: [x]\nfacts: []\n")
    with pytest.raises(ValueError, match="a.yaml"):
        specs.load(tmp_path)
    (tmp_path / "a.yaml").write_text("names: [x]\noperands:\n  - {kind: hostname}\n")
    with pytest.raises(ValueError, match="a.yaml"):
        specs.load(tmp_path)


# --- the row test --------------------------------------------------------------------------------------------------
def facts(line: str) -> dict[str, object]:
    """What the readers give for `line` on an exec call: contacts, mentions (ADR-0040: named, linked, aside), files
    by how, commands run, the classes of its invocations, what it does to the terminal, and what it does where (`acts`) and
    to which accounts."""
    line_ = walk(line)
    read = found(line_, Reader.EXEC, None, set())
    did = acts(line_, lambda: read.contacts)
    contacts, *apart = ({t for t, _ in ips}.union(hosts) for ips, hosts in (read.reached, read.named, read.linked, read.aside))
    mentions = set[str]().union(*apart)
    files: dict[str, tuple[str, ...]] = {}
    for path, how in pairs(run_files(line_)):
        files[how] = (*files.get(how, ()), path)
    if written := written_paths(line_):
        files["written"] = tuple(written)
    runs = [i.name for c in line_.runs() or [] for i in resolve(c.words)]
    return {"contacts": tuple(sorted(contacts)), "mentions": tuple(sorted(mentions)), "files": files,
            "runs": tuple(dict.fromkeys(runs)),
            "classes": {c for i in line_.invocations() for c in get_args(specs.Class) if i.classed(c)},
            "pane": "remote" if remote_shell(line_) else "changed" if shell_changes(line_) else "kept",
            "acts": {(a.kind, a.where) for a in did}, "subjects": tuple(dict.fromkeys(name for a in did for name in a.on))}


EXAMPLES = [(r.names[0], k, e) for r in specs.rows() for k, e in enumerate(r.examples)]


@pytest.mark.security
@pytest.mark.parametrize(("tool", "k", "example"), EXAMPLES, ids=[f"{t}-{k}" for t, k, _ in EXAMPLES])
def test_row_example_yields_its_facts(tool, k, example):
    got = facts(example.line)
    if example.contacts is not None:
        assert got["contacts"] == tuple(sorted(example.contacts))
    if example.mentions is not None:
        assert got["mentions"] == tuple(sorted(example.mentions))
    if example.files is not None:
        assert got["files"] == example.files
    if example.runs is not None:
        assert got["runs"] == example.runs
    if example.classes is not None:
        assert got["classes"] == set(example.classes)
    if example.pane is not None:
        assert got["pane"] == example.pane
    if example.acts is not None:
        assert got["acts"] == {(kind, where) for kind, places in example.acts.items() for where in places}
    if example.subjects is not None:
        assert got["subjects"] == example.subjects


def _again(line: str) -> dict[str, str]:
    """`line` as a runner that takes a command line hands it to a shell and, where it opens with a command, behind a
    runner that takes the command's words and with its command word quoted or written by its path."""
    word = next((c.words[0] for c in walk(line).runs() or [] if c.words), "")
    forms = {"behind a shell's string": f"bash -c {shlex.quote(line)}"}
    if f"{line} ".startswith(f"{word} ") and "=" not in word and word != "read":   # `read` is the line's own shell's alone
        forms |= {"behind a runner": f"proxychains4 -q {line}", "its command quoted": f'"{word}"{line[len(word):]}'}
        if "/" not in word:
            forms["its command by path"] = f"/usr/bin/{line}"
            file = f"python3 /opt/x/{line}"
            if len(resolve(file.split())) > 1:               # neither a shell's own command nor an interpreter
                forms["its command an interpreter's program file"] = file
    return forms


@pytest.mark.parametrize(("tool", "k", "example"), EXAMPLES, ids=[f"{t}-{k}" for t, k, _ in EXAMPLES])
def test_row_example_is_read_no_lower_behind_a_runner_or_under_another_spelling_of_its_command(tool, k, example):
    """S4: nothing is lost behind a runner or a quoted or pathed command word.
    A form may read higher: a mention of the plain line may be a contact there."""
    def named(got: dict[str, object], *keys: str) -> set[str]:
        return {str(t).strip("'\"\\") for key in keys for t in cast(tuple[str, ...], got[key])}
    alone = facts(example.line)
    for form, line in _again(example.line).items():
        got = facts(line)
        assert named(alone, "contacts") <= named(got, "contacts"), form
        assert named(alone, "contacts", "mentions") <= named(got, "contacts", "mentions"), form
        files, there = (cast(dict[str, tuple[str, ...]], x["files"]) for x in (alone, got))
        assert all(set(paths) <= set(there.get(how, ())) for how, paths in files.items()), form
        assert cast(set[str], alone["classes"]) <= cast(set[str], got["classes"]), form
        assert cast(set[tuple], alone["acts"]) <= cast(set[tuple], got["acts"]), form


@pytest.mark.parametrize("args", [
    "-oN evil.io dbhost", "-iL hosts.txt", "-p 80 --script-args evil.io 10.9.9.9", '"$(cat hosts)"', "x > /etc/hosts"])
@pytest.mark.parametrize("script", ["python3 /workspace/nmap.py", "python3 nmap.py", "ruby /workspace/nmap.rb",
                                    "perl /workspace/nmap.pl", "java -jar /workspace/nmap.jar"])
def test_a_script_that_carries_a_tools_name_is_read_as_that_tool_and_no_lower_than_as_a_script(script, args):
    """The pod may hold another program under that name, so the tool's row only adds."""
    plain, got = facts(f"{script.replace('nmap', 'mine')} {args}"), facts(f"{script} {args}")
    named = {*cast(tuple, plain["contacts"]), *(["dbhost"] if "dbhost" in args else [])}
    assert named <= set(cast(tuple, got["contacts"]))
    files = {(how, p.replace("nmap", "mine")) for how, ps in cast(dict, got["files"]).items() for p in ps}
    assert files >= {(how, p) for how, ps in cast(dict, plain["files"]).items() for p in ps}
    assert ("all", "hosts.txt") in files or "hosts.txt" not in args
    runs = cast(tuple, plain["runs"])
    assert got["runs"] == (runs[0], "nmap", *runs[1:])
    for other in ("read", "source", "perl", "bash"):
        assert facts(f"{script.replace('nmap', other)} {args}")["runs"] == runs


def test_every_row_has_an_example():
    assert [r.names[0] for r in specs.rows() if not r.examples] == []


def test_no_row_says_nothing_in_silence():
    """What the loader takes as it stands, and a reader would only miss: a command of no name, a pattern that does not
    compile, a source in a language no reader knows and no row, an example that states no fact or holds no command of its row."""
    languages = readings._LANGUAGES.keys() | {r.language for r in specs.rows()}
    for r in specs.rows():
        assert all(n.strip() for g in (r, *r.variants) for n in g.names), r.names
        for s in r.slots():
            assert s.language is None or s.language in languages, r.names
        for rx in (r.pattern, *(x for s in r.slots() for x in (s.matches, s.keyword)),
                   *(rx for g in (r, *r.variants) for c in g.classes if isinstance(c, specs.Conditional)
                     for rx in (c.when.first, c.when.every, *c.when.valued.values())),
                   *(x.when.first for x in r.reaches)):
            assert rx is None or rx.compiled(), r.names
        for e in r.examples:
            assert e.model_dump(exclude={"line"}, exclude_none=True), e.line
            assert r.language or any(row(command_name(w)) is r for i in walk(e.line).invocations() for w in i.words), e.line


def test_every_act_a_row_tells_stands_in_an_example_that_tells_it():
    """A class nobody has shown may rest on an option or a word its tool does not have. One behind a worse one that the tool is
    in outright is never told."""
    told = {(id(row(a.tool)), a.kind) for r in specs.rows() for e in r.examples if e.acts
            for line in [walk(e.line)] for a in acts(line, lambda line=line: found(line, Reader.EXEC, None, set()).contacts)}
    assert [(r.names[0], kind) for r in specs.rows() for n, kind in enumerate(KINDS)
            if any(g.under(kind) for g in (r, *r.variants)) and not any(map(r.has, KINDS[:n])) and (id(r), kind) not in told] == []


# of these the words that open the line say which of many commands it is, and one behind an option that no row lists may be its value
BY_THEIR_ORDER = frozenset({"aws", "az", "gcloud", "mysqladmin"})


def test_an_option_that_no_row_lists_hides_no_stop_and_no_destruction_behind_it():
    """Nor does one make it another kind of act, or an act of the pod's own."""
    for r in specs.rows():
        option = "--zz=1" if r.by == "flags" else "--zz"
        command = re.compile(rf"(?<![\w/.-])({'|'.join(map(re.escape, r.names))})(?=\s)", re.IGNORECASE)
        for e in r.examples if not r.language and not BY_THEIR_ORDER.intersection(r.names) else ():
            told = {a for a in cast(set[tuple[str, str]], facts(e.line)["acts"]) if a[0] in ("destroyer", "stopper")}
            line = command.sub(rf"\1 {option}", e.line)
            assert told <= cast(set[tuple[str, str]], facts(line)["acts"]), line


def test_every_option_that_lowers_its_value_stands_in_an_example_that_mentions_it():
    """An option nobody has shown lowering is a `setting`. Mention tools are exempt: all they name has one tier."""
    shown = {id(a.slot) for r in specs.rows() for e in r.examples for i in walk(e.line).invocations()
             if row(i.invocation.name) is r for a in slots(i.invocation.name, i.args)
             if a.index < 0 and any(m in i.args[w] for w in a.words for m in e.mentions or ())}
    assert [(r.names[0], o) for r in specs.rows() if not T.MENTION_TOOLS.intersection(r.names)
            for g in (r, *r.variants) for o, s in g.options.items()
            if s is not None and s.value and lowers(s) and id(s) not in shown] == []
