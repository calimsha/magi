"""The walk's product (`magi.exec.extract.walk`): what one read of a line text leaves, and that it is one read."""
import itertools
import re

import pytest

from magi.exec.extract import files, shell, walk
from magi.exec.extract.arguments import Arg, Exact, arguments
from magi.exec.extract.shell import Combination, literal_text
from magi.exec.extract.signals import Process, signalled
from magi.exec.extract.specs import by_name
from magi.exec.extract.trace import ARGS_LATER
from magi.exec.extract.walk import Line, split_text

HEREDOC = "cat <<EOF | sh\nnc evilbox 80\nEOF"
LINES = [
    "curl -x 1684''27770:80 http://portal.acme.test/",
    'H=evilbox; bash "-c" "nc $H 80"',
    HEREDOC,
    "cd poc && ./run.sh 2>err.log | tee out.txt; (cd /tmp; nmap -oN scan -sI zombie 10.0.0.1) &",
    "echo a \\\n  b # nc evilbox 80\nssh -o ProxyJump=jump u@box.in.test 'sudo id' 2>&1 >/dev/null",
    "x=$(cd a; cat f) eval 'cd b' ; cat <(ls) > \"o ut\" <<< $H",
    "python3 - <<'EOF' arg\nimport os\nEOF\nsudo -u root xargs -n 1 sh -c 'nc $0 80' < hosts",
    "for h in a b; do if nc $h 80; then echo up; fi; done < list; { case $x in a) ls;; esac; }",
    "nc 10.0.0.1 80 'open quote",
    "",
]


def _args(c: walk.Command) -> tuple[Arg, ...] | None:
    """The arguments of `c` as its row reads them; None where no row lists its flags."""
    row = by_name().get(c.name)
    source = Exact(c.argv, c.word + 1, [w.text for w in c.words])
    return tuple(arguments(c.name, row, source)) if row is not None and row.by == "flags" else None


def _uncovered(text: str, spans) -> str:
    """The characters of `text` no span of `spans` covers, each left where it stands, the others blanked."""
    left = list(text)
    for start, end in spans:
        left[start:end] = " " * (end - start)
    return "".join(left)


@pytest.mark.parametrize("text", LINES)
def test_both_cuts_of_a_text_are_its_own_slices_and_leave_out_only_what_no_reader_reads(text):
    line = Line(text)
    tokens = line.itself.tokens
    assert all(text[t.span[0]:t.span[1]] == t.text for t in tokens)
    assert all(a.span[1] <= b.span[0] for a, b in itertools.pairwise(tokens))
    # the exact cut leaves out blanks, a line continuation, the fd number of a redirection and the line that ends a
    # here-doc
    ends = [(t.span[1], t.here.past) for t in tokens if t.here is not None]
    assert re.fullmatch(r"(?:\s|\\\n|\d+(?=\s*$|\s))*", _uncovered(text, [*(t.span for t in tokens), *ends]))


@pytest.mark.parametrize("text", LINES)
def test_a_commands_words_redirections_and_arguments_are_read_off_its_tokens(text):
    part = split_text(text)
    for c in part.commands:
        assert c.argv == tuple(shell.unquote(w.text) for w in c.words)
        assert all(w in part.tokens and c.span[0] <= w.span[0] and w.span[1] <= c.span[1] for w in c.words)
        assert all(text[r.span[0]:r.span[1]] in [t.text for t in part.tokens] for r in c.redirections)
        assert c.lead <= c.word <= len(c.words)
        assert c.name == (shell.command_name(c.argv[c.word]) if c.word < len(c.words) else "")
        args = _args(c)
        for arg in args or ():
            assert all(c.word < k < len(c.words) for k in arg.words)
            assert arg.literal == all(literal_text(c.words[k].text) for k in arg.words)
            held = c.argv[arg.words[-1]]
            assert arg.value is None or arg.value == held or (len(arg.words) == 1 and held.endswith(arg.value))
        used = {k for arg in args or () for k in arg.words}
        assert args is None or used == {k for k in range(c.word + 1, len(c.words)) if c.argv[k] != "--"}


def test_a_command_knows_the_compounds_open_around_it():
    text = ("if a; then ( b; c ) ; fi; for x in 1; do { d; case $x in y) e;; esac; }; done; until g; do h; done; "
            "select s in 1; do i; done; f")
    assert [(c.argv[-1], c.inside) for c in split_text(text).commands] == [
        ("a", ("if",)), ("then", ("if",)), ("b", ("if", "(")), ("c", ("if", "(")), ("fi", ()), ("1", ("for",)),
        ("d", ("for", "{")),
        ("y", ("for", "{", "case")), ("e", ("for", "{", "case")), ("esac", ("for", "{")), ("}", ("for",)),
        ("done", ()), ("g", ("until",)), ("h", ("until",)), ("done", ()), ("1", ("select",)), ("i", ("select",)),
        ("done", ()), ("f", ())]


def test_a_command_writes_to_the_pipe_after_it_or_after_the_compound_it_stands_in():
    text = "(echo a; echo b > f; echo c >&2; cd d) | sh; { echo e; } |& cat; echo g | cat"
    pipes = [None if c.pipe is None else text[:c.pipe].count("|") for c in split_text(text).commands]
    assert pipes == [0, None, None, None, None, 1, 1, None, 2, None]     # which `|` of the text, counted from 0
    assert [text[c.pipe:c.pipe + 2] for c in split_text(text).commands if c.pipe is not None][1] == "|&"
    # `to`: how many places further on in the list the command reading this one's pipe stands (0: none does)
    assert [c.to for c in Line(text).runs() or []] == [4, 0, 0, 0, 0, 2, 1, 0, 1, 0]


def test_an_open_quote_leaves_the_commands_before_the_word_that_opens_it():
    part = split_text("H=a; cat <<EOF; nc $H \"80\nbody\nEOF\n")
    assert part.open and [c.argv for c in part.commands] == [("H=a",), ("cat",), ("nc", "$H")]
    assert part.commands[1].redirections[0].fed == ""    # its body starts after the open word
    assert Line(part.text).runs() is None and Line(part.text).where()(0) == "$PWD"


def test_a_here_doc_taken_out_is_placed_in_the_line():
    text = "H=a; cat > run.sh <<EOF\nnc $H 80 $(id)\nEOF\nx=$(python3 - <<'PY'\nprint(1)\nPY\n); bash -s <<-E\n\tid\n\tE\n"
    first, second, third = Line(text).heredocs()
    assert (first.path, first.runs, first.body, first.commands, first.expands, first.kept) == (
        "run.sh", "", "nc $H 80 $(id)\n", "id", True, "cat > run.sh")
    assert text[first.span[0]:first.span[1]] == " cat > run.sh <<EOF\nnc $H 80 $(id)\nEOF\n"
    assert text[first.at:].startswith("nc $H 80")
    assert (second.runs, second.body, second.expands, text[second.span[0]:second.span[1]]) == (
        "python3", "print(1)\n", False, "python3 - <<'PY'\nprint(1)\nPY\n")
    assert (third.runs, third.body, third.kept, text[third.span[1]:]) == ("bash", "id\n", "bash -s", "")


def test_where_a_command_runs_follows_the_changes_of_directory_a_reading_makes():
    line = Line("cd a && ./x; (cd b; ./y); eval 'cd c'; ./z $(cd d; pwd)")
    assert line.changes == 4
    assert [(c.words[0], c.at) for c in line.runs(at="w") or ()][1:6:2] == [("./x", "w/a"), ("./y", "w/a/b"), ("./z", "w/a/c")]
    assert [c.at for c in line.runs() or ()][-1] == "a/c/d"   # the substitution's own command, after the line's
    skipped = line.where(Combination(0b1110))
    assert [skipped(line.text.index(name)) for name in ("./x", "./y", "./z")] == ["", "b", "c"]


def test_what_a_consumer_does_to_an_answer_changes_no_later_answer_for_the_text():
    text = "cd a && ./x < in; eval 'cd b'; ./y $(cat f)"
    first = walk.walk(text).runs()
    assert first is not None
    kept = [(list(c.words), list(c.stdin), c.joiner, c.at) for c in first]
    for c in first:
        c.words.append("nc")
        c.stdin.clear()
    first.clear()
    assert [(c.words, c.stdin, c.joiner, c.at) for c in walk.walk(text).runs() or ()] == kept
    assert walk.walk(text).where()(len(text)) == "a/b"


def test_a_text_derived_from_a_line_is_read_once_and_kept_on_the_line_it_came_from():
    """`Line.of` drops NUL bytes as `walk` does, and gives one product per derived text of a line, not shared with
    another line."""
    line = Line("bash -c 'nc a 1'; ./x")
    held = line.of("nc a 1")
    assert line.of("nc a 1") is held and held.of("id") is line.of("id")
    assert line.of(line.text) is line and held.of(line.text) is line and held.of(held.text) is held
    assert held.itself == Line("nc a 1").itself and held.runs() == Line("nc a 1").runs()
    assert line.of("nc a\x00b 1").text == "nc ab 1" and line.of("nc a\x00b 1") is line.of("nc ab 1")
    assert Line(line.text).of("nc a 1") is not held


def test_a_line_closed_where_a_quote_is_left_open_is_a_product_the_line_holds():
    """`Line.closed` is the line up to the word that leaves a quote open, derived from the line (`Line.of`), whose
    commands are the line's; a line that leaves none open is itself."""
    for text, read in (('bash x.sh\necho "open', "bash x.sh\necho "), ("echo $(date", "echo "), ("'open", ""),
                       ("a; echo 'b\nc' d; echo it's e", "a; echo 'b\nc' d; echo "), ("echo `x", "echo ")):
        line = Line(text)
        assert line.closed is line.of(read) and line.closed.text == read, text
        assert [c.argv for c in line.closed.itself.commands] == [c.argv for c in line.itself.commands], text
    for text in ("", "echo 'a\nb' \"c\" $(d)", HEREDOC, "echo it\\'s"):
        line = Line(text)
        assert line.closed is line


def test_a_line_without_its_here_doc_bodies_is_a_product_the_line_holds_with_the_bodies_placed_in_it():
    """`Line.rest` leaves out the bodies of the here-docs it takes out and places each where its line ends; a piped
    here-doc stays command text."""
    text = "cat > f <<'EOF'\nnc a 1\nEOF\nH=b; python3 - <<EOF\nprint('$(id)')\nEOF\nid"
    line = Line(text)
    rest, docs = line.rest()
    assert line.rest()[0] is rest and rest is line.of(rest.text)
    assert rest.text == "cat > f\nH=b;python3 -\nid"
    assert [(d.path, d.runs, d.body, d.commands, d.expands) for d in docs] == [
        ("f", "", "nc a 1\n", "", False), ("", "python3", "print('$(id)')\n", "id", True)]
    assert [rest.text[:d.at] for d in docs] == ["cat > f\n", "cat > f\nH=b;python3 -\n"]
    plain = Line("cat <<EOF | sh\nnc a 1\nEOF")                  # a piped here-doc stays command text
    assert plain.rest() == (plain, ())


# ---------------------------------------------------------------------------------------------- the variables

@pytest.mark.parametrize("before", [
    r"printf $'it\'s done\n';", "v=$(id   # don't follow redirects\n)\n", "v=$(cat <<EOF\nIt's a test )\nEOF\n)\n",
    "v=\"$(cat <<'EOF'\nIt's (a \"test\nEOF\n)\"\n", "v=$(cat <<EOF\nIt's\nEOF)\n", "(( mask = 1 << bits ))\n",
    "for ((i=0; i<(1<<n); i++)); do echo $i; done\n", "v=$(( 1 << n ))\n", "cat > f <<EOF\r\nhi\r\nEOF\r\n",
    "echo 'a'\\$'b\\';", "v=$(( 1 << n\n))\n", "v=$(( ((1 + 2)) << 2\n + 3 ))\n", "v=$( (( y << 2 ))\necho $y )\n"])
def test_what_bash_ends_the_cut_ends_and_the_command_after_it_is_read(before):
    """S4: a quote, a comment, a here-doc and an arithmetic `<<` end where bash ends them, so none hides the command
    after it from the readers."""
    part = split_text(f"{before} nc evilbox 80")
    assert not part.open and part.commands[-1].argv == ("nc", "evilbox", "80")


def test_the_command_a_substitution_in_arithmetic_runs_is_read():
    texts = walk.walk("echo $(( $(nc evilbox 80) + (1 << 2) ))").texts
    assert [h.text for h in texts if h.how == "substitution"] == ["nc evilbox 80"]


ENVS = [{}, ARGS_LATER, {"H": ("10.0.0.1", "evilbox"), "T": ("box.in.test",), "1": ("a",), "@": ("a", "b")}]


@pytest.mark.parametrize(("text", "held"), [
    ("export H=evilbox", ("evilbox",)),
    ("'export' H=evilbox", ("evilbox",)),                # the builtin bash runs, however its name is quoted
    ("command builtin export H=evilbox", ("evilbox",)),
    ("H=$(cat hosts)", ()),                              # a file's content: checked on its own, traced to no value
    ("read H < hosts", ()),
    ("H=$(mktemp -d)", ("/tmp/XXXXXXXXXX",)),            # a new path, known by its place
    ("T=/srv/t; H=\"$(mktemp -qd \"$T/a.XXX\" 2>/dev/null)\"", ("/srv/t/a.XXX",)),
    ("H=`/usr/bin/mktemp --suffix .sh a.XXX`", ("./a.XXX",)),
    ("H=$(mktemp -dp /srv)", ("/srv/XXXXXXXXXX",)),
    ("H=$(mktemp -d --tmpdir=/srv a.XXX)", ("/srv/a.XXX",)),
    ("H=$(mktemp -d --tmpdir a.XXX)", ("/tmp/a.XXX",)),
    ("H=$(mktemp -t a.XXX -p /srv)", ("/srv/a.XXX", "/tmp/a.XXX")),
    ("export TMPDIR=/srv; H=$(mktemp)", ("/srv/XXXXXXXXXX",)),
    ("export TMPDIR=$X; H=$(mktemp)", None),
    ("if x; then TMPDIR=/srv; fi; H=$(mktemp)", None),
    ("H=$(TMPDIR=$X mktemp)", None),
    (". ./env.sh; H=$(mktemp)", None),
    ("H=$(mktemp -d $X)", None),
    ("T='-p /srv'; H=$(mktemp -d $T)", None),
    ("H=$(mktemp --new /srv)", None),
    ("H=$(ssh h mktemp -d)", None),
    ("H=$(cd /srv && mktemp -d a.XXX)", None),
    ("read T H <<< 'a evilbox b'", ("evilbox b",)),
    ("H=c; for H in a b; do :; done; H=${H:-d}.x", ("c.x", "a.x", "b.x", "d.x")),
    ("H=a; true && H=b", ("a", "b")),
    ("H=a; (H=b)", ("a", "b")),
    ("H=a; echo x | H=b", ("a", "b")),
    ("H=a; { H=$(id); }", None),
    ("H=a; if x; then y; H=b; else z; H=c; fi", ("a", "b", "c")),
    ("if x; then y; H=b; fi", None),
    ("H=$(id)", None),
    ("H=a env", None),
    ("H=a; H+=b", None),
    ("H=a; H=(b c); nc $H 80", ("b", "c")),              # an array: the values of all its elements
    ("H=(a); H+=(b c{1,2})", ("a", "b", "c1", "c2")),
    ("H+=(b)", ("b",)),                                  # what it held is not known: the values given are still read
    ("H=a; H[1]=b", ("a", "b")),
    ("H=(a); true && H=(b)", ("a", "b")),
    ("declare -a H=([0]=a [1]=b)", ("a", "b")),
    ("H=(a $(cat hosts))", ("a",)),
    ("H=(a); H=()", ()),
    ("H=(\n a # one\n b\n)", ("a", "b")),
    ("H=(a b); H=${H[1]}x${H[@]:-c}", ("axa", "axb", "axc", "bxa", "bxb", "bxc")),
    ("H=(a $(id))", None),
    ("H=(a); H[0]+=b", None),
    ("H=(a); declare -A H=([k]=b)", None),
    ("H=(a); read -a H <<< 'b c'", None),
    ("H=(a; b)", None),
    ("H=(a b); H=${H[@]:1}", None),
    ("H=c; for T in a; do { A=(x); }; H=$T; done", ("c", "a")),     # the `{` before an array opens its group
    ("H=a; declare -a H=b", None),
    ("H=a; unset H", None),
    ("H=a; printf -v H x", None),
    ("H=a; read H", None),
    ("H=a; read H <<<", ("",)),
    ("H=a; mapfile H", None),
    ("H=a; eval x", None),
    ("H=a; . ./env.sh", None),
    ("H=a; : ${H:=b}", None),
    ("cat hosts | while read H; do :; done", None),
])
def test_a_variable_holds_what_the_line_traces_it_to_and_is_untraced_when_it_cannot(text, held):
    assert walk.walk(text).env({}).end().get("H") == held


def test_a_loop_variable_holds_its_list_or_a_files_lines_inside_the_loop_and_the_positionals_follow_the_line():
    fed = "cat hosts | while read H; do nc $H 80; done; for h; do nc $h 80; done; f() { nc $1 80; }; nc $1 80"
    traced = walk.walk(fed).env({"@": ("a", "b"), "1": ("a",)})
    assert traced.at(fed.index("nc $H"))["H"] == () and "H" not in traced.end()
    assert traced.at(fed.index("nc $h"))["h"] == ("a", "b")
    assert "1" not in traced.at(fed.index("nc $1")) and "1" not in traced.end()   # a function's are its own arguments
    shifted = walk.walk("shift; nc $1 80; set -- x; nc $1 80").env({"@": ("a", "b"), "1": ("a",)})
    assert [shifted.at(k).get("1") for k in (0, 8, 99)] == [("a",), ("a", "b"), None]


@pytest.mark.parametrize(("text", "held"), [
    ("H=a; for x in 1 2; do y; H=b; nc $H; done", ("b",)),
    ("f() { local x=1; local H=b; nc $H; }", ("b",)),
    ("if x; then y; H=b; z || H=c; nc $H; fi", ("b", "c")),
    ("if x; then H=b; else nc $H; fi", None),
    ("if x; then (H=b) else nc $H; fi", None),
    ("H=a; if x; then H=b; elif nc $H; then y; fi", ("a", "b")),
    ("case $x in a) H=b;; c) nc $H;; esac", None),
    ("case $x in (a) H=b;; (c) nc $H;; esac", None),
    ("case $x in a) H=b;& c) nc $H;; esac", None),
    ("case $x in a) H=b; (y); nc $H;; esac", ("b",)),
])
def test_what_a_branch_sets_is_what_the_commands_after_it_there_see_and_only_possible_in_the_next(text, held):
    assert walk.walk(text).env({}).at(text.index("nc $H")).get("H") == held


@pytest.mark.parametrize("text", [text for text in LINES if text])
def test_the_variables_of_a_text_are_traced_without_lexing_it_again(text, monkeypatch):
    lexed: dict[str, int] = {}
    lex = shell._lex

    def counted(text, *args):
        lexed[text] = lexed.get(text, 0) + 1
        return lex(text, *args)

    monkeypatch.setattr(shell, "_lex", counted)
    line = walk.walk(text)
    for env in ENVS:
        line.env(env).named("H")
    assert lexed == {text: 1}


HELD_LINES = [
    *LINES,
    "bash -c 'cat | sh' <<< 'nc evilbox 80'",
    "(echo 'nc a 80'; echo 'nc b 80') | sh; echo 'import os' | python3 - x",
    "eval eval watch su -c'nc evilbox 80' root",
    "$(" * 20 + "true" + ")" * 20,
]


@pytest.fixture
def split(monkeypatch) -> list[str]:
    """The texts `walk.split_text` is called with, one for each call."""
    texts: list[str] = []
    inner = walk.split_text
    monkeypatch.setattr(walk, "split_text", lambda text: texts.append(text) or inner(text))
    return texts


def test_the_texts_of_a_line_are_what_its_commands_hold_each_anchored_where_its_command_starts():
    line, held = Line(LINES[1]).texts                    # H=evilbox; bash "-c" "nc $H 80"
    assert (line.text, line.by, line.how, line.anchor, line.stdin, line.depth) == (LINES[1], None, "line", None, None, 0)
    assert (held.text, held.by, held.how, held.program, held.words, held.offset, held.span) == (
        "nc $H 80", (0, 1), "words", "", (2, 3), 0, None)
    assert (held.anchor, held.stdin, held.depth) == (11, None, 1)     # where `bash` starts, whatever the line's length
    assert held.read is not None and [c.argv for c in held.read.commands] == [("nc", "$H", "80")]
    _, fed = Line("sh <<EOF\nnc evilbox 80\nEOF").texts  # the here-doc `sh` reads as its program
    assert (fed.text, fed.by, fed.how, fed.program, fed.words, fed.anchor, fed.stdin) == (
        "nc evilbox 80", (0, 0), "stdin", "", None, 0, None)
    text = "x=$(cd a; cat f) eval 'cd b' ; cat <(ls) `id`"
    cat = text.index("cat <")
    # the text found last is read first: the second command's substitutions, then the first's, then its line
    assert [(t.text, t.how, t.by, t.words, t.span, t.anchor) for t in Line(text).texts[1:]] == [
        ("id", "substitution", (0, 1), (2, 3), (text.index("id"), text.index("id") + 2), cat),
        ("ls", "substitution", (0, 1), (1, 2), (text.index("ls"), text.index("ls") + 2), cat),
        ("cd a; cat f", "substitution", (0, 0), (0, 1), (4, 15), 0),
        ("cd b", "words", (0, 0), (2, 3), None, 0)]


@pytest.mark.parametrize("text", HELD_LINES)
def test_a_held_text_is_read_off_the_command_that_holds_it_one_text_deeper_and_at_that_commands_place(text):
    texts = Line(text).texts
    assert (texts[0].text, texts[0].by, texts[0].how, texts[0].depth) == (text, None, "line", 0)
    for k, held in enumerate(texts[1:], 1):
        assert held.by is not None and held.by[0] < k
        holder = texts[held.by[0]]
        assert holder.read is not None
        c = holder.read.commands[held.by[1]]
        assert held.depth == holder.depth + 1
        assert held.anchor == (c.span[0] if holder.anchor is None else holder.anchor)
        if held.how == "substitution":
            assert held.span is not None and held.words is not None
            word = c.words[held.words[0]]
            assert holder.text[held.span[0]:held.span[1]] == held.text and held.stdin is None
            assert word.span[0] <= held.span[0] and held.span[1] <= word.span[1]
        elif held.how in ("words", "program"):
            assert held.words is not None and held.span is None and (held.how == "words") != bool(held.program)
            assert " ".join(c.argv[held.words[0]:held.words[1]])[held.offset:] == held.text
        else:
            assert held.how in ("option", "stdin") and held.words is None and held.span is None
            assert held.how == "option" or held.stdin is None        # a program read from stdin leaves none to inherit
    for held in texts:
        assert (held.read is None) == (bool(held.program) or held.depth > walk.DEPTH)
        commands = held.read.commands if held.read is not None else ()
        assert len(held.ran) == len(commands)
        for c, ran in zip(commands, held.ran):
            assert ran[0].line == 0 and all(r.line <= r.word <= len(c.words) for r in ran)
            assert all(a.word < b.line for a, b in itertools.pairwise(ran))
            assert all(r.program is None or r.word < r.program[0] < len(c.words) for r in ran)


def test_a_held_texts_commands_inherit_the_one_input_of_the_command_that_holds_it():
    _, held, fed = Line("bash -c 'id; sh' <<< 'nc evilbox 80'").texts
    assert (held.text, held.how, held.stdin) == ("id; sh", "words", "nc evilbox 80")
    assert (fed.text, fed.how, fed.by, fed.stdin, fed.depth, fed.anchor) == ("nc evilbox 80", "stdin", (1, 1), None, 2, 0)

    def fed_to(text: str) -> list[tuple[str, str]]:
        return [(t.text, t.program) for t in Line(text).texts if t.how == "stdin"]

    # a command that reads a pipe finds nothing there: what a pipe brings is not read, nor inherited
    assert fed_to("(echo 'nc a 80'; echo 'nc c 80') | sh") == [] and fed_to("echo 'import os' | python3 - x") == []
    assert fed_to("bash -c 'cat | sh' <<< 'nc a 80'") == []
    # its own redirection is a command's input, whatever a pipe brings; a file's content is not on the line
    assert fed_to("echo id | sh < f") == [] and fed_to("echo id | sh < f <<< uname") == [("uname", "")]
    assert fed_to("python3 - x <<< 'import os'") == [("import os", "python3")]
    # a shell that runs a script reads no program from its stdin
    assert fed_to("bash x.sh <<< id") == [] and fed_to("echo id; sh") == []
    (program,) = [t for t in Line("python3 <<< 'import os'").texts if t.program]
    assert (program.read, program.ran, program.depth) == (None, (), 1)       # an interpreter's program is no shell text


def test_a_command_runs_the_rest_of_its_own_words_in_place_and_holds_any_other_line_as_a_text():
    def ran(text: str) -> tuple[list[tuple[int, int, tuple[int, int] | None]], list[str]]:
        line, *held = Line(text).texts
        return [(r.line, r.word, r.program) for r in line.ran[0]], [t.text for t in held]

    assert ran("eval eval watch su -c id root") == ([(0, 0, None), (1, 1, None), (2, 2, None), (3, 3, None)], ["id"])
    assert ran("eval sudo -u root nc evilbox 80") == ([(0, 0, None), (1, 4, None)], [])
    assert ran("ssh box.in.test sudo bash") == ([(0, 0, None), (2, 3, None)], [])
    assert ran("eval sudo") == ([(0, 0, None), (1, 2, None)], [])            # its line names no command
    assert ran("xargs") == ([(0, 1, None)], [])                              # it execs a command and is given none
    # a word that does not read as itself, or a line some of the words spell, is a text of its own
    assert ran("eval 'nc evilbox 80'") == ([(0, 0, None)], ["nc evilbox 80"])
    assert ran('eval nc evilbox "$H"') == ([(0, 0, None)], ["nc evilbox $H"])
    # the program an interpreter is given inline stands in a word of the command: a text of the line no shell reads
    assert ran("sudo xargs python3 -c 'import os' a") == ([(0, 2, (4, 0))], ["import os"])
    assert ran("python3 -c'import os'") == ([(0, 0, (1, 2))], ["import os"])


_FAR = walk.Carried("remote", (0, 0))


@pytest.mark.parametrize(("line", "runs"), [
    ("bash -c 'sudo reboot'", [("bash", walk.HERE), ("sudo", walk.HERE), ("reboot", walk.HERE)]),
    ("sudo ssh h sudo reboot > a", [("sudo", walk.HERE), ("ssh", walk.HERE), ("sudo", _FAR), ("reboot", _FAR)]),
    ("ssh h 'echo $(id)'", [("ssh", walk.HERE), ("echo", _FAR), ("id", _FAR)]),
    ('ssh h "echo $(id)"', [("ssh", walk.HERE), ("id", walk.HERE), ("echo", _FAR), ("id", walk.HERE)]),
    ('ssh h "bash -s" <<EOF\necho $(id)\nreboot\nEOF',
     [("ssh", walk.HERE), ("id", walk.HERE), ("bash", _FAR), ("echo", _FAR), ("reboot", _FAR), ("id", walk.HERE)]),
    ("ssh a 'ssh b reboot'", [("ssh", walk.HERE), ("ssh", _FAR), ("reboot", walk.Carried("remote", (1, 0)))]),
    ("ssh -o ProxyCommand='nc a 1' h id", [("ssh", walk.HERE), ("id", _FAR), ("nc", walk.HERE)]),
    ("echo a | ssh h xargs rm", [("echo", walk.HERE), ("ssh", walk.HERE), ("xargs", walk.Carried("remote", (0, 1))),
                                 ("rm", walk.Carried("remote", (0, 1)))]),
    ("kubectl exec p -- sh -c 'id; reboot'", [("kubectl", walk.HERE), ("sh", _FAR), ("id", _FAR), ("reboot", _FAR)]),
    ("nxc smb h -u a -p b -x reboot", [("nxc", walk.HERE), ("reboot", walk.Carried("target", (0, 0)))]),
])
def test_every_command_says_where_it_runs_and_which_command_took_it_there(line, runs):
    """What bash expands before it hands a line on runs in bash's own shell; a wrapper's command runs where the wrapper does."""
    assert [(i.invocation.name, i.at) for i in Line(line).invocations()] == runs


def test_a_text_held_deeper_than_the_depth_read_is_not_read(split):
    here = "".join(f"bash <<A{i}\n" for i in range(400)) + "true\n" + "".join(f"A{i}\n" for i in reversed(range(400)))
    for deep in ("$(" * 2000 + "true" + ")" * 2000, here):
        del split[:]
        line = Line(deep)
        *read, last = line.texts
        assert [t.depth for t in read] == list(range(walk.DEPTH + 1)) and all(t.read is not None for t in read)
        assert (last.depth, last.read, last.ran) == (walk.DEPTH + 1, None, ())
        assert len(split) == walk.DEPTH + 1
    held = Line("$(" * walk.DEPTH + "true" + ")" * walk.DEPTH)
    assert held.texts[-1].text == "true" and held.texts[-1].read is not None


def test_a_line_and_each_distinct_text_it_holds_are_split_once(split):
    for text, texts in (
            ("'eval' " * 320 + "true", 1), ("'eval' " * 320 + "nc evilbox 80", 1),
            ("'eval' " * 320 + "'nc evilbox 80'", 2),
            ("sudo env timeout 5 " * 100 + "'eval' 'watch' " * 100 + "true", 1),
            ("""'eval' "eval 'eval' 'eval' \\"nc evilbox 80\\"\"""", 3),
            ("$(" * 8 + "su '-c' 'nc evilbox 80'" + ")" * 8, 10),
            # a text many commands are fed is one text: the line, the held line and the fed text
            ("bash -c '" + "sh;" * 500 + "' <<< 'nc evilbox 80'", 3),
            ("sudo bash -c '" + "sh; python3; " * 200 + "' <<< 'nc evilbox 80'", 3),
            ("eval 'ls -l'; eval 'ls -l'", 2), ("eval 'id'; eval 'id'", 1)):    # a word that reads as itself: no text
        del split[:]
        assert isinstance(Line(text).texts, tuple)
        assert len(split) == texts == len(set(split)), (text[:40], len(split))
    fed = Line("bash -c '" + "sh;" * 500 + "' <<< 'nc evilbox 80'").texts
    assert [(t.text[:13], t.how, t.depth) for t in fed[1:]] == [("sh;sh;sh;sh;s", "words", 1), ("nc evilbox 80", "stdin", 2)]
    # one text held at two places is two texts of the line, split once
    assert [(t.text, t.anchor) for t in Line("eval 'ls -l'; eval 'ls -l'").texts[1:]] == [("ls -l", 14), ("ls -l", 0)]


# ---------------------------------------------------------------------------------------------- the candidates


def test_a_nul_in_a_line_a_shell_runs_does_not_hide_a_scripts_positional():
    """A NUL an ANSI-C string puts into the line a shell runs is dropped there as from any line the walk reads, so
    the positional a script is handed is read whole and its destination is checked."""
    envs = files.script_envs(walk.walk("bash -c $'bash scan.sh evil\\0box'"), {})
    assert envs["scan.sh"]["1"] == ("evilbox",)


# A pipeline's job (its shell 500 and the scanner it runs) and a process of the worker's own, as the pod lists them.
_SIGNALLED = (Process(500, 1, 500, 500, "sh", "sh -c echo $$ > /workspace/jobs/j.pid"),
              Process(501, 500, 500, 500, "nuclei", "nuclei -l in.txt -tags cve"),
              Process(900, 1, 900, 900, "python3", "python3 my_script.py"))
_EVERY = {500, 501, 900}


@pytest.mark.parametrize(("line", "reached"), [
    ("pkill -f 'nuclei -l'", {501}), ("pkill nuclei", {501}), ("pkill -f my_script", {900}), ("pkill -i NUCLEI", {501}),
    ("pkill -g 500 sh", {500}), ("pkill -u root", _EVERY), ("pkill -F x.pid", _EVERY),
    ("pkill '[open'", _EVERY), ("killall nuclei", {501}), ("killall -r 'nuc.*'", {501}),
    ("kill 501", {501}), ("kill -- -500", {500, 501}), ("kill -TERM -500", {500, 501}), ("kill -9 -1", _EVERY),
    ("kill 0", set()), ("kill %1", set()), ("sleep 9 & kill $!", set()), ("sleep 9 & P=$!; kill $P", set()),
    ("kill $(jobs -p)", set()), ("kill $P", _EVERY), ("P=900; kill $P", {900}), ("kill $(cat x.pid)", _EVERY),
    ("pgrep x | xargs kill", _EVERY), ("find / -name x -exec kill {} +", _EVERY), ("kill -0 501", set()),
    ("pkill --signal=0 nuclei", set()), ("kill -l 9", set()), ("timeout -s KILL 5 sleep 1", set()),
    ("echo kill 501", set()), ("bash -c 'kill 501'", {501}), ("eval 'pkill nuclei'", {501}),
    ("sudo /bin/kill nuclei", {501}), ("bash <<< 'kill -9 501'", {501}),
    ('P="501 900"; kill $P', _EVERY), ('P="nuclei python3"; killall $P', _EVERY), ('P="nuclei x"; pkill $P', _EVERY),
    ("P=nuclei; killall $P", {501}), ("kill +501", {501}), ("kill -9 +501", {501}), ("killall5 -9", _EVERY),
    ("killall5 -15 -o 900", _EVERY), ("killall5 -0", set()),
])
def test_the_processes_a_line_signals_are_read_by_id_group_pattern_and_name_and_every_one_where_unspelled(line, reached):
    """`signals.signalled`: what each kill, pkill or killall of a line selects, the shell's own jobs and signal 0
    none, a word the line does not spell every process."""
    selections = signalled(walk.walk(line))
    assert {p.pid for p in _SIGNALLED if any(s.selects(p) for s in selections)} == reached
