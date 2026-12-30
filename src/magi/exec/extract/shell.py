"""The shell lexer: the views every reader of command structure takes of shell text, and what one word says.

- `shell_words` gives the words and operators bash reads, with their offsets; `walk.split_text` cuts them into commands.
- Of one word: what bash makes of it (`quote_removal`), whether it leaves a quote open (`open_quotes`) or stands for its
  own text (`literal_text`), and the option of a table it gives (`option_of`). Readers of quotes and options ask here.
- The directory each command runs in, as the line's `cd`, `pushd` and `popd` leave it (`Cwd`, `commands_from`), under
  each way those changes may go (`Enters`, `Combination`)."""
from __future__ import annotations

import bisect
import itertools
import posixpath
import re
from collections.abc import Callable, Collection, Iterable, Iterator, Sequence
from typing import NamedTuple

from magi.exec.extract.specs import by_name
from magi.exec.extract.tables import (
    ARGUMENT_RUNNERS,
    CHDIRS,
    CLOSERS,
    COMPOUND_HEADS,
    KEYWORDS,
    LEAD_KEYWORDS,
    OPENERS,
    OPS,
    OPTION_SYNTAX,
    SEPARATORS,
    SILENT_COMMANDS,
    WRITE_REDIRS,
    OptionSyntax,
)

# What a substitution that outputs a file holds before the file's name: `cat [options] f` or `< f`.
FILE_READER = r"(?:cat\s+(?:-\w+\s+)*|<\s*)"
VAR_REF = re.compile(r"(?<!\\)\$(?:\{(?P<b>[A-Za-z_]\w*|\d+|[@*])(?P<op>[^}]*)\}|(?P<n>[A-Za-z_]\w*|\d|[@*]))")
# A word that assigns a variable for the command it stands before (`X=1 cmd`).
ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*", re.DOTALL)


class Here(NamedTuple):
    """What a here-doc body says of its here-doc (`here_body`)."""
    delimiter: str        # the line that ends the body: the delimiter word after quote removal
    quoted: bool          # the delimiter word holds a quote or an escape: nothing in the body expands
    tabs: bool            # `<<-`: bash drops the leading tabs of each body line and of the line that ends it
    closed: bool          # a line spells the delimiter; False: the body runs to the end of the text
    word: int             # where the delimiter word starts: the redirection the body feeds
    past: int             # where the text goes on after the line that ends the body


class Word(NamedTuple):
    text: str
    start: int
    end: int
    op: bool              # an operator: a separator or a redirection
    comment: bool = False  # a `#` comment to the end of its line (`shell_words(comments=True)` only)
    here: Here | None = None  # a here-doc body, as written from the line after its command's to the line that ends it
                              # (`shell_words(bodies=True)` only)


# Runs of characters `_word_end` and `shell_words` step over one by one: no quote, escape, expansion or word end.
_PLAIN = re.compile(r"[^ \t\r\n;&|()<>\\'\"`$]+")
# A whole word of such characters: what `_word_end` reads from its start.
_PLAIN_WORD = re.compile(r"[^ \t\r\n;&|()<>\\'\"`$]++(?![\\'\"`$])")
_BLANKS = re.compile(r"[ \t\r]+")
_OP = re.compile("|".join(map(re.escape, OPS)))
_HERE = re.compile(r"(?<!<)<<(?!<)(-?)[ \t]*")           # a here-doc's operator, up to its delimiter
# A word that may hold a `word_parts` part: a substitution, arithmetic or a here-doc operator.
PARTS = re.compile(r"[$`<]")
INERT_PARTS = ("$((", "<<")              # those of them that run no command text


def _skip_quoted(text: str, i: int, close: str) -> int:
    """Index past the `close` quote ending a run that starts at `i` (`"…"` follows escapes and substitutions, `$'…'`
    escapes); `len(text)` when none does."""
    n, escapes = len(text), close != "'" or text[i - 2:i - 1] == "$" and text[i - 3:i - 2] != "\\"
    while i < n:
        c = text[i]
        if c == "\\" and escapes:
            i += 2
            continue
        if c == close:
            return i + 1
        if close == '"' and text.startswith("$(", i):
            i = _skip_paren(text, i + 2)
            continue
        if close == '"' and c == "`":
            i = _skip_quoted(text, i + 1, "`")
            continue
        i += 1
    return n


def _skip_paren(text: str, i: int) -> int:
    """Index past the `)` closing a `$(`/`<(` whose body starts at `i`: one in a comment or a here-doc's body closes none,
    nor does a quote there open one; `len(text)` when none does."""
    depth, n, arithmetic = 1, len(text), len(text) * text.startswith("((", i - 1)    # where arithmetic ends: no here-doc in it
    bodies: list[tuple[Word, bool]] = []         # here-doc delimiter words whose bodies start after this line
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c in "'\"`":
            i = _skip_quoted(text, i + 1, c)
            continue
        if c == "#" and text[i - 1] in " \t\n;(":
            i = text.find("\n", i) % (n + 1)
            continue
        if i >= arithmetic and text.startswith("((", i):
            arithmetic = text.find("))", i) % (n + 1)
        if i >= arithmetic and (m := _HERE.match(text, i)) is not None:
            i = _word_end(text, m.end())
            bodies.append((Word(text[m.end():i], m.end(), i, False), bool(m.group(1))))
            continue
        while c == "\n" and bodies:
            i = here_body(text, i + 1, *bodies.pop(0))[1].past - 1
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


# Where a command or arithmetic substitution (`$(…)`, `$((…))`) or a backtick one opens: what it expands to is not on
# the line.
EXPANSION = re.compile(r"(?<!\\)(?:\$\(|`)")


def expansion_end(text: str, i: int) -> int:
    """Index past the substitution `EXPANSION` matched at `i`; `len(text) + 1` when it is left open."""
    padded = text + " "                      # an open one runs past the end, a closed one never does
    return _skip_paren(padded, i + 2) if text.startswith("$(", i) else _skip_quoted(padded, i + 1, "`")


def _word_end(text: str, i: int) -> int:
    n = len(text)
    if text.startswith(("<(", ">("), i):
        i = _skip_paren(text, i + 2)
    while i < n:
        if (plain := _PLAIN.match(text, i)) is not None:
            i = plain.end()
            continue
        c = text[i]
        if c == "\\":
            i += 2
        elif c in "'\"`":
            i = _skip_quoted(text, i + 1, c)
        elif text.startswith("$(", i):
            i = _skip_paren(text, i + 2)
        elif text.startswith("${", i):
            j = text.find("}", i)
            i = n if j < 0 else j + 1
        elif c in " \t\r\n;&|()<>":
            break
        else:
            i += 1
    return min(i, n)


def shell_words(text: str, *, comments: bool = False, bodies: bool = False) -> list[Word]:
    """The words and operators of a shell text, with offsets: the one shell lexer every reader of command structure
    takes its view from (`_lex`, read to the end)."""
    return list(_lex(text, comments, bodies))


def here_body(text: str, start: int, word: Word, tabs: bool) -> tuple[Word, Here]:
    """(the body of the here-doc whose delimiter is word `word`, read from `start` of `text`; what it says of its
    here-doc): the lines up to the first that spells the delimiter, to the end of the text when none does."""
    tag, quoted = unquote(word.text), any(c in word.text for c in "\"'\\")
    n = len(text)
    start = i = min(start, n)
    while i < n:
        end = text.find("\n", i)
        end = n if end < 0 else end
        line = text[i:end].rstrip("\r")          # a CRLF script's delimiter, whose own `\r` the lexer reads as a blank
        line = line.lstrip("\t") if tabs else line
        if line == tag or line.startswith(f"{tag})"):        # `EOF)` ends the body and the substitution around it
            here = Here(tag, quoted, tabs, True, word.start, min(end + 1, n) if line == tag else text.index(")", i))
            return Word(text[start:i], start, i, False, False, here), here
        i = end + 1
    here = Here(tag, quoted, tabs, False, word.start, n)
    return Word(text[start:], start, n, False, False, here), here


def _lex(text: str, comments: bool = False, bodies: bool = False) -> Iterator[Word]:
    """`shell_words` as the text is read. Line continuations and a redirection's descriptor digits (`_descriptor`) are
    left out; comments and here-doc bodies are words where `comments` and `bodies` ask for them."""
    pending: list[tuple[Word, bool]] = []        # here-doc delimiter words whose bodies start after this line
    heredoc = ""
    i, n, arithmetic = 0, len(text), 0               # where the arithmetic read last ends
    while i < n:
        c = text[i]
        if c == "\n":
            yield Word("\n", i, i + 1, True)
            i += 1
            for delimiter, tabs in pending:
                body, here = here_body(text, i, delimiter, tabs)
                i = here.past
                if bodies:
                    yield body
            pending = []
            continue
        if c in " \t\r":
            i = _BLANKS.match(text, i).end()     # type: ignore[union-attr]
            continue
        if c == "\\" and text.startswith("\n", i + 1):
            i += 2
            continue
        if c == "#":
            end = text.find("\n", i)
            end = n if end < 0 else end
            if comments:
                yield Word(text[i:end], i, end, False, True)
            i = end
            continue
        if c in "<>&;|()" and not text.startswith(("<(", ">("), i):
            if i >= arithmetic and text.startswith("((", i):
                arithmetic = text.find("))", i) % (n + 1)
            # the `<<` of arithmetic (`((x = 1 << n))`) is two `<`
            op = _OP.match(text, i, i + 1 if c == "<" and i < arithmetic else n)
            assert op is not None                # every operator character starts one
            yield Word(op.group(), i, op.end(), True)
            heredoc = op.group() if op.group() in ("<<", "<<-") else heredoc
            i = op.end()
            continue
        plain = _PLAIN_WORD.match(text, i)
        j = plain.end() if plain is not None else max(_word_end(text, i), i + 1)
        word = Word(text[i:j], i, j, False)
        if word.text.isdigit() and text[j:j + 1] in ("<", ">"):
            i = j
            continue
        if heredoc:
            pending.append((word, heredoc == "<<-"))
            heredoc = ""
        yield word
        i = j


# The escapes bash decodes inside an ANSI-C quoted run (`$'10.0.0.\x35'`).
_ANSI_ESCAPE = re.compile(r"\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}|[0-7]{1,3}|c.|.)", re.DOTALL)
_ANSI_CHARS = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}
# The characters a backslash escapes inside double quotes; before any other it stays.
_DQ_ESCAPED = "$`\"\\\n"


def _ansi_c(body: str) -> str:
    def one(m: re.Match[str]) -> str:
        e = m.group(1)
        if e[0] in "xuU" and len(e) > 1:
            return chr(min(int(e[1:], 16), 0x10FFFF))
        if e[0] in "01234567":
            return chr(int(e, 8) & 0xFF)
        if e[0] == "c" and len(e) == 2:
            return chr(ord(e[1]) & 0x1F)
        return _ANSI_CHARS.get(e, e)
    return _ANSI_ESCAPE.sub(one, body)


def quote_removal(word: str) -> tuple[str, bool]:
    """(the text bash makes of shell word `word` by quote removal, whether every quote it opens closes in it). Expansions
    stay as written; a quote left open runs to the end of the word."""
    out: list[str] = []
    i, n, closed = 0, len(word), True
    while i < n:
        c = word[i]
        if c == "\\":
            out.append(word[i + 1:i + 2].replace("\n", "") if i + 1 < n else c)
            i += 2
        elif c == "'":
            end = word.find("'", i + 1)
            closed = closed and end >= 0
            end = n if end < 0 else end
            out.append(word[i + 1:end])
            i = end + 1
        elif word.startswith("$'", i):
            j = i + 2
            while j < n and word[j] != "'":
                j += 2 if word[j] == "\\" else 1
            closed = closed and j < n
            out.append(_ansi_c(word[i + 2:min(j, n)]))
            i = j + 1
        elif c == '"':
            j = i + 1
            while j < n and word[j] != '"':
                if word[j] == "\\" and j + 1 < n and word[j + 1] in _DQ_ESCAPED:
                    out.append(word[j + 1].replace("\n", ""))
                    j += 2
                else:
                    out.append(word[j])
                    j += 1
            closed = closed and j < n
            i = j + 1
        elif word.startswith('$"', i):
            i += 1                                       # locale quoting: the double-quoted run follows
        else:
            out.append(c)
            i += 1
    return "".join(out), closed


def unquote(word: str) -> str:
    """The text bash makes of shell word `word` by quote removal (`quote_removal`), a quote left open or not."""
    return quote_removal(word)[0]


# A quote or a backslash: what quote removal takes out of a word. A word that holds none stands as written.
QUOTING = re.compile(r"[\"'\\]")
# Every quote mark of a text, at any depth of quoting: a quote, the `$` that opens a `$'…'` or `$"…"` run, a backslash.
# `quote_removal` reads one word at one depth; `may_spell` drops the marks of a whole text in one pass.
_QUOTE_MARKS = re.compile(r"\$?[\"']|\\")


def may_spell(cue: re.Pattern[str], text: str) -> bool:
    """Whether `cue` may match a word of `text` under its quotes: the test of a reader that skips a text holding none of
    its words. It is no quote removal: a word a backslash-newline cuts in two is not joined."""
    # the escapes of a `$'…'` run may spell any word
    return cue.search(text) is not None or QUOTING.search(text) is not None and (
        "$'" in text and "\\" in text or cue.search(_QUOTE_MARKS.sub("", text)) is not None)


def word_parts(text: str, *, quoted: bool) -> Iterator[tuple[str, int, int, bool]]:
    """The parts of `text` that run or redirect on their own: (what opens it: `$(`, `` ` ``, `<(`, `>(`, `$((`, `<<`; its
    body's start and end; whether in double quotes). `quoted` False: a here-doc's body, whose quotes are literal."""
    i, n, dq, arithmetic = 0, len(text), False, 0        # where the arithmetic read last ends
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
        elif quoted and c == "'" and not dq:
            i = _skip_quoted(text, i + 1, "'")
        elif quoted and c == '"':
            dq, i = not dq, i + 1
        elif text.startswith("$((", i):                  # what arithmetic substitutes runs: its text is read on
            if i >= arithmetic:
                arithmetic = _skip_paren(text, i + 2)
                yield "$((", i + 2, arithmetic - 1, dq
            i += 3
        elif text.startswith("$(", i) or quoted and not dq and text.startswith(("<(", ">("), i):
            j = _skip_paren(text, i + 2)
            yield text[i:i + 2], i + 2, j - 1, dq
            i = j
        elif c == "`":
            j = _skip_quoted(text, i + 1, "`")
            yield "`", i + 1, j - 1, dq
            i = j
        elif quoted and not dq and (text.startswith("<<<", i) or i < arithmetic and text.startswith("<<", i)):
            i += 2 + text.startswith("<<<", i)
        elif quoted and not dq and text.startswith("<<", i):
            yield "<<", i, i, False
            i += 1
        else:
            i += 1


def closing_backticks(text: str) -> frozenset[int]:
    """Offsets of the backticks in shell text `text` that close a substitution (`word_parts`): the one after
    `` `ping -c1 h `` ends it, it opens none."""
    return frozenset(e for kind, s, e, _dq in word_parts(text, quoted=True)
                     if kind == "`" and e >= s and text[e] == "`" and text[e - 1] != "\\")


def substitutions(text: str, *, quoted: bool = True) -> list[str]:
    """The command texts of the substitutions `text` runs (`word_parts`: `$(…)`, backticks and, `quoted`, `<(…)`/
    `>(…)`; `$((…))` is arithmetic). `quoted` False: `text` is a here-doc body, whose quotes are literal."""
    return [text[s:e] for kind, s, e, _dq in word_parts(text, quoted=quoted) if kind not in INERT_PARTS]


# A token that can be read as a pod file path: no expansion (`~user` included), glob or URL left in it.
_UNREADABLE = re.compile(r"[$*?\[`{]|://|^~[^/]")
_OPENERS = re.compile(r"['\"`(]")


def open_quotes(word: str) -> bool:
    """Whether a `shell_words` word leaves a quote, a backtick or a `$(`/`<(` open (bash would read on)."""
    return opened_at(word) is not None


def opened_at(word: str) -> int | None:
    """Where in word `word` the text of the first quote, backtick or `$(`/`<(` starts that it leaves open; None when it
    leaves none."""
    if _OPENERS.search(word) is None:
        return None
    i, padded = 0, word + " "                            # one left open runs past the end, a closed one never does
    while i < len(word):
        start = i + 1 + word.startswith(("$(", "<(", ">("), i)
        if word[i] in "'\"`":
            i = _skip_quoted(padded, start, word[i])
        elif start > i + 1:
            i = _skip_paren(padded, start)
        else:
            i += 2 if word[i] == "\\" else 1
            continue
        if i > len(word):
            return start
    return None


def literal_text(word: str) -> bool:
    """Whether shell word `word` stands for its own text: no `$` or backtick outside single quotes, no glob or brace
    outside quotes."""
    i, n, dq = 0, len(word), False
    while i < n:
        c = word[i]
        if c == "\\":
            i += 2
            continue
        if c == "'" and not dq:
            j = word.find("'", i + 1)
            i = n if j < 0 else j + 1
            continue
        if c == '"':
            dq = not dq
        elif c in "$`" or (not dq and c in "*?[{"):
            return False
        i += 1
    return True


class Command(NamedTuple):
    """A simple command of a line (`walk.Line.runs`)."""
    words: list[str]      # each unquoted, no redirection's target among them, a process substitution as `/dev/null`
    stdin: list[str]      # the files redirected to its stdin
    joiner: str           # to the next: "|" when it pipes into it, else ";"
    at: str               # the directory it runs in, relative to where the line starts, "" there (`Cwd`)
    to: int = 0           # how many commands on the reader of its pipe stands; 0: none does (`piped_to`)


# Whether the shell makes a change of directory: asked with its place among those the reader meets (from 0, and from 0
# again in a line another command runs) and the literal directories it needs, from where the line starts (`cd a/../b`
# needs `a` and `b`). False: it fails or is skipped, and the commands after it run where the shell was.
Enters = Callable[[int, list[str]], bool]


# The most changes of directory a reader meets in a line whose every combination of made and not made is read
# (`combinations`); a line with more is past what the check reads.
CHANGES_READ = 6


class Combination:
    """A reading of a line's changes of directory (`Enters`) that makes change k when bit k of `made` is set, whatever the
    pod holds: the line may make a directory before its `cd` into it, or remove one. `Combination()` makes every change."""

    def __init__(self, made: int = -1) -> None:
        self.made = made
        self.changes = 0                                 # how many changes its readers met
        self.met: dict[str, None] = {}                   # the directories the changes it made needed

    def __call__(self, k: int, dirs: list[str]) -> bool:
        self.changes = max(self.changes, k + 1)
        if not self.made >> k & 1:
            return False
        self.met.update(dict.fromkeys(dirs))
        return True


def combinations(changes: int) -> list[Combination] | None:
    """Every `Combination` of `changes` changes of directory, the one that makes none first and the one that makes them
    all last; None when they are more than `CHANGES_READ`."""
    if changes > CHANGES_READ:
        return None
    return [Combination(m) for m in range(1 << changes)]


PIPES = ("|", "|&")                       # the joiners that pipe a command's output into the next command


# The steps of a line's walk (`walk._steps`), each a tuple whose first item says what it is: a substitution's own program,
# a command (its words, stdin files, joiner, its argv when it may change the directory, and how many commands on the
# reader of its pipe stands), a subshell's `(` and `)`, a separator's end.
STEP_SUB, STEP_CMD, STEP_OPEN, STEP_CLOSE, STEP_MARK = range(5)
# The commands a walk follows (`Cwd.follow`): a change of directory, and the line `eval` runs.
MOVERS = CHDIRS | ARGUMENT_RUNNERS


# A writer of a compound (`_Compound.writers`): (where a command's separator stands, or the writers of a compound
# inside whose standard output is the outer one's; whether it reaches there by standard error).
type _Writer = tuple[int | list[_Writer], bool]


class _Compound:
    """A compound command being read (`_Pipes`)."""
    __slots__ = ("defines", "kind", "pattern", "writers")

    def __init__(self, kind: str, defines: bool = False) -> None:
        self.kind = kind                                 # the keyword that opened it, or "("
        self.defines = defines                           # a function's body: it writes where the function is called
        self.pattern = kind == "case"                    # a `case` whose next `)` ends a pattern, opens no subshell
        # What writes inside to the compound's standard output, in order: a closed compound's list is handed on whole,
        # never copied, so each writer is stored once however deep it stands.
        self.writers: list[_Writer] = []


def _number(word: str) -> int | None:
    """The descriptor number the digits `word` spell (`01` is 1); None when it spells none."""
    return int(word) if word.isascii() and word.isdigit() else None


def _descriptor(text: str, at: int) -> str:
    """The file descriptor digits written before the redirection operator at `at` of `text`; "" when none are."""
    k = at
    while k and "0" <= text[k - 1] <= "9":
        k -= 1
    return text[k:at] if k == 0 or text[k - 1] in " \t\r\n;&|()<>" else ""


def _redirected(fd: str, op: str, target: str, to: str) -> str:
    """Where a command's standard output goes after redirection `op` of descriptor `fd` ("": the operator's own) to
    `target`, when it went `to` before: "" the output it was given, "err" its standard error, "file" anywhere else."""
    dup = _number(target)
    if op in ("&>", "&>>") or op == ">&" and not fd and dup is None and target != "-":
        return "file"                                    # both streams into a file
    if (_number(fd) if fd else 0 if op == "<>" else 1) != 1:
        return to
    if op != ">&":
        return "file"
    return to if dup == 1 else "err" if dup == 2 else "file"


def _stdout(text: str, group: list[Word]) -> str:
    """Where the redirections among the words and operators `group` of one command of `text` leave its standard
    output (`_redirected`)."""
    to = ""
    for op, target in itertools.pairwise(group):
        if op.op and not target.op and op.text in WRITE_REDIRS:
            to = _redirected(_descriptor(text, op.start), op.text, target.text, to)
    return to


def _reaching(writers: list[_Writer], err: bool) -> Iterator[int]:
    """Where each command of `writers` stands whose output reaches the pipe after their compound: every one when the pipe
    carries standard error too (`err`: `|&`), else those that reach it by standard output alone."""
    todo = [writers]
    while todo:
        for what, by_err in todo.pop():
            if err or not by_err:
                if isinstance(what, int):
                    yield what
                else:
                    todo.append(what)


class _Pipes:
    """The pipe each simple command of a text writes to (`pipe_writers`): a compound writes what the commands inside it
    write to its standard output. Each writer is stored once and read once, so the work is linear in the text."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.open: list[_Compound] = []
        self.closed: _Compound | None = None             # the subshell a `)` just closed: its redirections follow
        self.heads = False                               # the command being ended is a compound's own words
        self.body = False                                # a function's head was read: a `{` or `(` opens its body
        self.to: dict[int, int] = {}

    def read(self, ws: list[Word]) -> dict[int, int]:
        group: list[Word] = []
        head = False                                     # the `)` of a function head's `()`, which ends nothing
        for k, w in enumerate(ws):
            if head:
                head = False
            elif w.op and (w.text in SEPARATORS or w.text == "\n"):
                named = w.text == "(" and k + 1 < len(ws) and ws[k + 1].op and ws[k + 1].text == ")"
                self._end(group, w.text, w.start, named)
                head = named and self.body               # `f ()`: no subshell
                if not head:
                    self._separator(w.text)
                group = []
            else:
                group.append(w)
        self._end(group, "", len(self.text), False)
        return self.to

    def _end(self, group: list[Word], sep: str, at: int, named: bool) -> None:
        """End the command of words and operators `group` at the separator `sep`, which stands at `at` (`named`: an
        empty pair of parentheses follows it)."""
        words = [w.text for k, w in enumerate(group) if not w.op and not (k and group[k - 1].op)]
        closed = self._closed(words, named)
        to = _stdout(self.text, group)
        writers: list[_Writer] = []
        # a function's body writes where it is called, which no reader follows: to a pipe after the end of the text
        if closed is not None and closed.defines:
            self.to.update((k, len(self.text)) for k in _reaching(closed.writers, True))
        if to == "file":                                 # its standard output goes to a file
            pass
        elif closed is not None and not closed.defines and closed.writers:
            writers.append((closed.writers, to == "err"))
        elif closed is None and self._writes(words):
            writers.append((at, to == "err"))
        if sep not in PIPES:
            self._carry(writers)
            return
        self.to[at] = at                                 # whatever its redirections (`echo x >f | sh`)
        # bash joins the streams of a `|&` after the compound's own redirections: sent to standard error, it writes nothing
        if closed is not None and not to:
            self.to.update((k, at) for k in _reaching(writers, sep == "|&"))

    def _writes(self, words: list[str]) -> bool:
        """Whether the command of words `words`, which ends no compound, is a writer of the compound open around it: no
        compound's own words, function's head or `case` pattern, and none that writes nothing (`SILENT_COMMANDS`)."""
        if not words or not self.open or self.heads or self.body or self.open[-1].pattern:
            return False
        k = command_start(words)
        return k == len(words) or command_name(words[k]) not in SILENT_COMMANDS

    def _closed(self, words: list[str], named: bool) -> _Compound | None:
        """The compound the command of words `words` ends: the one a keyword at its head closes, or the subshell a `)`
        closed before it, when the command is that subshell's redirections alone."""
        closed, self.closed = self.closed, None
        if closed is None or not words:
            return self._keywords(words, named) or closed
        if not closed.defines and closed.writers:
            self._carry([(closed.writers, False)])
        return self._keywords(words, named)

    def _carry(self, writers: list[_Writer]) -> None:
        """`writers` write to the standard output of the compound open around them, when one is."""
        if self.open:
            self.open[-1].writers += writers

    def _keywords(self, words: list[str], named: bool) -> _Compound | None:
        """Open and close the compounds the keywords at the head of `words` open and close; the last one closed. After a
        function's head (`named`: `()` follows) the next compound is its body, on a later line too (`body`)."""
        if not words:
            return None
        closed: _Compound | None = None
        opens, self.body = self.body, False              # whether the word being read opens a function's body
        self.heads = False
        name = False                                     # the word being read names a function (`function f`)
        for k, word in enumerate(words):
            if name:                                     # the name after `function`: its body follows
                name, opens = False, True
                continue
            if word in OPENERS:
                self.open.append(_Compound(word, opens))
                self.heads = word in COMPOUND_HEADS
            elif word in CLOSERS:
                if self.open and OPENERS.get(self.open[-1].kind) == word:
                    closed = self.open.pop()
            elif word == "function" and k + 1 < len(words):
                name = True
            elif named and k + 1 == len(words) and word not in KEYWORDS:
                opens = True                             # `f ()`: its body follows
                break
            elif word not in LEAD_KEYWORDS:
                opens = False
                break
            opens = False
        self.body = opens
        return closed

    def _separator(self, sep: str) -> None:
        """Open or close a subshell at the separator `sep`, a `(` after a function's head opening its body (`body`);
        in a `case`, a `)` ends a pattern and `;;` starts one."""
        body, self.body = self.body, self.body and sep == "\n"
        top = self.open[-1] if self.open else None
        if sep == "(" and not (top is not None and top.pattern):
            self.open.append(_Compound("(", body))
        elif top is None:
            return
        elif sep == ")" and top.kind == "(":
            self.closed = self.open.pop()
        elif sep == ")":
            top.pattern = False
        elif sep == ";;" and top.kind == "case":
            top.pattern = True


# What a text holds one of whose commands may write to a pipe: a pipe, or a function's head.
_PIPED = re.compile(r"\||\(\s*\)|\bfunction\b")


def pipe_writers(text: str, ws: Iterable[Word]) -> dict[int, int]:
    """{where the separator after a simple command of `text` stands, the end of the text for the last: where the operator
    of the pipe it writes to stands, the end of the text for a function's body}. `ws`: the text's words."""
    return _Pipes(text).read(list(ws)) if _PIPED.search(text) else {}


def piped_to(pipes: dict[int, int], places: Sequence[int]) -> list[int]:
    """For each simple command a reader kept of a text, how many of them on the reader of its pipe stands, the first after
    the operator; 0 for none. `places`: where each stands, in order, by the key `pipes` (`pipe_writers`) names it by."""
    out: list[int] = []
    for k, place in enumerate(places):
        reader = bisect.bisect_right(places, pipes[place]) if place in pipes else len(places)
        out.append(reader - k if reader < len(places) else 0)
    return out


def link_pipes(steps: list[tuple], pipes: dict[int, int]) -> tuple[tuple, ...]:
    """`steps`, each command's place (its last item, as `pipes` names commands) replaced by how many commands on the
    reader of its pipe stands (`piped_to`)."""
    at = [k for k, step in enumerate(steps) if step[0] == STEP_CMD]
    for k, to in zip(at, piped_to(pipes, [steps[k][5] for k in at])):
        steps[k] = (*steps[k][:5], to)
    return tuple(steps)


def commands_from(program: tuple[tuple, ...], cwd: Cwd, marks: list[tuple[int, str]] | None = None) -> list[Command]:
    """The simple commands of `program` (`walk._steps`) from the directory `cwd` holds, which follows the line's own; those
    of its substitutions come after them. `marks` takes each separator's end and the directory after it."""
    out: list[Command] = []
    inner: list[Command] = []
    saved: list[Cwd] = []                               # the directories the open subshells started in
    for step in program:
        kind = step[0]
        if kind == STEP_CMD:
            out.append(Command(step[1], step[2], step[3], cwd.at, step[5]))
            if step[4] is not None:
                cwd.follow(step[4])
        elif kind == STEP_SUB:
            inner += commands_from(step[1], cwd.copy())
        elif kind == STEP_MARK:
            if marks is not None:
                marks.append((step[1], cwd.at))
        elif kind == STEP_OPEN:
            saved.append(cwd.copy())
        elif saved:
            cwd.restore(saved.pop())
    return out + inner


# The directory a line's commands run in where the line does not spell it out: `cd -` before any change of it on the
# line, a `popd` or a bare `pushd` past the line's own stack, zsh's `cd old new`.
_OLDPWD, _DIRSTACK, CWD_SPELLING = "$OLDPWD", "${DIRSTACK[1]}", "$PWD"
_STACK_INDEX = re.compile(r"[+-]\d+")


class Cwd:
    """The directory a line's commands run in, relative to where the line starts ("" there, "~" the home). One the line does
    not spell out is the expansion bash makes of it (`$D`, `$OLDPWD`), so no path under it is literal (`readable`)."""
    # A function's `cd` counts where the function is defined; a sourced script's is not followed.

    def __init__(self, at: str, enters: Enters | None, program: Callable[[str], tuple[tuple, ...]]) -> None:
        self.at = at
        self.enters = enters
        self.program = program                           # a command line's steps, for the line `eval` runs
        self.prev: str | None = None                     # OLDPWD, once the line changed the directory
        self.stack: list[str] = []                       # what the line's own `pushd`s put on the directory stack
        self.count = itertools.count()                   # the place of the next change in the walk, shared by copies

    def copy(self) -> Cwd:
        c = Cwd(self.at, self.enters, self.program)
        c.prev, c.stack, c.count = self.prev, list(self.stack), self.count
        return c

    def restore(self, other: Cwd) -> None:
        self.at, self.prev, self.stack = other.at, other.prev, other.stack

    def _to(self, target: str) -> str:
        """The directory `cd target` reaches from here: a target an expansion starts, which may be absolute, as it is."""
        return _logical(target if target[:1] in ("$", "`") else at_path(self.at, target))

    def _needs(self, target: str) -> list[str]:
        """The directories bash's logical `cd target` needs from here: each prefix of the path before a `..` (bash
        refuses `cd nothere/../x`) and the directory it reaches (`_to`)."""
        parts = at_path(self.at, target).split("/")
        return [_logical("/".join(parts[:k])) for k, p in enumerate(parts) if p == ".."] + [self._to(target)]

    def _makes(self, place: int, dirs: list[str]) -> bool:
        """Whether the shell makes the change at `place` of the walk, which needs directories `dirs`: as `enters` says of
        the literal ones, and always when there is no `enters`."""
        return self.enters is None or self.enters(place, [d for d in dirs if d and readable(d)])

    def follow(self, argv: Sequence[str]) -> None:
        """Follow simple command `argv`, from its command word on, where it changes the directory (`CHDIRS`) or runs a line
        in this shell (`eval`)."""
        name, args = command_name(argv[0]), list(argv[1:])
        if name in ARGUMENT_RUNNERS:
            commands_from(self.program(" ".join(args)), self)
            return
        if name not in CHDIRS:
            return
        k, flags = 0, ""
        while k < len(args) and args[k][:1] == "-" and args[k] != "-" and not _STACK_INDEX.fullmatch(args[k]):
            k += 1
            if args[k - 1] == "--":
                break
            flags += args[k - 1][1:]
        operands, old, stack = args[k:], self.at, list(self.stack)
        if operands[:1] == [""]:                         # bash refuses a null directory, zsh stays: nothing moves
            return
        place = next(self.count)
        named = name != "popd" and len(operands) == 1 and operands[0] != "-" and not _STACK_INDEX.fullmatch(operands[0])
        if name in ("cd", "chdir"):
            new = (CWD_SPELLING if len(operands) > 1 else "~" if not operands
                   else (_OLDPWD if self.prev is None else self.prev) if operands[0] == "-" else self._to(operands[0]))
        elif name == "pushd" and operands and not _STACK_INDEX.fullmatch(operands[0]):
            if "n" in flags:                             # onto the stack, the directory unchanged
                if self._makes(place, []):
                    self.stack.append(self._to(operands[0]))
                return
            stack.append(old)
            new = self._to(operands[0])
        elif name == "pushd":
            new = stack.pop() if stack and not operands else _DIRSTACK
            if new != _DIRSTACK:
                stack.append(old)
        elif "n" in flags:                               # popd -n: the stack alone
            if self.stack and self._makes(place, []):
                self.stack.pop()
            return
        else:
            new = stack.pop() if stack else _DIRSTACK
        if not self._makes(place, self._needs(operands[0]) if named else [new]):
            if not named and name in ("pushd", "popd"):     # after an unmade one bash keeps the entry, zsh drops it
                self.stack = []
            return
        self.prev, self.at, self.stack = old, new, stack


def _logical(path: str) -> str:
    """Directory `path` with `.` and `..` taken off its text, as bash's logical `cd` takes them; a `..` that climbs out of
    `~` stays, and a path holding an expansion or a glob is as written."""
    if not readable(path):
        return path
    home = path == "~" or path.startswith("~/")
    rest = path[2:] if home else path
    p = posixpath.normpath(rest) if rest else "."
    if home:
        return "~" if p == "." else f"~/{p}"
    return "" if p == "." else p


def at_path(at: str, path: str) -> str:
    """Path `path` as a command running in directory `at` (`Command.at`) names it, from where its line starts: under
    `at` (a leading `./` dropped), an absolute or home path as it is."""
    if not at or not path or path.startswith(("/", "~")):
        return path
    while path.startswith("./"):
        path = path[2:]
    return posixpath.join(at, path) if path else at


# How a tool the tables do not name reads its options: getopt, long options spelled out.
_GETOPT = OptionSyntax()


def option_of(word: str, opts: Collection[str], tool: str = "") -> tuple[str, str | None] | None:
    """(the option of `opts` argument `word` gives, its value in `word`, None when that is the next argument), or None when
    it gives none, as `tool` reads its options (`OPTION_SYNTAX`; any other as getopt does, long options spelled out)."""
    if word[:1] != "-" or word in ("-", "--"):
        return None
    clusters, prefixes, whole = OPTION_SYNTAX.get(tool, _GETOPT)
    name, eq, value = word.partition("=")
    held = value if eq else None
    # a single-dash option of more letters may be given with two dashes too (`--iR`)
    for opt in (name, name[1:] if name.startswith("--") and len(name) > 3 else ""):
        if opt in opts:
            return opt, held
    if prefixes and len(name) > 2 and name not in whole and (name.startswith("--") or not clusters):
        stems = (name, name[1:]) if not clusters and name.startswith("--") else (name,)
        if hits := sorted({o for o in opts for s in stems if len(o) > len(s) and o.startswith(s)}):
            return hits[0], held                         # a prefix of several gives the first by name
    if name.startswith("--") or not clusters:
        return None
    if attached := [o for o in opts if len(o) > 2 and o[1] != "-" and word.startswith(o)]:
        opt = max(attached, key=len)
        return opt, word[len(opt):]
    # a cluster: flags, then the letter of `opts` that takes the rest of the word (`-vtDIR`) or the next one (`-sko f`)
    for n, ch in enumerate(word[1:], 2):
        if f"-{ch}" in opts:
            return f"-{ch}", word[n:] or None
        if not ch.isalnum():
            break
    return None


# What stands before a simple command's first command word that no row reads: a keyword a command word may follow, a
# brace that opens or closes a group.
_LEADS = LEAD_KEYWORDS | {"{", "}"}


def command_start(words: Sequence[str]) -> int:
    """Where the first command word of the simple command of bash words `words` stands: past its assignments, the
    leading keywords no row names (`time` has one: `/usr/bin/time` and the keyword read alike) and `function f {`."""
    k = 3 if len(words) > 2 and words[0] == "function" and words[2] == "{" else 0
    while k < len(words) and (ASSIGNMENT.fullmatch(words[k]) or words[k] in _LEADS and words[k] not in by_name()):
        k += 1
    return k


def command_name(word: str) -> str:
    """The program command word `word` runs, as the tables name it: its base name, lower-cased (`/usr/bin/NC`: `nc`), a
    Windows program's file by its name after a `\\` too, without its `.exe` (`C:\\Tools\\nc.exe`, `PING.EXE`)."""
    base = posixpath.basename(word).lower()
    return base[:-4].rsplit("\\", 1)[-1] if base.endswith(".exe") else base


def readable(token: str) -> bool:
    return bool(token) and not _UNREADABLE.search(token)


# What `unspelled` puts in place of a part of a path the line does not spell out.
UNSPELLED = "\0"
# Such a part, besides a substitution (`EXPANSION`): a parameter (`$F`, `${f%.b64}`, `$1`, `$$`), a glob (`*`, `?`,
# `[…]`) or a brace (`{a,b}`).
_UNSPELLED_PART = re.compile(r"\$\{[^}]*\}|\$(?:[A-Za-z_]\w*|[0-9@*#?$!-])|[*?]|\[[^\]/]*\]|\{[^{}/]*\}")


def unspelled(path: str) -> str:
    """Path `path`, its quotes removed, with each part the line does not spell out (a substitution, a parameter, a glob, a
    brace) replaced by `UNSPELLED`."""
    out, i = [], 0
    while (m := EXPANSION.search(path, i)) is not None:
        out += [_UNSPELLED_PART.sub(UNSPELLED, path[i:m.start()]), UNSPELLED]
        i = expansion_end(path, m.start())
    out.append(_UNSPELLED_PART.sub(UNSPELLED, path[i:]))
    return "".join(out)
