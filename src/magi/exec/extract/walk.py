"""The walk: a line text read once (`walk`), and the product of that read which every check asks (`Line`;
`docs/architecture/scope.md`, "One reading of a line").

A text is lexed once and cut into its simple commands (`split_text`). The texts its commands hold for another reader (a
substitution, the line `eval` runs, a program on stdin) are read once each and kept (`Line.texts`), down to `DEPTH`. A
text derived from a line (a held text, a decoded word, the line without its here-docs) is read through `Line.of` and
kept on the line it came from.

Checks share a product, so nothing it answers with can change it: frozen types, tuples, and copies that are the
caller's own. What a `Line` computes when first asked it keeps."""
from __future__ import annotations

import bisect
import enum
import functools
import itertools
import posixpath
import re
from collections import Counter
from collections.abc import Callable, Collection, Iterator, Sequence
from dataclasses import dataclass, replace
from typing import Literal, NamedTuple, cast

from magi.exec.extract.arguments import Arg, login, named_whole, temporary
from magi.exec.extract.hosts import DEV_TCP, PLAIN_WORD
from magi.exec.extract.resolve import RUNNERS, Invocation, classed, likely, program, resolve, slots, stdin_of
from magi.exec.extract.resolve import row as tool_row
from magi.exec.extract.shell import (
    CWD_SPELLING,
    EXPANSION,
    INERT_PARTS,
    MOVERS,
    PARTS,
    PIPES,
    STEP_CLOSE,
    STEP_CMD,
    STEP_MARK,
    STEP_OPEN,
    STEP_SUB,
    VAR_REF,
    Combination,
    Cwd,
    Enters,
    Here,
    Word,
    command_name,
    command_start,
    commands_from,
    here_body,
    link_pipes,
    literal_text,
    open_quotes,
    pipe_writers,
    piped_to,
    readable,
    shell_words,
    substitutions,
    unquote,
    unspelled,
    word_parts,
)
from magi.exec.extract.shell import Command as Placed
from magi.exec.extract.specs import Class, Where, by_name, rows
from magi.exec.extract.tables import (
    ARGUMENT_RUNNERS,
    CHDIRS,
    CLOSERS,
    COMMAND_BUILTINS,
    COMPOUND_HEADS,
    CONFIG_FILES,
    CONFIG_TARGET,
    DECLARERS,
    KEEPS_PREFIX,
    KEYWORDS,
    LEAD_KEYWORDS,
    MENTION_TOOLS,
    OPAQUE_SETTERS,
    OPENERS,
    PLAIN_VALUE,
    SEPARATORS,
    WRITE_REDIRS,
    Reader,
)
from magi.exec.extract.trace import (
    ASSIGN,
    POSITIONALS,
    VARIABLE,
    Env,
    bind,
    bound,
    braces,
    fed_by_file,
    leave,
    loop_file,
    union,
    word_values,
)

Span = tuple[int, int]                       # start and end offset in the text a thing stands in

_HEREDOCS = ("<<", "<<-")
_STANDARD = ("-", "0", "1", "2")             # what a `>&` duplicates or closes that the line did not open


@dataclass(frozen=True, slots=True)
class Token:
    """One piece of a text as bash cuts it: a word, an operator, a comment or a here-doc body."""
    kind: Literal["word", "op", "comment", "body"]
    text: str                                # as written
    span: Span
    here: Here | None = None                 # a body: what it says of its here-doc


@dataclass(frozen=True, slots=True)
class Redirection:
    """One redirection of a command: its operator, its target as written and unquoted, and the text it feeds."""
    op: str
    target: str                              # the target word, or a here-doc's delimiter, quotes removed
    span: Span                               # of the target word
    written: str                             # that word as written
    fed: str | None                          # a here-doc's body or a here-string's word; None for a file
    literal: bool                            # the fed text holds no expansion: it is what the command reads
    body: Token | None = None                # a here-doc's body that bash expands: its delimiter is not quoted


@dataclass(frozen=True, slots=True)
class Stdin:
    """The one text a command finds on its stdin where the line spells it, and how it got there."""
    how: Literal["heredoc", "herestring"]
    text: str
    span: Span | None                        # where the text stands: a body, a here-string's word; None: no body


@dataclass(frozen=True, slots=True)
class Command:
    """A simple command: its words, the command it runs, that command's arguments, its redirections and stdin."""
    index: int
    words: tuple[Token, ...]                 # as written, by its braces (`trace.braces`), redirection targets left out
    argv: tuple[str, ...]                    # the words with their quotes removed
    lead: int                                # how many of them are keywords and assignments: its first invocation's
    through: tuple[str, ...]                 # the invocations that run it once per item they read (`xargs`, `find`)
    word: int                                # which word names the program it runs, its last invocation (`resolve`);
                                             # `len(words)` when none does
    name: str                                # that program as the tables name it; "" when no word names one
    likely: bool                             # it is that program by a script's name alone (`resolve.likely`)
    redirections: tuple[Redirection, ...]
    stdin: Stdin | None                      # what the last here-doc or here-string of its redirections feeds it
    before: str                              # the separator before it as written; "" at the start of the text
    joiner: str                              # the separator after it as written (";", "&&", "|", "\n", ")"); "" at the end
    pipe: int | None                         # where the operator of the pipe stands that what it writes to its standard
                                             # output goes down (`shell.pipe_writers`): the pipe after it, or after the
                                             # compound it stands in; None: it goes down none
    span: Span                               # from its first word or redirection to its last
    inside: tuple[str, ...]                  # the compounds open around it, each by the word that opens it: "(", "{",
                                             # "if", "for", "while", "until", "select", "case"

    @property
    def files(self) -> tuple[str, ...]:
        """`argv` for a reader of files: a process substitution is one that holds nothing the line spells, `/dev/null`."""
        return tuple("/dev/null" if w.text.startswith(("<(", ">(")) else a for w, a in zip(self.words, self.argv))

    def substitutions(self) -> Iterator[tuple[int | None, str, Span]]:
        """(which word holds it, None for a redirection's; its command text; where that stands) of each substitution bash
        runs as the command starts: in its words, a redirection's target, a here-string and an unquoted here-doc's body."""
        held = [(k, w.text, w.span[0]) for k, w in enumerate(self.words)]
        held += [(None, r.written, r.span[0]) for r in self.redirections if r.op not in _HEREDOCS]
        bodies = [(None, r.body.text, r.body.span[0]) for r in self.redirections if r.body is not None]
        for quoted, texts in ((True, held), (False, bodies)):
            for k, text, start in texts:
                yield from ((k, text[s:e], (start + s, start + e))
                            for kind, s, e, _dq in word_parts(text, quoted=quoted) if kind not in INERT_PARTS)


@dataclass(frozen=True, slots=True)
class Text:
    """A shell text read once: its tokens and its simple commands."""
    text: str
    tokens: tuple[Token, ...]
    commands: tuple[Command, ...]
    open: bool                               # a quote is left open: the commands are those before the word that opens it

    @property
    def closed(self) -> str:
        """The text up to the word that leaves a quote open, all of it when none does. Bash runs the lines before that word's
        own; the commands before it on its line are kept on the safe side."""
        cut = _opens(self.tokens) if self.open else None
        return self.text if cut is None else self.text[:self.tokens[cut].span[0]]

    def outputs(self, c: Command) -> list[Redirection]:
        """The redirections of `c`, a command of this text, that write a file or a descriptor the line opened (`>&3`); a
        `>&` of a standard one or of `-` writes none."""
        return [r for r in c.redirections if r.op in WRITE_REDIRS and not (r.op == ">&" and r.written in _STANDARD)]

    def writes(self, c: Command) -> list[str]:
        """The files the output redirections of `c`, a command of this text, write (`outputs`), each unquoted."""
        return [r.target for r in self.outputs(c) if not (r.op == ">&" and r.written.isdigit())]

    def kept(self) -> Iterator[Command]:
        """The commands that have a word, write a file or are given their stdin: a redirection that does none of it
        (`2>&1`) is no command a pipe feeds or is fed by."""
        return (c for c in self.commands if c.words or self.writes(c) or any(r.op in _STDIN for r in c.redirections))

    def heads(self) -> Iterator[tuple[str, int]]:
        """(the name, where the head ends) of each function the text defines: `f ()`, `function f`."""
        ws = [t for t in self.tokens if t.kind in ("word", "op")]
        for a, b, c in zip(ws, ws[1:], ws[2:]):
            if a.kind == "word" and a.text[-1] != "=" and (b.text, c.text) == ("(", ")"):      # `H=()` is an array
                yield a.text, c.span[1]
            elif a.text == "function" and b.kind == "word":
                yield b.text, b.span[1]

    def bodies(self) -> Iterator[tuple[str, int, range]]:
        """(the name, "" for a loop; the command that opens it; the commands of its body, a loop's from its `do` on) of
        each function and loop, by index. A function's body may open on a later line than its head."""
        cs, opened = self.commands, list[tuple[str, int, int]]()
        for name, at in self.heads():
            if (n := bisect.bisect_right(cs, at, key=lambda c: c.span[1])) < len(cs):
                c = cs[bisect.bisect_left(cs, at, key=lambda c: c.span[0]) - 1]      # the command the head stands in
                own = sum(w.text in OPENERS and w.span[0] >= at for w in c.words[:c.word + 1])
                opened.append((name, n, len(c.inside) - own + 1))
        opened += [("", n, len(c.inside)) for n, c in enumerate(cs) if c.inside and OPENERS.get(c.inside[-1]) == "done"
                   and c.inside[-1] in (w.text for w in c.words[:c.word + 1])]
        for name, n, depth in opened:
            end = next((m for m in range(n, len(cs)) if len(cs[m].inside) < depth), len(cs))
            yield name, n, range(n if name else next((m for m in range(n, end) if cs[m].argv[:1] == ("do",)), end), end)

    def repeated(self) -> Iterator[Span]:
        """Where each part of the text stands that may run more than once: a function or a loop, from the command that opens
        it on, and a command a runner runs once for each item."""
        starts = [*(c.span[0] for c in self.commands), len(self.text)]
        yield from ((starts[n], starts[body.stop]) for _name, n, body in self.bodies())
        yield from ((starts[c.index], starts[c.index + 1]) for c in self.commands if c.through)

    def less(self, commands: Collection[int], fill: str = "") -> str:
        """This text without the commands `commands` (their indexes) and its comments, but the `#!` line that opens it;
        `fill`: the character that stands for each of theirs."""
        spans = sorted([c.span for c in self.commands if c.index in commands]
                       + [t.span for t in self.tokens if t.kind == "comment" and not (t.span[0] == 0 and t.text[1:2] == "!")])
        kept, at = list[str](), 0
        for s, e in spans:
            kept += (self.text[at:s], fill * (e - s))
            at = e
        return "".join((*kept, self.text[at:]))


class HereDoc(NamedTuple):
    """A here-doc taken out of a line (`Line.heredocs`), its offsets those of the line; `Line.rest` gives it with `at` where
    its command's line ends in the line without the bodies."""
    path: str          # the file a `cat` writes it to; "" when a program reads it
    body: str          # the content (an unquoted body's escapes resolved, its variables and substitutions as written)
    runs: str          # the shell or interpreter that runs it as its program; "" for a written file
    commands: str      # an unquoted body's `$(…)`/backtick command texts, one per line: they run with the line
    at: int            # where its body starts: the commands of its line stand before, its variables are traced there
    expands: bool      # unquoted delimiter: the body's variables expand as the line runs
    span: Span         # what it takes of the line: from where its command starts to the end of the line that ends it
    kept: str          # what stays of that for the readers of the line: its command without the redirection


def _token(w: Word) -> Token:
    kind = "body" if w.here is not None else "comment" if w.comment else "op" if w.op else "word"
    return Token(kind, w.text, (w.start, w.end), w.here)


def _word(t: Token) -> Word:
    return Word(t.text, t.span[0], t.span[1], t.kind == "op", t.kind == "comment", t.here)


def split_text(text: str) -> Text:
    """`text` lexed once and split into its simple commands; a redirection's target and a here-doc's delimiter are no
    words of one. Where a word leaves a quote open (`Text.open`), the commands are those before it."""
    tokens = tuple(map(_token, shell_words(text, comments=True, bodies=True)))
    cut = _opens(tokens)
    read = tokens if cut is None else tokens[:cut]
    limit = len(text) if cut is None else tokens[cut].span[0]
    ws = [t for t in read if t.here is None and t.kind != "comment"]
    pipes = pipe_writers(text[:limit], map(_word, ws))
    return Text(text, tokens, _Split(_bodies(text, limit, read, ws), pipes, limit).read(ws), cut is not None)


def _opens(tokens: Sequence[Token]) -> int | None:
    """Which of `tokens` is the first word that leaves a quote open (`open_quotes`); None when none does."""
    return next((k for k, t in enumerate(tokens) if t.kind == "word" and open_quotes(t.text)), None)


def _bodies(text: str, limit: int, read: tuple[Token, ...], ws: list[Token]) -> dict[int, Token]:
    """The body each here-doc of `read` feeds, by where its delimiter word starts. A word the lexer takes as a delimiter
    further on (`<< ; EOF`) is none: the next here-doc of the line is read from where that one's body starts."""
    delimiters = {b.span[0]: b for a, b in itertools.pairwise(ws)
                  if a.kind == "op" and a.text in _HEREDOCS and b.kind == "word"}
    out: dict[int, Token] = {}
    unread: int | None = None
    for t in read:
        if t.here is None:
            unread = None
        elif t.here.word not in delimiters:
            unread = t.span[0] if unread is None else unread
        elif unread is None:
            out[t.here.word] = t
        else:
            body, here = here_body(text[:limit], unread, _word(delimiters[t.here.word]), t.here.tabs)
            unread = here.past
            out[here.word] = _token(body)
    return out


class _Split:
    """The simple commands of a text's words and operators as they are read in order (`read`), the here-doc bodies
    among its tokens given by their delimiters (`_bodies`)."""

    def __init__(self, bodies: dict[int, Token], pipes: dict[int, int], end: int) -> None:
        self.bodies = bodies
        self.pipes = pipes                               # `shell.pipe_writers` of the text
        self.end = end                                   # where the text read ends
        self.out: list[Command] = []
        self.inside: list[str] = []                      # the compounds open where the command being read stands
        self.before = ""                                 # the separator before it
        self._begin()

    def _begin(self) -> None:
        self.words: list[Token] = []
        self.redirections: list[Redirection] = []
        self.stdin: Stdin | None = None
        self.span: Span | None = None

    def read(self, ws: list[Token]) -> tuple[Command, ...]:
        k = 0
        while k < len(ws):
            w = ws[k]
            k += 1
            if w.kind == "op" and (w.text in SEPARATORS or w.text == "\n"):
                self._end(w.text, w.span[0])
                continue
            self.span = (w.span[0] if self.span is None else self.span[0], w.span[1])
            if w.kind == "word":
                self.words += [w] if "{" not in w.text else (replace(w, text=made) for made in braces(w.text))
            elif k < len(ws) and ws[k].kind == "word":   # a redirection: its target or here-doc word is no argument
                self._redirect(w.text, ws[k])
                k += 1
        self._end("", self.end)
        return tuple(self.out)

    def _redirect(self, op: str, target: Token) -> None:
        body = self.bodies.get(target.span[0]) if op in _HEREDOCS else None
        fed, literal = _fed(op, target, body)
        expanded = None if body is None or body.here is None or body.here.quoted else body
        self.redirections.append(Redirection(op, unquote(target.text), target.span, target.text, fed, literal, expanded))
        if fed is not None:
            where = None if op in _HEREDOCS else target.span
            where = where if body is None else (body.span[0], body.span[0] + len(fed))
            self.stdin = Stdin("herestring" if op == "<<<" else "heredoc", fed, where)
        assert self.span is not None                     # its operator was read
        self.span = (self.span[0], target.span[1])

    def _end(self, joiner: str, at: int) -> None:
        """End the command being read at separator `joiner`, which stands at `at` ("": the end of the text)."""
        if self.words or self.redirections:
            self._keywords()
            assert self.span is not None
            self.out.append(_command(len(self.out), tuple(self.words), tuple(self.redirections), self.stdin,
                                     self.before, joiner, self.pipes.get(at), self.span, tuple(self.inside)))
        if joiner == "(":
            self.inside.append("(")
        elif joiner == ")" and self.inside[-1:] == ["("]:     # any other `)` closes a `case` pattern
            self.inside.pop()
        self.before = joiner
        self._begin()

    def _keywords(self) -> None:
        """Open and close the compounds the keywords at the head of the command being read open and close: a closer
        closes only the compound it matches."""
        for w in self.words[2 if self.words[0].text == "function" else 0:] if self.words else ():
            if w.text in OPENERS:
                self.inside.append(w.text)
            elif w.text in CLOSERS:
                if self.inside[-1:] and OPENERS.get(self.inside[-1]) == w.text:
                    self.inside.pop()
            elif w.text not in LEAD_KEYWORDS:
                break


def _fed(op: str, target: Token, body: Token | None) -> tuple[str | None, bool]:
    """(the text redirection `op` feeds the command's stdin, None unless it is a here-doc or a here-string; whether it
    holds no expansion, so that it is what the command reads)."""
    if op in _HEREDOCS:
        if body is None or body.here is None:
            return "", True
        text = body.text.removesuffix("\n")
        return text, body.here.quoted or re.search(r"[$`]", text) is None
    if op == "<<<":
        return unquote(target.text), literal_text(target.text)
    return None, False


def _command(index: int, words: tuple[Token, ...], redirections: tuple[Redirection, ...], stdin: Stdin | None,
             before: str, joiner: str, pipe: int | None, span: Span, inside: tuple[str, ...]) -> Command:
    argv = tuple(unquote(w.text) for w in words)
    found = resolve(argv)                # before its first invocation; the fan-out ones past it; the program's word
    lead, at, name = (found[0].word, found[-1].word, found[-1].name) if found else (len(argv), len(argv), "")
    through = tuple(i.name for i in found[:-1] if classed(i.name, (), "fan-out"))
    return Command(index, words, argv, lead, through, at, name, likely(argv, at) if len(found) > 1 else False,
                   redirections, stdin, before, joiner, pipe, span, inside)


def _steps(part: Text, program: Callable[[str], tuple[tuple, ...]]) -> tuple[tuple, ...]:
    """The steps of `part`, which leaves no quote open, as `shell.commands_from` reads them, a command after those of its
    substitutions. `program`: a text's steps."""
    steps: list[tuple] = []
    commands = iter(part.commands)
    pending = next(commands, None)
    for t in part.tokens:
        if t.kind != "op" or not (t.text in SEPARATORS or t.text == "\n"):
            continue
        if pending is not None and pending.span[0] < t.span[0]:
            steps += _command_steps(pending, program)
            pending = next(commands, None)
        if t.text in ("(", ")"):
            steps.append((STEP_OPEN if t.text == "(" else STEP_CLOSE,))
        steps.append((STEP_MARK, t.span[1]))
    if pending is not None:
        steps += _command_steps(pending, program)
    return link_pipes(steps, {c.span[0]: c.pipe for c in part.commands if c.pipe is not None})


def _command_steps(c: Command, program: Callable[[str], tuple[tuple, ...]]) -> list[tuple]:
    """The steps of command `c`, its substitutions first. In a pipeline or the background it changes no directory but its
    own. A step is kept with the product, so it holds tuples."""
    steps: list[tuple] = [(STEP_SUB, program(text)) for _k, text, _span in c.substitutions()]
    words = c.files
    stdin = tuple(r.target for r in c.redirections if r.op == "<" and not r.target.startswith("<("))
    if words or stdin:
        argv = words[command_start(words):] if c.before not in PIPES and c.joiner not in (*PIPES, "&") else ()
        while argv and (row := by_name().get(command_name(argv[0]))) and row.has("in-shell") \
                and len(found := resolve(argv)) > 1:
            argv = argv[found[1].word:]            # an `in-shell` runner runs its command here: its `cd` moves us
        moves = bool(argv) and command_name(argv[0]) in MOVERS
        steps.append((STEP_CMD, words, stdin, "|" if c.joiner in PIPES else ";", tuple(argv) if moves else None,
                      c.span[0]))
    return steps


class _Found(NamedTuple):
    """Where a here-doc operator stands (`_here`)."""
    part: Text            # the text that holds it
    base: int             # where that text starts in the line
    token: int            # which of that text's tokens it is; -1: it stands inside a word
    seg: int              # where its simple command starts in the line


def _here(part: Text, base: int, k: int, seg: int, texts: Callable[[str], Text]) -> _Found | None:
    """The first here-doc operator of `part` from its token `k` on, one in a word's substitution included; `base`, `seg`:
    where `part` and the command being read start in the line; `texts`: a held text's product."""
    for j in range(k, len(part.tokens)):
        t = part.tokens[j]
        if t.kind == "op":
            if t.text in _HEREDOCS:
                return _Found(part, base, j, seg)
            cut = max(map(t.text.rfind, "\n;&|("))       # what follows a separator, `&` or `(` starts a command
            if cut >= 0 and "<" not in t.text and ">" not in t.text:
                seg = base + t.span[0] + cut + 1
        elif t.kind == "word" and PARTS.search(t.text) and (found := _held_here(part, base, t, seg, texts)):
            return found
    return None


def _held_here(part: Text, base: int, word: Token, seg: int, texts: Callable[[str], Text]) -> _Found | None:
    """The first here-doc operator `word` holds outside double quotes. A substitution's command starts where the
    substitution does, one in backticks where the command around them starts."""
    for kind, s, e, quoted in word_parts(word.text, quoted=True):
        start = base + word.span[0] + s
        if quoted:
            continue
        if kind == "<<":
            return _Found(part, base, -1, seg)
        found = _here(texts(word.text[s:e]), start, 0, seg if kind == "`" else start, texts)
        if found is not None:
            return found
    return None


def _line(part: Text, seg: int, end: int) -> tuple[list[Word], bool]:
    """(the words of `part` from `seg` to the newline at `end`; whether they are tokens of `part`): a word that runs
    past the newline ends there, and a backslash that continues the line is a word."""
    k = bisect.bisect_left(part.tokens, seg, key=lambda t: t.span[0])
    ws: list[Word] = []
    whole = True
    for t in itertools.islice(part.tokens, k, None):
        if t.span[0] >= end:
            break
        cut = min(t.span[1], end)
        whole = whole and cut == t.span[1]
        ws.append(Word(part.text[t.span[0]:cut], t.span[0], cut, t.kind == "op", t.kind == "comment"))
    if seg < end and part.text[end - 1] == "\\" and (not ws or ws[-1].end < end):
        return [*ws, Word("\\", end - 1, end, False)], False
    return ws, whole


def _body_token(part: Text, end: int) -> int | None:
    """Which token of `part` is the here-doc body its lexer read after the newline at `end`; None when it read none
    there."""
    k = bisect.bisect_left(part.tokens, end, key=lambda t: t.span[0])
    after = part.tokens[k:k + 2]
    return k + 1 if len(after) == 2 and after[0].span[0] == end and after[1].here is not None else None


def _take(text: str, top: Text, found: _Found) -> tuple[HereDoc, int | None] | None:
    """(the here-doc at `found` taken out of `text`; the index of `top`'s token after its body, None when the text after
    it has to be read anew), or None when it is none to take (`_reader`) or no line ends its body."""
    part, base, j, seg = found
    end = part.text.find("\n", seg - base) if j >= 0 and seg >= base else -1
    if end < 0:
        return None
    ws, whole = _line(part, seg - base, end)
    op = next((n for n, w in enumerate(ws) if w.op and w.start == part.tokens[j].span[0]), None)
    taken = None if op is None else _reader(part.text, HereLine(seg - base, ws, op, end))
    if taken is None:
        return None
    delimiter = taken.delimiter._replace(start=base + taken.delimiter.start, end=base + taken.delimiter.end)
    k = _body_token(part, end) if whole and part is top else None
    here = None if k is None else part.tokens[k].here
    if k is None or here is None or here.word != delimiter.start:
        read, here = here_body(text, base + end + 1, delimiter, taken.tabs)
        content, after = read.text, None
    else:
        content, after = part.tokens[k].text, k + 1
    if not here.closed:
        return None
    return _doc(content, here, taken.path, taken.runs, taken.keep, base + end + 1, seg), after


def _doc(content: str, here: Here, path: str, runs: str, kept: str, at: int, seg: int) -> HereDoc:
    """The here-doc of body `content` as written, which `here` describes."""
    if here.tabs:
        content = _LEADING_TABS.sub("", content)
    # each up to the quote it leaves open, which would hide the next one
    commands = "" if here.quoted else "\n".join(walk(run).closed.text for run in substitutions(content, quoted=False))
    if not here.quoted:
        content = _BODY_ESCAPE.sub(lambda e: "" if e.group(1) == "\n" else e.group(1), content)
    return HereDoc(path, content, runs, commands, at, not here.quoted, (seg, here.past), kept)


def _heredocs(text: str, top: Text, texts: Callable[[str], Text]) -> tuple[HereDoc, ...]:
    """The here-docs taken out of line text `text` (`top`: its product), in order, up to the first `_take` refuses. A
    text holding `$'` outside the bodies its lexer reads (`_outside_bodies`) has none taken out."""
    docs: list[HereDoc] = []
    offset = k = seg = 0
    while "<<" in text and not _outside_bodies(top, "$'") and (found := _here(top, 0, k, seg, texts)) is not None:
        took = _take(text, top, found)
        if took is None:
            break
        doc, after = took
        docs.append(doc._replace(at=offset + doc.at, span=(offset + doc.span[0], offset + doc.span[1])))
        k, seg = after or 0, doc.span[1]
        if after is None:
            offset, text = offset + doc.span[1], text[doc.span[1]:]
            top, seg = texts(text), 0
    return tuple(docs)


def _outside_bodies(top: Text, mark: str) -> bool:
    """Whether text `top` holds `mark` outside the here-doc bodies its lexer reads; a body inside a substitution is part
    of a word, so it counts as outside."""
    at = 0
    for t in top.tokens:
        if t.kind == "body":
            if mark in top.text[at:t.span[0]]:
                return True
            at = t.span[1]
    return mark in top.text[at:]


# ------------------------------------------------------------------------------------------------ the variables

_ARRAY = re.compile(r"([A-Za-z_]\w*)(\+?)=")             # the word before the `(` of an array: `H=(a b)`
_ELEMENT = re.compile(r"([A-Za-z_]\w*)\[[^\]]*\](\+?)=(.*)", re.DOTALL)    # an array element's assignment: `H[1]=a`
_KEYED = re.compile(r"\[[^\]]*\]=")                      # the subscript an element of an array's list names: `[1]=a`
_DEFAULTED = re.compile(r"\$\{([A-Za-z_]\w*):?=")        # `${H:=x}` assigns where it expands
_READ_VALUES = ("-p", "-t", "-n", "-N", "-d", "-u", "-i")    # the options of `read` that take a value
_NO_COMMAND = COMPOUND_HEADS | {"function"}              # the keywords the words after which name no command
_AND = "&&"


# Whether a command may not run: never, by the compound it stands in, past which alone what the variables held stays
# possible, or by itself (after `||`, in a pipe), which leaves that possible from there on.
type _Unsure = Literal["", "inside", "itself"]


class _Effect(NamedTuple):
    """One change a command makes to the variables: a method of `_Variables` and what it takes."""
    op: str
    names: tuple[str, ...] = ()              # the variables it changes
    words: tuple[str, ...] | None = None     # the words as written whose values they take
    cond: _Unsure = ""


class _Run(NamedTuple):
    """A builtin that sets variables, as the reader of its words takes it (`_SETTERS`)."""
    name: str
    args: list[str]                          # the words after it as written
    argv: tuple[str, ...]                    # those words with their quotes removed
    command: Command
    cond: _Unsure
    loop: str                                # the loop whose condition it is: "while", "until" or ""
    end: int                                 # where the separator after it stands
    feed: list[str]                          # the words of the command that pipes into it; none when none does


def _assigned(word: str, cond: _Unsure) -> _Effect:
    """What assignment word `word` does: an element's value (`H[1]=a`) joins what its array held, and a `+=` untraces the
    variable."""
    m = ASSIGN.fullmatch(word) or _ELEMENT.fullmatch(word)
    assert m is not None
    name, plus, raw = m.groups()
    if plus or raw.startswith("("):
        return _Effect("drop", (name,))
    return _Effect("assign" if m.re is ASSIGN else "append", (name,), (raw,), cond)


class _Effects:
    """What the commands of a text do to its variables (`read`): for each separator and the text's end, the changes of the
    command before it. A prefix assignment (`H=x cmd`) binds nothing."""

    def __init__(self, part: Text) -> None:
        self.text = part.text
        self.tokens = [t for t in part.tokens if t.here is None and t.kind != "comment"]
        # a text with a quote left open: the commands of every token, those after the quote too
        commands = _Split({}, {}, len(part.text)).read(self.tokens) if part.open else part.commands
        self.commands = iter(commands)
        self.pending = next(self.commands, None)         # the first command not read yet
        self.k = 0                                       # the first token not read yet
        self.open: list[str] = []                        # the compounds and `&&` chains open, each by what opens it
        self.prev: list[str] = []                        # the words of the command before, and the separator after it
        self.prev_sep = ""
        self.effects: list[_Effect] = []                 # the changes of the command being read

    def read(self) -> tuple[tuple[int, tuple[_Effect, ...]], ...]:
        steps: list[tuple[int, tuple[_Effect, ...]]] = []
        while self.k < len(self.tokens):
            c, sep, end = self._next()
            ws = [w.text for w in c.words] if c is not None else []
            if sep == "(" and ws and _ARRAY.fullmatch(ws[-1]):
                self._array(ws)
            elif sep == "(" and ws and (len(ws) == 1 and self._closed() or ws[0] == "function"):
                self.k += self._closed()                 # f() …: a function's positionals are its own arguments
                self.effects.append(_Effect("drop", POSITIONALS))
                self.prev, self.prev_sep = [], ""
            else:
                self._simple(c, ws, sep, end)
            steps.append((end, tuple(self.effects)))
            self.effects = []
        self._unchain()                                  # a chain an array's `)` ends
        return (*steps, (len(self.text), tuple(self.effects))) if self.effects else tuple(steps)

    def _next(self) -> tuple[Command | None, str, int]:
        """(the command before the next separator, None when no word of one stands there; the separator, "" at the
        end of the text; where it stands), read past."""
        k = self.k
        while k < len(self.tokens) and (self.tokens[k].kind != "op"
                                        or self.tokens[k].text not in SEPARATORS and self.tokens[k].text != "\n"):
            k += 1
        sep, end = (self.tokens[k].text, self.tokens[k].span[0]) if k < len(self.tokens) else ("", len(self.text))
        self.k = k + 1
        c = self.pending
        if c is None or c.span[0] >= end:
            return None, sep, end
        self.pending = next(self.commands, None)
        return c, sep, end

    def _closed(self) -> bool:
        """Whether the next token is a `)`."""
        return self.k < len(self.tokens) and self.tokens[self.k].text == ")"

    def _array(self, ws: list[str]) -> None:
        """Read the array whose `(` was just read past; `ws`: the words before the `(`, its `H=` last. It is untraced where
        an option makes it associative or a reference (`-A`, `-n`) or an operator stands in its list."""
        m = _ARRAY.fullmatch(ws[-1])
        assert m is not None
        name, plus = m.groups()
        cond = self._unsure()
        self._keywords(ws[:-1])
        k = next((j for j in range(self.k, len(self.tokens)) if self.tokens[j].text == ")"), len(self.tokens))
        inside = self.tokens[self.k:k]
        end = self.tokens[k].span[0] if k < len(self.tokens) else len(self.text)
        while self.pending is not None and self.pending.span[0] < end:
            self.pending = next(self.commands, None)
        self.k = k + 1
        opaque = (any(w[:1] in "-+" and set(w[1:]) & set("An") for w in ws[:-1])
                  or any(t.kind != "word" and t.text != "\n" for t in inside))
        self.effects.append(_Effect("drop" if opaque else "append" if plus else "array", (name,),
                                    tuple(made for t in inside if t.kind == "word" for made in braces(t.text)), cond))

    def _simple(self, c: Command | None, ws: list[str], sep: str, end: int) -> None:
        """Read simple command `c` (its words `ws`) and the separator `sep` after it, which stands at `end`."""
        if c is not None and ws:
            self._command(c, ws, "itself" if sep in PIPES else self._unsure(), end)
        if sep == _AND and self.open[-1:] != [_AND]:
            self._enter(_AND)
        elif sep not in (_AND, "(", *PIPES):
            self._unchain()
        branch = sep == ";;" or sep == ")" and self.open[-1:] == ["case"]        # in a case, `)` ends a pattern
        if sep == "(":
            self._enter("(")
        elif sep == ")" and not branch:
            self._leave()
        if branch or self.pending is not None and [w.text for w in self.pending.words[:1]] in (["else"], ["elif"]):
            self.effects += [_Effect("leave"), _Effect("enter")]                 # the next one may run without this one
        self.prev, self.prev_sep = ws, sep

    def _unsure(self) -> _Unsure:
        """Whether a command read here may not run: after `||`, at the end of a pipe or in a compound."""
        return "itself" if self.prev_sep == "||" or self.prev_sep in PIPES else "inside" if any(o != _AND for o in self.open) else ""

    def _enter(self, opener: str) -> None:
        self.open.append(opener)
        self.effects.append(_Effect("chain" if opener == _AND else "enter"))

    def _unchain(self) -> None:
        """Close the `&&` chain read last, where one is open: what its commands change is certain inside the chain, which
        goes on only once they ran, and possible after it."""
        if self.open[-1:] == [_AND]:
            self.open.pop()
            self.effects.append(_Effect("leave"))

    def _leave(self) -> None:
        """Close the compound opened last, whichever closer is read."""
        self._unchain()
        if self.open:
            self.open.pop()
            self.effects.append(_Effect("leave"))

    def _command(self, c: Command, ws: list[str], cond: _Unsure, end: int) -> None:
        """The changes of command `c` (its words `ws`), which may not run when `cond`. The assignments before a builtin that
        keeps them (`KEEPS_PREFIX`) are untraced."""
        head = self._keywords(ws)
        if head is None:
            return
        lead, loop = head
        self.effects += [_Effect("drop", (m.group(1),)) for w in ws[lead:] for m in _DEFAULTED.finditer(w)]
        k = lead
        while k < len(ws) and (ASSIGN.fullmatch(ws[k]) or _ELEMENT.fullmatch(ws[k])):
            k += 1
        if k == len(ws):
            self.effects += [_assigned(a, cond) for a in ws[lead:]]
            return
        prefix = tuple(a.split("=", 1)[0].rstrip("+") for a in ws[lead:k])
        while c.argv[k] in COMMAND_BUILTINS and k + 1 < len(ws):
            k += 1
        name = c.argv[k]
        if name in KEEPS_PREFIX:
            self.effects.append(_Effect("drop", prefix))
        if (setter := _SETTERS.get(name)) is not None:
            feed = self.prev if self.prev_sep in PIPES else []
            self.effects += setter(self, _Run(name, ws[k + 1:], c.argv[k + 1:], c, cond, loop, end, feed))

    def _keywords(self, ws: list[str]) -> tuple[int, str] | None:
        """Follow the keywords at the head of words `ws`: (how many they are, the last `while` or `until` of them, "" for
        none); None when the words after them name no command (`_NO_COMMAND`)."""
        loop = ""
        for k, kw in enumerate(ws):
            if kw not in KEYWORDS:
                return k, loop
            if kw in CLOSERS:
                self._leave()
            elif kw == "for":
                self._for(ws[k + 1:])
            elif kw in OPENERS:
                self._enter(kw)
                loop = kw if kw in ("while", "until") else loop
            elif kw == "function":
                self.effects.append(_Effect("drop", POSITIONALS))
            if kw in _NO_COMMAND:
                return None
        return len(ws), loop

    def _for(self, ws: list[str]) -> None:
        """Open the `for` whose words after the keyword are `ws`; one with no list (`for h; do`) loops over the
        positionals."""
        self.open.append("for")
        if ws and VARIABLE.fullmatch(ws[0]):
            self.effects.append(_Effect("loop", (ws[0],), tuple(ws[2:]) if ws[1:2] == ["in"] else None))
        else:
            self.effects.append(_Effect("enter"))

    def _declared(self, run: _Run) -> list[_Effect]:
        """`export H=x`, `declare`, `local` and the like: `local H` and each name under an option that makes arrays or
        references are untraced."""
        arrays = any(a[:1] in "-+" and set(a[1:]) & set("aAn") for a in run.args)
        out: list[_Effect] = []
        for a, bare in zip(run.args, run.argv):
            m = ASSIGN.fullmatch(a) or ASSIGN.fullmatch(bare)        # `export "H=x"`: a quote around the whole
            if a[:1] in "-+":
                continue
            if m is not None and not arrays:
                out.append(_assigned(m.string, run.cond))
            elif m is not None or arrays or run.name == "local":
                out.append(_Effect("drop", (m.group(1) if m else bare,)))
        return out

    def _read(self, run: _Run) -> list[_Effect]:
        """`read`: its variables hold the words of its here-string, or content checked on its own when it or its loop reads
        a file the line names (`read H < f`, `done < f`); else they are untraced, as under `-a`."""
        names: list[str] = []
        arrays = False
        j = 0
        while j < len(run.args):
            a = run.args[j]
            if a[:1] != "-":
                names.append(run.argv[j])
            elif a not in _READ_VALUES:
                arrays = arrays or "a" in a
            j += 2 if a in _READ_VALUES else 1
        read = tuple(names or ["REPLY"])
        here = None if arrays else self._here_string(run.command)
        if here is not None:
            return [_Effect("read", read, (here,), run.cond)]
        if arrays:
            return [_Effect("drop", read)]
        if not run.loop and any(r.op == "<" and readable(r.target) for r in run.command.redirections):
            return [_Effect("hold", read, None, run.cond)]
        if run.loop and (loop_file(self.text, run.end) or fed_by_file(run.feed)):
            return [_Effect("feed", read)]
        return [_Effect("drop", read)]

    def _here_string(self, c: Command) -> str | None:
        """The word of the first here-string of `c` as written, "" when its operator is given none; None when `c`
        has no here-string."""
        k = bisect.bisect_left(self.tokens, c.span[0], key=lambda t: t.span[0])
        own = itertools.takewhile(lambda t: t.span[0] < c.span[1], itertools.islice(self.tokens, k, None))
        for op, word in itertools.pairwise([*own, None]):
            if op is not None and op.kind == "op" and op.text == "<<<":
                return word.text if word is not None and word.kind == "word" else ""
        return None

    def _cleared(self, _run: _Run) -> list[_Effect]:
        return [_Effect("clear")]                        # `source`, `.`, `eval`: what they run sets any variable

    def _unset(self, run: _Run) -> list[_Effect]:
        return [_Effect("drop", tuple(bare for a, bare in zip(run.args, run.argv) if not a.startswith("-")))]

    def _printf(self, run: _Run) -> list[_Effect]:
        """`printf -v H`: the variable named with the option or after it is untraced."""
        after = [*run.args[1:], ""]
        return [_Effect("drop", tuple(a[2:] or b for a, b in zip(run.args, after) if a.startswith("-v")))]

    def _opaque(self, run: _Run) -> list[_Effect]:
        return [_Effect("drop", run.argv)]

    def _shift(self, _run: _Run) -> list[_Effect]:
        return [_Effect("shift")]

    def _set(self, run: _Run) -> list[_Effect]:
        """`set -- a`, `set a`: the positionals after `$0` are untraced."""
        args = run.args
        given = bool(args) and (args[0] == "--" or args[0][:1] not in "-+" or "--" in args)
        return [_Effect("drop", POSITIONALS[1:])] if given else []


# The builtins that set variables, each with the reader of its words: what `source` (an `in-shell` script) runs, any.
_SETTERS: dict[str, Callable[[_Effects, _Run], list[_Effect]]] = {
    **dict.fromkeys(DECLARERS, _Effects._declared),
    "read": _Effects._read,
    **dict.fromkeys((*(n for r in rows() if r.has("in-shell") and any(s.role == "run-shell" for s in r.operands)
                       for n in r.names), *ARGUMENT_RUNNERS), _Effects._cleared),
    "unset": _Effects._unset,
    "printf": _Effects._printf,
    **dict.fromkeys(OPAQUE_SETTERS, _Effects._opaque),
    "shift": _Effects._shift,
    "set": _Effects._set,
}


class _Variables:
    """The variables of a text as its commands change them (`change`); one no entry names is untraced. An open compound or
    `&&` chain keeps what each variable it changes held before it (`trace.leave`)."""

    def __init__(self, env: Env) -> None:
        self.env = dict(env)
        self.frames: list[tuple[str, list[tuple[str, tuple[str, ...] | None]]]] = []

    def change(self, e: _Effect) -> None:
        if self.frames and (e.cond == "inside" or self.frames[-1][0] == "chain"):
            kept = self.frames[-1][1]
            kept += [(n, self.env.get(n)) for n in e.names if all(n != name for name, _ in kept)]
        getattr(self, e.op)(e)

    def enter(self, e: _Effect) -> None:
        self.frames.append((e.op, []))

    chain = enter

    def leave(self, _e: _Effect) -> None:
        leave(self.frames, self.env)

    def loop(self, e: _Effect) -> None:
        """`for h in a b`: the variable holds each word of its list's values, the positionals when it has no list."""
        name, = e.names
        vals = word_values("$@", self.env) if e.words is None else self._listed(e.words)
        self.frames.append((e.op, [(name, self.env.get(name))]))
        bind(self.env, name, vals, False)

    def _listed(self, words: tuple[str, ...]) -> tuple[str, ...] | None:
        """The values of the words of a list (a `for` list, an array's elements), each split at its blanks; None when a
        word of it is untraced."""
        listed = [vals for w in words if (vals := word_values(w, self.env)) is not None]
        return union(*(tuple(x for v in vals for x in v.split()) for vals in listed)) if len(listed) == len(words) else None

    def array(self, e: _Effect) -> None:
        """`H=(a b)`: the variable holds the values of every element, which a reference to any of them or to the
        whole is read as (`trace.element`); an element's own subscript is read past (`[1]=a`)."""
        assert e.words is not None
        bind(self.env, e.names[0], self._listed(tuple(_KEYED.sub("", w, count=1) if w.startswith("[") else w
                                                      for w in e.words)), e.cond == "itself")

    def append(self, e: _Effect) -> None:
        """`H+=(c)`, `H[1]=c`: the array holds those values beside what it held; what a variable not traced before
        held is not known, and the values it is given are still read."""
        name, = e.names
        held = self.env.get(name, ())
        self.array(e)
        if name in self.env:
            self.env[name] = union(held, self.env[name])

    def drop(self, e: _Effect) -> None:
        for name in e.names:
            self.env.pop(name, None)

    def assign(self, e: _Effect) -> None:
        assert e.words is not None
        bind(self.env, e.names[0], word_values(e.words[0], self.env), e.cond == "itself")

    def clear(self, _e: _Effect) -> None:
        self.env.clear()

    def shift(self, _e: _Effect) -> None:
        if "@" in self.env:                              # each positional is any of them
            for p in POSITIONALS[1:10]:
                self.env[p] = self.env["@"]

    def read(self, e: _Effect) -> None:
        """`read H T <<< x`: each variable holds its word of each value of x, the last the words left."""
        assert e.words is not None
        vals = word_values(e.words[0], self.env)
        last = len(e.names) - 1
        parts = [v.split() for v in vals or ()]
        for k, name in enumerate(e.names):
            got = tuple(" ".join(p[k:]) if k == last else (p[k] if k < len(p) else "") for p in parts)
            bind(self.env, name, None if vals is None else union(got), e.cond == "itself")

    def hold(self, e: _Effect) -> None:
        for name in e.names:                             # content checked on its own: traced to no value
            bind(self.env, name, (), e.cond == "itself")

    def feed(self, e: _Effect) -> None:
        for name in e.names:                             # `while read h`: the lines of a file, inside the loop
            self.frames[-1][1].append((name, self.env.get(name)))
            self.env[name] = ()


class Trace:
    """The variables of a line traced on top of those traced before it (`Line.env`): what a reference at each
    place of the line sees. A variable an `Env` does not name is untraced there."""
    __slots__ = ("_ends", "_envs", "_refs")

    def __init__(self, steps: tuple[tuple[int, tuple[_Effect, ...]], ...], refs: dict[str, tuple[int, ...]],
                 base: Env) -> None:
        held = _Variables(base)
        ends, envs = [-1], [dict(held.env)]
        for end, effects in steps:
            for e in effects:
                held.change(e)
            ends.append(end)
            envs.append(dict(held.env) if effects else envs[-1])
        self._ends = tuple(ends)                         # where each separator of the line stands, and its end
        self._envs = tuple(envs)                         # the variables after the command before each
        self._refs = refs                                # where the line refers to each variable

    def _at(self, offset: int) -> Env:
        return self._envs[max(bisect.bisect_left(self._ends, offset) - 1, 0)]

    def at(self, offset: int) -> Env:
        """The variables a reference at `offset` of the line sees: those after the last command that ends before
        it. The dict is the caller's own."""
        return dict(self._at(offset))

    def end(self) -> Env:
        """The variables after the line ran. The dict is the caller's own."""
        return dict(self._envs[-1])

    def values(self, word: str, offset: int) -> tuple[str, ...] | None:
        """Every value text `word` takes at `offset` of the line, its variables expanded and its quotes removed; None when
        a variable in it is untraced there."""
        return word_values(word, self._at(offset))

    def named(self, name: str) -> tuple[str, ...] | None:
        """What `$name` holds wherever the line refers to it, else at the line's end; None when it is untraced at any."""
        held = [self._at(at).get(name) for at in self._refs.get(name, ())] or [self._envs[-1].get(name)]
        traced = [v for v in held if v is not None]
        return union(*traced) if len(traced) == len(held) else None

    @classmethod
    def fixed(cls, base: Env) -> Trace:
        """The trace of a text no shell reads (a program's source): what `base` holds, wherever it is asked."""
        return cls((), {}, base)


def _references(text: str) -> dict[str, tuple[int, ...]]:
    """Where `text` refers to each variable (`shell.VAR_REF`), by its name."""
    refs: dict[str, tuple[int, ...]] = {}
    for m in VAR_REF.finditer(text):
        name = m.group("b") or m.group("n")
        refs[name] = (*refs.get(name, ()), m.start())
    return refs


# The most texts held one in another that are read (a line a command runs, a substitution, a program on stdin).
DEPTH = 16
_STDIN = ("<", "<<", "<<-", "<<<")           # the redirections that give a command its stdin


class Carried(NamedTuple):
    """Where a text or a command runs, and what carried it there."""
    where: Where                             # "here": in the shell the line is given to, whichever machine's that is
    by: tuple[int, int] | None = None        # which text of the line, and which command of that text, hands it to the machine
                                             # it runs on; None: none does


HERE = Carried("here")


def carried(found: Sequence[Invocation], words: Sequence[str], at: Carried, by: tuple[int, int]) -> list[Carried]:
    """Where each of `found`, the invocations of the words `words` of command `by`, runs: the first at `at`, any other where
    the one that runs it does, unless its slot says otherwise or that one is in the class `apart` (`kubectl exec`)."""
    out: list[Carried] = []
    for i in found:
        if i.parent is None:
            out.append(at)
            continue
        p = found[i.parent]
        away = "remote" if i.where == "here" and classed(p.name, words[p.word + 1:p.end], "apart") else i.where
        out.append(out[i.parent] if away == "here" else Carried(away, by))
    return out


class Ran(NamedTuple):
    """One program a command runs of its own words (`Held.ran`): its own, then that of each line which is plainly the rest
    of those words (`eval eval nc h 80`, `ssh h sudo bash`). Such a line is held no deeper than its command."""
    line: int                                # which word its line starts at; 0 for the command itself
    word: int                                # which word names it; the number of words when none does
    name: str                                # the tool it is (`Invocation.name`)
    program: tuple[int, int] | None          # the word that holds the program an interpreter is given inline and
                                             # where the program starts in it, quotes removed; None: it is given none
    at: Carried                              # where that line runs


@dataclass(frozen=True, slots=True)
class Held:
    """One text of a line (`Line.texts`): the line itself, or a text a command holds for another reader, with who
    holds it, how, who reads it, where it stands in the line and what its commands inherit."""
    text: str
    by: tuple[int, int] | None               # which text of the line holds it, and which command of that text; None
                                             # for the line itself
    how: Literal["line", "substitution", "words", "stdin", "program"]
                                             # the line itself; a substitution of one of the holder's words; the
                                             # command line some of its words spell (`resolve.Given`); the program on
                                             # its stdin; the program an interpreter it runs is given inline, found by
                                             # its position (`Ran.program`)
    program: str                             # the interpreter whose program it is; "" where a shell reads it
    words: tuple[int, int] | None            # the holder's words that spell it: the first, and one past the last;
                                             # None for a redirection's substitution, which its span places, and a line no
                                             # `sh` reads (`Given.shell`: nxc's `-x`, rsync's `-e`), which the shell
                                             # reading of the words places nowhere
    offset: int                              # where a command line or a program starts in the first, quotes removed
    span: Span | None                        # a substitution: where it stands in the holder's text
    anchor: int | None                       # the offset in the line where the command of the line starts that holds
                                             # it, itself or through the texts between them; None for the line, whose
                                             # commands stand where they are written
    stdin: str | None                        # what its commands find on their stdin unless they are given another
    depth: int                               # how many texts hold it
    read: Text | None = None                 # its tokens and commands; None: a program, or a text held deeper than
                                             # `DEPTH`
    ran: tuple[tuple[Ran, ...], ...] = ()    # what each command of `read` runs of its own words
    fed: tuple[str | None, ...] = ()         # what each command of `read` finds on its stdin where a redirection of
                                             # the line spells it (`_stdin_text`); None: nothing it spells
    at: Carried = HERE                       # where its commands run
    made: tuple[tuple[str, Carried], ...] = ()       # the substitutions in it that a shell before its own expands, each with
                                             # where (`ssh h "$(cmd)"`: `cmd` runs here)

    @property
    def deep(self) -> bool:
        """Whether it is held deeper than the texts that are read (`DEPTH`): it is not read."""
        return self.depth > DEPTH


class Invoked(NamedTuple):
    """One invocation a line runs (`Line.invocations`): the resolver's (`resolve.Invocation`, its word and parent by
    their places in `words`), the text of the line and the command of it that runs it, and what that command sees."""
    text: int                                # which text of the line holds the command (`Line.texts`)
    command: Command
    words: tuple[str, ...]                   # the command's words from where the line of its chain starts (`Ran.line`),
                                             # its command word as the line's variables hold it (`trace.bound`)
    invocation: Invocation
    env: Callable[[], Env]                   # the variables the command sees, read when asked
    at: Carried                              # where it runs. What it does at another machine by itself its row says

    @property
    def args(self) -> tuple[str, ...]:
        """The invocation's arguments: the words after the one that names it, to its end."""
        return self.words[self.invocation.word + 1:self.invocation.end]

    def classed(self, of: Class) -> bool:
        """Whether the invocation is in class `of` (`resolve.classed`)."""
        return classed(self.invocation.name, self.args, of, self.env)


def pipe_feeds(part: Text) -> dict[int, int]:
    """Which command of `part` reads the pipe each of its commands writes to, by index; a command no command reads after
    is left out."""
    if "|" not in part.text:
        return {}
    kept = list(part.kept())
    pipes = {c.span[0]: c.pipe for c in kept if c.pipe is not None}
    return {kept[k].index: kept[k + to].index
            for k, to in enumerate(piped_to(pipes, [c.span[0] for c in kept])) if to}


def mention_tool(c: Command) -> bool:
    """Whether the command word of `c` is a bare `MENTION_TOOLS` name."""
    return c.word < len(c.words) and c.words[c.word].text in MENTION_TOOLS


def only_mentions(c: Command) -> bool:
    """Whether the arguments of `c` are only text, patterns, local files or program names: a bare mention tool in the
    class `printer`, which writes no file its row names and redirects to no network device."""
    if not mention_tool(c) or any(w.text not in LEAD_KEYWORDS for w in c.words[:c.word]) \
            or any(DEV_TCP.match(r.target) for r in c.redirections):
        return False
    name, args = c.name, c.argv[c.word + 1:]
    tool, read = by_name()[name], slots(name, args)
    if any(a.slot is not None and a.slot.role == "written" for a in read) or not classed(name, args, "printer"):
        return False
    # a printer under a variant of its row alone (`sed -n 1,5p f`): that variant has to read its every word
    return bool(tool.under("printer")) or any(
        v.under("printer") and all(a.option in (*v.names, *tool.reads[1]) if a.index < 0 else a.slot in v.operands
                                   or a.value in v.names for a in read)
        and all(any(a.slot == s for a in read) for s in v.operands if s.matches) for v in tool.variants)


def rewrites(c: Command) -> bool:
    """Whether `c` only rewrites what it reads (class `filter`: `awk '{print $2}'`), run by no other command: whatever
    reads what it prints reads what it is given."""
    return classed(c.name, c.argv[c.word + 1:], "filter") \
        and all(w.text in LEAD_KEYWORDS or ASSIGN.fullmatch(w.text) for w in c.words[:c.word])


def _closes(c: Command) -> bool:
    """Whether `c` closes a compound, whose redirections it holds (`done < f`, `) > f`)."""
    return c.words[0].text in CLOSERS if c.words else c.before == ")"


def _assigns(c: Command) -> bool:
    """Whether `c` only assigns, each variable one plain word (`PLAIN_VALUE`), a redirection's target held to the same.
    `IFS` is refused: it says how every later expansion splits."""
    words = (*c.argv, *(r.target for r in c.redirections))
    return bool(words) and all(
        VARIABLE.fullmatch(name) and name != "IFS" and eq and PLAIN_VALUE.fullmatch(value)
        for name, eq, value in (w.partition("=") for w in words))


def config_file(path: str) -> bool:
    """Whether written path `path` is a resolver or tool configuration: under /etc/, or one `CONFIG_FILES` names. A part
    the line does not spell out (`.ss*`) names none, but any name under such a directory is one (`~/.ssh/$K`)."""
    names = posixpath.normpath(unspelled(path)).split("/")
    if names[0] == "" and len(names) > 1 and names[1] == "etc":
        return True
    for c in CONFIG_FILES:
        want = c.rstrip("/").split("/")
        spans = range(len(names) - len(want) + 1) if c.endswith("/") else [len(names) - len(want)]
        if any(k >= 0 and names[k:k + len(want)] == want for k in spans):
            return True
    return False


_NEWLINE = re.compile(r"(?:\\r)?\\n")                    # a line's end as `printf` and `echo -e` are given it
QUIET_DEVICES = ("/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty")     # the devices a write to which keeps nothing


class _Prints:
    """Where what the mention commands of a line print goes (`quiet`), and which commands of a text only mention what
    they name because nothing reads it (`aside`), each asked once."""

    def __init__(self, line: Line) -> None:
        self.line = line
        self.feeds = functools.cache(lambda k: pipe_feeds(line.part(k)))        # a text: its pipes (`pipe_feeds`)
        self.holders = functools.cache(self._holders)
        self.aside = functools.cache(self._aside)
        self.where = functools.cache(line.where)
        self.closings = functools.cache(self._closings)
        self.named = functools.cache(self._named)
        self.writes = functools.cache(self._writes)
        self.filters: set[tuple[int, int]] = set()       # the commands that hand on what they read (`rewrites`)

    def _holders(self, k: int) -> frozenset[int]:
        """The commands of text `k` that hold a text another reads (a substitution), which runs whatever they are."""
        return frozenset(held.by[1] for held in self.line.texts if held.by is not None and held.by[0] == k)

    def quiet(self, k: int, c: Command) -> bool:
        """Whether `c`, a mention tool's command of text `k`, only mentions what it names: what it prints, by a pipe, a
        substitution or a file, reaches only commands that mention too or rewrite it for such ones (`rewrites`)."""
        return (k, c.index) in self._known[0]

    def said(self, k: int, c: Command) -> bool:
        """Whether what `c` of text `k` is given on its stdin, and prints where it is a mention tool, is only what a tool
        says to the host it connects to (the stdin `raw`): `c` is that tool or prints down a pipe to it alone."""
        return (k, c.index) in self._known[1]

    @functools.cached_property
    def _known(self) -> tuple[set[tuple[int, int]], set[tuple[int, int]]]:
        """(the commands that are `quiet`, those whose text is `said`), by their text and index."""
        found = {(n, d.index): d for n, held in enumerate(self.line.texts)
                 if held.read is not None and not held.read.open for d in held.read.commands
                 if d.name not in self.line.defined}
        mentions = {key for key, d in found.items() if only_mentions(d)}
        self.filters = {key for key, d in found.items() if rewrites(d)}
        printers = {key: found[key] for key in mentions | self.filters}
        # one that names no host sends nothing: it reads its own commands there (`telnet`) or works on the text (`openssl enc`)
        raw = {key for key, d in found.items() if not d.through and not d.likely
               and stdin_of(d.name, args := d.argv[d.word + 1:]) == "raw"
               and any(a.slot is not None and a.slot.kind == "host" and a.value for a in slots(d.name, args))}
        said = {key for key in raw if found[key].stdin is not None} | (self._unread(printers, raw) & mentions if raw else set())
        quiet = self._unread(printers) & mentions
        return quiet, {key for key in said - quiet if self._request(key[0], found[key])}

    def _request(self, k: int, c: Command) -> bool:
        """Whether the text `c` of text `k` prints or finds on its stdin holds no command line, which a shell at the far end
        would run: no line of it names a program a row knows, by a variable's value either, and nothing runs in it here."""
        words = [a.value or "" for a in slots(c.name, c.argv, c.word + 1) if a.index >= 0] if mention_tool(c) else []
        trace = self.line.trace(self.line.before, k)
        todo = ["\n".join((*words, " ".join(words), "" if c.stdin is None else c.stdin.text))]
        for text in todo:                                # with the values of the variables that name a command
            part = self.line._text(_NEWLINE.sub("\n", text))
            if part.open or EXPANSION.search(text) or DEV_TCP.search(text):
                return False
            for i, argv in ((i, d.argv) for d in part.commands for i in resolve(d.argv)):
                vals = trace.values(argv[i.word], c.span[0]) if VAR_REF.search(argv[i.word]) else ()
                if vals is None or tool_row(i.name) is not None:
                    return False
                todo += (v for v in vals if v not in todo)
        return True

    def _unread(self, printers: dict[tuple[int, int], Command], ends: Collection[tuple[int, int]] = ()
                ) -> set[tuple[int, int]]:
        """Those of `printers`, by their text and index, whose output reaches no other command, down a pipe one of `ends`
        aside: each that prints for one that is none (`_readers`) is dropped, and with it those that print for it."""
        kept, drop = set(printers), list[tuple[int, int]]()
        feeding: dict[tuple[int, int] | None, list[tuple[int, int]]] = {}
        for key, c in printers.items():
            readers = self._readers(key[0], c, ends)
            for reader in readers:
                feeding.setdefault(reader, []).append(key)
            if not kept.issuperset(readers):
                drop.append(key)
        while drop:
            if (key := drop.pop()) in kept:
                kept.remove(key)
                drop += feeding.get(key, ())
        return kept

    def _written(self, k: int, n: int) -> list[re.Pattern[str] | None]:
        """A pattern of how the line names each file that command `n`, or a compound it stands in, writes; group 1: the
        name, or the variable that holds it where it is not assigned. None: a file whose readers the line does not show."""
        part, anchor = self.line.part(k), self.line.texts[k].anchor
        c = part.commands[n]
        named: list[re.Pattern[str] | None] = []
        for r in (*self._outputs(k, c), *self.closings(k)[n]):
            ref = VAR_REF.fullmatch(r.target)
            values = (r.target,) if ref is None else self.line.of(part.text).env({}).values(r.target, r.span[0])
            path = values[0] if values is not None and len(values) == 1 else ""
            if path in QUIET_DEVICES:
                continue
            at = self.where()(c.span[0] if anchor is None else anchor)
            if not PLAIN_VALUE.fullmatch(path) or path.startswith("/dev/") or CONFIG_TARGET.search(path) \
                    or r.op == ">&" and path.isdigit() or config_file(posixpath.join(at, path)):
                named.append(None)
                continue
            name, var = re.escape(posixpath.basename(path) or path), "" if ref is None else ref.group("b") or ref.group("n")
            named.append(re.compile(rf"(?<![^\s;|&(]){var}=[^\s;|&<>()]*|({name}|\$\{{?{var}\b)" if var else f"({name})"))
        return named

    def _outputs(self, k: int, c: Command) -> list[Redirection]:
        """The redirections that write what `c` of text `k` prints (`Text.outputs`) and, of one that hands on what it reads
        (`filters`), each file its row says it writes (`tee f`, `sort -o f`), as one that adds to it."""
        out = self.line.part(k).outputs(c)
        for a in slots(c.name, c.argv, c.word + 1) if (k, c.index) in self.filters else ():
            if a.slot is not None and a.slot.role == "written" and a.value is not None:
                w = c.words[a.words[-1]]
                out.append(Redirection(">>", a.value, w.span, w.text, None, False))
        return out

    def _closings(self, k: int) -> list[tuple[Redirection, ...]]:
        """For each command of text `k`, the redirections that write the output of the compounds it stands in, innermost
        first: those of the command that closes each."""
        part = self.line.part(k)
        out: list[tuple[Redirection, ...]] = []
        outer: list[tuple[int, tuple[Redirection, ...]]] = []    # the nearest command after it in fewer compounds, then the
        for c in reversed(part.commands):                        # nearest to that one: how many, and what it and those write
            while outer and outer[-1][0] >= len(c.inside):
                outer.pop()
            out.append(outer[-1][1] if outer else ())
            outer.append((len(c.inside), (*part.outputs(c), *out[-1]) if _closes(c) else out[-1]))
        return out[::-1]

    def _named(self, k: int, named: re.Pattern[str]) -> set[tuple[int, int] | None]:
        """The commands of the line that may read a file text `k` writes (`named`: `_written`): those that name it beyond its
        writes. None among them for one the line does not say (a here-doc's body, a command that holds a text)."""
        words, starts, writes = self.writes(k)
        hits = [(bisect.bisect_right(starts, m.start()) - 1, m[1] is not None) for m in named.finditer(words)]
        if sum(not writes[n][1].op.endswith(">>") for n in {n for n, _own in hits}) > 1:
            return {None}                        # how a pipe a shell reads is fed: `echo cmd > in; sleep 5; echo cmd > in`
        own = Counter(self.line.own(k, writes[n][0]) for n, own in hits if own)
        found = Counter(self._command_at(m.start()) for m in named.finditer(self.spoken) if m[1] is not None)
        held = self.holders(0)
        return {None if n is None or n in held else (0, n) for n, times in found.items() if times > own[n]}

    @functools.cached_property
    def spoken(self) -> str:
        """The line with its comments blank."""
        return self.line.itself.less((), " ")

    def _command_at(self, offset: int) -> int | None:
        commands = self.line.itself.commands
        n = bisect.bisect_right(commands, offset, key=lambda c: c.span[0]) - 1
        return n if n >= 0 and offset < commands[n].span[1] else None

    def _writes(self, k: int) -> tuple[str, list[int], list[tuple[int, Redirection]]]:
        """The output redirections of text `k`, each with its command: their words as written, one after another, where
        each of those starts, and the redirections."""
        part = self.line.part(k)
        writes = [(c.index, r) for c in part.commands for r in self._outputs(k, c) if r.op != "<>"]
        starts = [0, *itertools.accumulate(len(r.written) + 1 for _, r in writes)]
        return "\n".join(r.written for _, r in writes), starts, writes

    def _readers(self, k: int, c: Command, ends: Collection[tuple[int, int]]) -> set[tuple[int, int] | None]:
        """The commands that read what `c` of text `k` prints: down its pipe (none of `ends`), else around its substitution,
        and those that name a file it writes. None among them for one the line does not say, as of a line another command runs."""
        readers: set[tuple[int, int] | None] = set()
        if c.pipe is not None:
            reader = self.feeds(k).get(c.index)
            inside = None if reader is None else self.line.part(k).commands[reader].inside
            readers |= {None if reader is None or inside is None or inside != c.inside[:len(inside)] else (k, reader)} - {*ends}
        elif (held := self.line.texts[k]).by is not None:
            readers.add(held.by if held.how == "substitution" else None)
        for named in self._written(k, c.index):
            readers |= {None} if named is None else self.named(k, named)
        return readers

    def _aside(self, k: int) -> frozenset[int]:
        """The commands of text `k`, by index, whose words no program takes a destination from: the quiet mention commands,
        the `for` lists only those read and, where no other command but a change of directory runs, plain assignments."""
        part = self.line.part(k)
        if part.open:
            return frozenset()
        aside, held = {c.index for c in part.commands if mention_tool(c) and self.quiet(k, c)}, self.holders(k)
        for c in reversed(part.commands):                # an outer list read only by an inner one after it
            if c.name == "for" and [w.text for w in c.words[c.word + 2:c.word + 3]] == ["in"]:
                var = re.escape(c.words[c.word + 1].text)
                if not re.search(rf"(?<!\w){var}(?!\w)", part.less((aside | {c.index}) - held)):
                    aside.add(c.index)
        rest = [c for c in part.commands if c.index in held or c.index not in aside and c.name not in CHDIRS
                and any(w.text not in KEYWORDS for w in c.words)]
        return frozenset(aside | {c.index for c in rest} if all(map(_assigns, rest)) else aside)


def _stdin_text(c: Command, pipe: bool, inherited: str | None) -> str | None:
    """The text command `c` finds on its stdin, chosen as the shell does: its own redirections', else its pipe's, which is
    not read, else what the text that holds it was fed (`inherited`). None: nothing the line spells."""
    if any(r.op in _STDIN for r in c.redirections):
        return None if c.stdin is None else c.stdin.text
    return None if pipe else inherited


class _Hold:
    """The texts of a line in the order they are read (`read`), the inline programs, which no shell reads, last. A text
    several commands hold alike, for one place, is read once, so the work is linear in the line for each of `DEPTH` levels."""

    def __init__(self, texts: Callable[[str], Text]) -> None:
        self.texts = texts                               # the product of a text a shell reads (`Line._text`)
        self.out: list[Held] = []
        self.todo: list[Held] = []
        self.programs: list[Held] = []
        self.seen: set[tuple[str, int | None, str | None, int, str | None, Where]] = set()

    def read(self, text: str) -> tuple[Held, ...]:
        self.todo.append(Held(text, None, "line", "", None, 0, None, None, None, 0))
        while self.todo:
            held = self.todo.pop()
            reader = None if held.how in ("line", "substitution") else held.program
            key = (held.text, held.anchor, held.stdin, held.depth, reader, held.at.where)
            if key in self.seen:
                continue
            self.seen.add(key)
            if held.depth <= DEPTH and not held.program:
                part = self.texts(held.text)
                ran, fed = self._commands(len(self.out), held, part)
                held = replace(held, read=part, ran=ran, fed=fed)
            self.out.append(held)
        return tuple(self.out + self.programs)

    def _commands(self, index: int, held: Held, part: Text
                  ) -> tuple[tuple[tuple[Ran, ...], ...], tuple[str | None, ...]]:
        """What each command of `part`, the product of `held` (the line's text number `index`), runs of its own words
        (`Held.ran`) and finds on its stdin (`Held.fed`); the texts they hold are queued on the way."""
        readers = set(pipe_feeds(part).values())
        ran: list[tuple[Ran, ...]] = []
        feds: list[str | None] = []
        for c in part.commands:
            fed = _stdin_text(c, c.index in readers, held.stdin)
            anchor = c.span[0] if held.anchor is None else held.anchor
            ran.append(self._command(c, held, (index, c.index), anchor, fed))
            feds.append(fed)
        return tuple(ran), tuple(feds)

    def _command(self, c: Command, held: Held, by: tuple[int, int], anchor: int, fed: str | None) -> tuple[Ran, ...]:
        """What command `c` of text `held` runs of its own words, the texts it holds queued in the order they are met. The
        first line it is given that is plainly the rest of its words makes no text: the chain goes on in it."""
        ran: list[Ran] = []
        argv, depth, inner = c.argv, held.depth + 1, list(c.substitutions())
        # a text its words spell holds their substitutions as written: each runs where the first shell that expands it does
        first = {text: held.at for _k, text, _span in inner} | dict(held.made)
        made = tuple(first.items())
        plain = len(argv) - next((n for n, a in enumerate(reversed(argv)) if not PLAIN_WORD.fullmatch(a)), len(argv))
        rest: tuple[int, Carried] | None = (0, held.at)  # which word the line read next starts at, and where that line runs
        while rest is not None:
            (line, at), rest = rest, None
            found = resolve(argv[line:])
            runners = {i.parent for i in found}
            ran += [] if found else [Ran(line, len(argv), "", None, at)]
            for i, stand in (pair for n, pair in enumerate(zip(found, carried(found, argv[line:], at, by))) if n not in runners):
                if i.name in RUNNERS and not i.lines:    # a runner given neither a command nor a line runs none
                    ran.append(Ran(line, len(argv), "", None, at))
                    continue
                word = line + i.word
                p = program(i.name, argv[word + 1:line + i.end])
                inline = None if p is None or p.how != "program" else (word + 1 + p.at, p.offset)
                ran.append(Ran(line, word, i.name, inline, at))
                # read as the program, the text leaves its own commands no stdin to inherit
                if p is not None and p.how == "stdin" and fed:
                    self.todo.append(Held(fed, by, "stdin", "" if p.runs == "shell" else i.name, None, 0, None, anchor,
                                          None, depth, at=stand, made=made))
                if inline is not None and depth <= DEPTH:
                    self.programs.append(Held(argv[inline[0]][inline[1]:], by, "program", i.name, (inline[0], inline[0] + 1),
                                              inline[1], None, anchor, None, depth, at=stand))
                for g in i.lines:
                    s, e = line + g.start, line + g.end
                    to = stand if g.where == "here" else Carried(g.where, by)
                    if rest is None and not g.offset and e == len(argv) and s >= plain:
                        rest = s, to
                        continue
                    self.todo += [Held(text, by, "words", "", (s, e) if g.shell in (None, "sh") else None, g.offset,
                                       None, anchor, fed, depth, at=to, made=made) for text in g.texts(argv[line:])]
        # the commands of a substitution inherit no stdin
        self.todo += [Held(text, by, "substitution", "", None if k is None else (k, k + 1), 0, span, anchor, None, depth,
                           at=first[text]) for k, text, span in inner]
        return tuple(ran)


def _defined(part: Text) -> Iterator[str]:
    """The names `part` defines: a function's (`Text.heads`) and an alias's."""
    yield from (name for name, _end in part.heads())
    for c in part.commands:
        if c.name == "alias":
            yield from (word.partition("=")[0] for word in c.argv[c.word + 1:])


class Tier(enum.IntEnum):
    """What the place of a destination makes of it (ADR-0040): text no program reads as one (`_Prints.aside`, a comment),
    a mention, or a contact, where a program takes a destination."""
    ASIDE = 0
    MENTION = 1
    CONTACT = 2


class Kind(enum.Enum):
    """What a candidate is before the scope decides: its shape and how it was come by."""
    ADDRESS = "address"      # a dotted quad or a CIDR
    RANGE = "range"          # a first-to-last range or an octet pattern
    HOST = "host"            # what a tool takes as its host, whatever its shape; a variable in it is traced at assembly
    URL = "url"              # a URL's host as written
    DEVICE = "device"        # the host of a `/dev/tcp` or `/dev/udp` path as written
    REFERENCE = "reference"  # a URL's or a `/dev/tcp` host that holds a variable or a substitution, as the trace
                             # reads it
    NAME = "name"            # a dotted name in free text
    UNC = "unc"              # the host of a UNC path outside a UNC tool
    DECODED = "decoded"      # what a word carrying URL escapes decodes to: content, read for its own destinations
    VARIABLE = "variable"    # a variable in a word: its command reaches what it holds, which the line names where it
                             # sets it (`assembly._contacts`)
    RANDOM = "random"        # `<tool> <option>` of a tool told to pick its targets at random (`nmap -iR`)


@dataclass(frozen=True, slots=True)
class Place:
    """Where a candidate stands: the text, the span, the command and the argument that hold it, and how it was read."""
    text: int                # which text of the line (`Line.texts`)
    span: Span | None        # where it stands in that text: its own characters, else the word it was read in;
                             # None: no place of the text is known for it
    command: int | None      # the command of that text whose span holds it; None in a comment, a body, and a text
                             # that is not read as commands
    arg: Arg | None          # the argument of that command its word is part of (`Line.holder`)
    at: int                  # where the line names it, and whose variables a reference in it sees (`Trace.values`):
                             # where it starts in the line, in a held text where the command that holds it starts


@dataclass(frozen=True, slots=True)
class Candidate:
    """One thing a text names that may be a destination: what kind it is, its text, its tier and where it stands."""
    kind: Kind
    value: str               # as found: the assembly makes the canonical tokens
    tier: Tier               # what its place makes of it, as the reader reads the line
    place: Place
    skipped: str             # "" or why it names nothing where it stands: "version", "spoof", "escape", "source",
                             # "placeholder", "place"


class Line:
    """A line text read once: the text itself (`itself`), and what each question first asked of it leaves. `before`: the
    variables traced before it, which `invocations` and `given` read it on top of, so no guard reads a line without them."""
    __slots__ = ("_args", "_candidates", "_changes", "_defined", "_derived", "_docs", "_effects", "_held", "_prints",
                 "_programs", "_rest", "_root", "_texts", "_traces", "before", "itself", "text")

    def __init__(self, text: str, before: Env | None = None) -> None:
        self.text = text
        self.before = before or {}
        self.itself = split_text(text)
        self._root = self                                        # the line this one was derived from (`of`)
        self._derived: dict[str, Line] = {}                      # of the root: the products of the texts derived
        self._rest: tuple[Line, tuple[HereDoc, ...]] | None = None
        self._texts: dict[str, Text] = {text: self.itself}       # the texts read for this line, the line first
        self._programs: dict[str, tuple[tuple, ...]] = {}        # their walks' steps (`_program`)
        self._docs: tuple[HereDoc, ...] | None = None
        self._changes: int | None = None
        self._effects: tuple[tuple[tuple[int, tuple[_Effect, ...]], ...], dict[str, tuple[int, ...]]] | None = None
        self._traces: tuple[tuple[tuple, Trace], ...] = ()       # the traces of the last starting variables asked
        self._held: tuple[Held, ...] | None = None
        self._defined: frozenset[str] | None = None
        self._prints: _Prints | None = None
        self._candidates: dict[Reader, tuple[Candidate, ...]] = {}
        self._args: dict[tuple[int, int], dict[int, Arg]] = {}   # of a text and a command of it: the argument of a word

    def of(self, text: str) -> Line:
        """The product of `text`, a text derived from the line, its NUL bytes dropped: built once and kept on the line the
        derivation started from."""
        text = text.replace("\0", "")
        root = self._root
        if text == root.text:
            return root
        if (line := root._derived.get(text)) is None:
            line = root._derived[text] = Line(text, root.before)
            line._root = root
        return line

    @property
    def closed(self) -> Line:
        """The line up to the word that leaves a quote open (`Text.closed`), the line itself when none does."""
        return self.of(self.itself.closed) if self.itself.open else self

    def rest(self) -> tuple[Line, tuple[HereDoc, ...]]:
        """(the line without the bodies of the here-docs taken out of it, those here-docs in order): the line of each keeps
        its command without the redirection. An unquoted body's substitutions, which run with the line, are its `commands`."""
        if self._rest is None:
            docs: list[HereDoc] = []
            out, shift = self.text, 0
            for d in self.heredocs():
                head = f"{out[:d.span[0] + shift]}{d.kept}\n"
                docs.append(d._replace(at=len(head)))
                out, shift = head + self.text[d.span[1]:], len(head) - d.span[1]
            self._rest = self.of(out), tuple(docs)
        return self._rest

    def _text(self, text: str) -> Text:
        """The product of `text`, a text this line's commands hold or the rest of it after a here-doc."""
        if (part := self._texts.get(text)) is None:
            part = self._texts[text] = split_text(text)
        return part

    def _program(self, text: str) -> tuple[tuple, ...]:
        """The steps of `text`, the line or a text it holds, up to a quote left open (`Text.closed`)."""
        if text not in self._programs:
            self._programs[text] = _steps(self._text(self._text(text).closed), self._program)
        return self._programs[text]

    def heredocs(self) -> tuple[HereDoc, ...]:
        """The here-docs taken out of the line (`_heredocs`), in order."""
        if self._docs is None:
            self._docs = _heredocs(self.text, self.itself, self._text)
        return self._docs

    def env(self, base: Env) -> Trace:
        """The line's variables traced on top of `base`, those traced before it. The traces of the last two `base` asked are
        kept."""
        key = tuple(base.items())
        for kept in self._traces:
            if kept[0] == key:
                self._traces = (*(t for t in self._traces if t is not kept), kept)
                return kept[1]
        if self._effects is None:
            self._effects = _Effects(self.itself).read(), _references(self.text)
        trace = Trace(*self._effects, {**temporary(self._root.text), **base})
        self._traces = (*self._traces[-1:], (key, trace))
        return trace

    def runs(self, enters: Enters | None = None, at: str = "") -> list[Placed] | None:
        """The line's simple commands, its substitutions' after its own, each with the directory it runs in (`shell.Cwd`);
        None when a quote is left open. `at`: where the line starts; `enters`: which changes of directory are made."""
        if self.itself.open:
            return None
        return [c._replace(words=list(c.words), stdin=list(c.stdin)) for c in _placed(self, self.text, enters, at)]

    def where(self, enters: Enters | None = None, at: str = "") -> Callable[[int], str]:
        """For an offset in the line, the directory the command that holds it runs in; `$PWD` when a quote is left open.
        `at`, `enters`: as `runs` takes them."""
        if self.itself.open:
            return lambda _offset: CWD_SPELLING
        return _directions(self._program(self.text), Cwd(at, enters, self._program))

    def leaves(self, enters: Enters | None = None, at: str = "") -> str:
        """The directory the line leaves the shell in, where a line typed after it starts; `$PWD` when a quote is left open.
        `at`, `enters`: as `runs` takes them."""
        if self.itself.open:
            return CWD_SPELLING
        cwd = Cwd(at, enters, self._program)
        commands_from(self._program(self.text), cwd)
        return cwd.at

    def spelled(self, text: str) -> str:
        """`text` of the line, then what each variable it refers to held `before` the line."""
        return "\n".join((text, *(v for m in VAR_REF.finditer(text)
                                  for v in self.before.get(m.group("b") or m.group("n"), ()))))

    @property
    def changes(self) -> int:
        """How many changes of directory the walk meets when each is made."""
        if self._changes is None:
            made = Combination()
            self.runs(made)
            self._changes = made.changes
        return self._changes

    def invocations(self) -> Iterator[Invoked]:
        """Every invocation the line runs, outermost first, in each text it reads and each line a command's chain runs, so no
        guard is blind behind a runner another sees. A command word that is a variable is read as what it holds (`bound`)."""
        for t, held in enumerate(self.texts):
            for c, ran in zip(held.read.commands, held.ran, strict=True) if held.read is not None else ():
                seen = functools.partial(self._seen, self.before, t, c.index)
                raws = [w.text for w in c.words]
                for line, at in dict.fromkeys((r.line, r.at) for r in ran):
                    words = bound(c.argv[line:], raws[line:], seen)
                    found = resolve(words)
                    yield from (Invoked(t, c, words, i, seen, stand)
                                for i, stand in zip(found, carried(found, words, at, (t, c.index))))

    def given(self) -> tuple[list[tuple[str, tuple[int, ...]]], dict[int | None, int]]:
        """(texts, each with the earlier ones that stand in it too; which of them holds all a command is given, by its index,
        None the whole line): its own words, what its pipe brings, and each command before it that changes a variable."""
        part, quiet = self.itself, self.prints.aside(0) - self.prints.holders(0)
        starts, texts = [c.span[0] for c in part.commands], list[tuple[str, tuple[int, ...]]]()
        sets = {c.index: "" for c in part.commands if _closes(c) and any(r.op in _STDIN for r in c.redirections)
                or c.name in self.defined}
        at = 0
        for end, effects in _Effects(part).read():
            first, at = at, bisect.bisect_left(starts, end)
            if any(e.names or e.op == "clear" for e in effects):    # with the words its variables take, an array's too
                sets |= dict.fromkeys(range(first, at), " ".join(w for e in effects for w in e.words or ()))
        piped: dict[int, tuple[int, ...]] = {}
        for writer, reader in self.prints.feeds(0).items():
            piped[reader] = (*piped.get(reader, ()), writer)
        # a function's body runs where it is called, so every command of the line comes before it
        late = {n for name, _opener, body in part.bodies() if name for n in body}
        logins, inside, outer, places = self._logins(), False, 0, list[tuple[int, int]]()
        for n, c in enumerate(part.commands):
            outer, inside = outer if inside else n, bool(c.inside)
            own = "\n".join((part.text[slice(*c.span)], sets.get(n, ""), *(r.fed or "" for r in c.redirections)))
            texts.append(("\n".join((self.spelled(own), *logins.get(n, ()))), piped.get(n, ())))
            if n in sets and n not in quiet:             # in a loop, what stands after a command runs before it too
                loops = _closes(c) or any(OPENERS.get(o) == "done" for o in c.inside)
                places.append((outer if loops else n, n))
        places.sort()
        last = len(texts)                                # what the first command finds set: nothing
        texts.append(("", ()))
        for _place, n in places:
            texts.append(("", (len(texts) - 1, n)))
        held: dict[int | None, int] = {}
        for n in range(len(part.commands)):
            held[n] = len(texts)
            before = len(places) if n in late else bisect.bisect_right(places, n, key=lambda place: place[0])
            texts.append(("", (n, last + before)))
        held[None] = len(texts)
        return [*texts, (self.text, tuple(range(len(part.commands))))], held

    def _logins(self) -> dict[int | None, list[str]]:
        """The users the tools of each command of the line read in a word that names more (`arguments.login`), a variable
        in it read as it is traced."""
        out: dict[int | None, list[str]] = {}
        for i in self.invocations():
            for slot, value in ((a.slot, a.value) for a in slots(i.invocation.name, i.args)):
                values = (word_values(value, i.env()) or () if "$" in value else (value,)) if slot and value else ()
                out.setdefault(self.own(i.text, i.command.index), []).extend(filter(None, (login(slot, v) for v in values)))
        return out

    def own(self, text: int, command: int | None) -> int | None:
        """The line's own command that is command `command` of text `text`, or holds it through the texts between them."""
        while (by := self.texts[text].by) is not None:
            text, command = by
        return command

    def per_item(self, text: int, c: Command) -> tuple[int, Command] | None:
        """The command, with its text, that runs the program of `c` once for each item it reads (`xargs`, `find -exec`): `c`
        itself, else the nearest that holds its text in such a line; None where none does. A substitution runs once."""
        how = ""
        while how == "substitution" or not c.through:
            if (held := self.texts[text]).by is None:
                return None
            how, (text, k) = held.how, held.by
            c = self.part(text).commands[k]
        return text, c

    def trace(self, base: Env, text: int) -> Trace:
        """The variables of text `text` of the line, traced on top of those the command that holds it sees, the line's own
        on top of `base` (`env`): the one reading of what a held text's variables hold."""
        by = self.texts[text].by
        return self.env(base) if by is None else self.of(self.texts[text].text).env(self._seen(base, *by))

    def _seen(self, base: Env, text: int, k: int) -> Env:
        """The variables command `k` of text `text` sees (`trace`)."""
        return self.trace(base, text).at(self.part(text).commands[k].span[0])

    @property
    def texts(self) -> tuple[Held, ...]:
        """The texts of the line, the line itself first, in the order they are read (`_Hold`). One held deeper than `DEPTH`
        is among them and is not read."""
        if self._held is None:
            self._held = _Hold(self._text).read(self.text)
        return self._held

    @property
    def defined(self) -> frozenset[str]:
        """The names the line defines, in any text of it, as a function or an alias (`_defined`): the tool rows say
        nothing of a command one of them names, so its row lowers nothing it names to a mention."""
        if self._defined is None:
            self._defined = frozenset(n for held in self.texts if held.read is not None for n in _defined(held.read))
        return self._defined

    def part(self, text: int) -> Text:
        """Text `text` of the line (`texts`), one a shell reads, as it is read."""
        return self.itself if text == 0 else cast(Text, self.texts[text].read)

    @property
    def prints(self) -> _Prints:
        """Where what its mention commands print goes."""
        if self._prints is None:
            self._prints = _Prints(self)
        return self._prints

    def holder(self, text: int, offset: int) -> tuple[int | None, Arg | None]:
        """(the command of text `text` whose span holds `offset` of that text, by its index; the argument of that command the
        word there is part of), None for each where there is none."""
        part = self.itself if text == 0 else self.texts[text].read
        if part is None:
            return None, None
        k = bisect.bisect_right(part.commands, offset, key=lambda c: c.span[0]) - 1
        if k < 0 or offset >= part.commands[k].span[1]:
            return None, None
        c = part.commands[k]
        word = bisect.bisect_right(c.words, offset, key=lambda w: w.span[0]) - 1
        if word < 0 or offset >= c.words[word].span[1]:
            return c.index, None
        return c.index, self.arg(text, c, word)

    def arg(self, text: int, c: Command, word: int) -> Arg | None:
        """The argument word `word` of `c`, a command of text `text`, is part of; None where no row reads `c`: a name the
        line defines or a program file's has none. An option given by a prefix of its name fills no slot."""
        if (args := self._args.get((text, c.index))) is None:     # each word, with the last argument it is in
            read = [] if c.likely or c.name in self.defined else slots(c.name, c.argv, c.word + 1)
            args = self._args[text, c.index] = {w: a if named_whole(a, c.argv) else replace(a, slot=None)
                                                for a in read for w in a.words}
        return args.get(word)

    def args_at(self, text: int, offset: int) -> list[Arg]:
        """The arguments that hold `offset` of text `text`: its own command's (`holder`) and, in the line itself, those
        of each text its commands hold that stands there as written (`stands`), behind any wrapper."""
        args = [self.holder(text, offset)[1]]
        for k, held in enumerate(() if text else self.texts):
            at = None if k == 0 or held.read is None else self.stands(k)
            if at is not None and at <= offset < at + len(held.text):
                args.append(self.holder(k, offset - at)[1])
        return [a for a in args if a is not None]

    def stands(self, text: int) -> int | None:
        """Where text `text` of the line (`texts`) starts in the line, when it and each text that holds it stand in
        their holder as written (`placed`); None otherwise."""
        return next((at for k, (at, _end) in self.places(text, (0, 0)) if k == 0), None)

    def places(self, text: int, span: Span) -> Iterator[tuple[int, Span]]:
        """(text, where) of `span` of text `text`, then of the same characters in each text that holds that one as written
        (`placed`), inside out."""
        at: int | None = 0
        while at is not None:
            span = span[0] + at, span[1] + at
            yield text, span
            by, at = self.texts[text].by, self.placed(text)
            text = text if by is None else by[0]

    def placed(self, text: int) -> int | None:
        """Where text `text` of the line starts in the text that holds it, as written: a substitution, or a text one word
        of its holder spells from the offset it starts at (`Held.offset`, `made_at`); None when it stands otherwise."""
        held = self.texts[text]
        if held.span is not None:
            return held.span[0]
        if held.by is None or held.words is None or held.words[1] - held.words[0] != 1:
            return None
        return made_at(self.part(held.by[0]).commands[held.by[1]].words[held.words[0]], held.offset)

    def candidates(self, reader: Reader) -> tuple[Candidate, ...]:
        """What the line names that may be a destination, read as `reader` reads it, each with where it stands
        (`Candidate`): what the find stage finds (`assembly.find`), asked once for each `reader` and kept."""
        if reader not in self._candidates:
            # the stage is the assembly's, a module that imports this one
            from magi.exec.extract.assembly import find
            self._candidates[reader] = find(self, reader)
        return self._candidates[reader]


def made_at(word: Token, off: int = 0) -> int | None:
    """Where what bash makes of `word` from offset `off` on starts in the text that holds it, when that is the word's own
    characters, bare or in one pair of quotes; None otherwise."""
    made, rest = unquote(word.text), word.text[off:]
    if word.text[:off] != made[:off]:
        return None
    if rest == made[off:]:
        return word.span[0] + off
    quoted = len(rest) > 1 and rest[0] in "'\"" and rest[-1] == rest[0] and rest[1:-1] == made[off:]
    return word.span[0] + off + 1 if quoted else None


def walk(text: str, before: Env | None = None) -> Line:
    """The product of `text` without its NUL bytes, which bash drops; `before`: the variables traced before it."""
    return Line(text.replace("\0", ""), before)


# ------------------------------------------------------------------------------------------------- the here-docs

class HereLine(NamedTuple):
    """The line of a here-doc's command (`_take`)."""
    start: int            # where its simple command starts in the text
    words: list[Word]     # the words from there to the end of its line, placed in the text, a `#` comment one of them
    op: int               # which of them is the here-doc operator
    end: int              # where the line's newline stands


# What each word of a here-doc's line has to match for its body to be taken out (`_reader`), standing for its own text:
# the delimiter, the file a bare `cat` writes, the words of the command that reads the body.
_DELIMITER = re.compile(r"'\w+'|\"\w+\"|\\\w+|\w+")


_PLAIN_FILE = re.compile(r"[^\s;|&<>'\"`$()]+")


_PROGRAM = re.compile(r"[\w./+-]+")


# The leading tabs of a body's lines, which `<<-` drops.
_LEADING_TABS = re.compile(r"^\t+", re.MULTILINE)


# What an unquoted here-doc body's backslash escapes leave: `\$`, `` \` ``, `\\` the character, `\<newline>` nothing.
_BODY_ESCAPE = re.compile(r"\\([$`\\\n])")


class _Taken(NamedTuple):
    """What a here-doc's line says of it (`_reader`)."""
    delimiter: Word    # the delimiter word
    tabs: bool         # `<<-`
    keep: str          # the line it leaves in the command
    path: str          # the file a `cat` writes the body to; "" when a program reads it
    runs: str          # the shell or interpreter that runs the body as its program; "" for a written file


def _reader(command: str, line: HereLine) -> _Taken | None:
    """What the here-doc of `line` is: the program of a command that reads one on stdin (`python3 -`), or the content of
    the file a bare `cat` writes. None for any other line, and where a word of it is not plain."""
    ws, k = line.words, line.op
    gaps = [command[a:b] for a, b in zip([line.start, *(w.end for w in ws)], [*(w.start for w in ws), line.end])]
    if any(g.strip(" \t") for g in gaps) or k + 2 > len(ws) or not _DELIMITER.fullmatch(ws[k + 1].text):
        return None
    apart = [bool(g) or w.text.endswith((" ", "\t")) for g, w in zip(gaps[1:], ws)]   # a blank after each word
    if len(ws) == k + 4:                                 # `cat <<EOF > f`
        words, redirect = ws[:k] if apart[k + 1] else [], ws[k + 2:]
    elif len(ws) == k + 2 and k >= 3 and ws[k - 2].text in (">", ">>"):   # `cat > f <<EOF`
        words, redirect = ws[:k - 2] if apart[k - 1] else [], ws[k - 2:k]
    else:
        words, redirect = ws[:k] if len(ws) == k + 2 else [], []
    texts = [w.text for w in words]
    if not words or not all(apart[:len(words)]) or not all(map(_PROGRAM.fullmatch, texts)) \
            or not (found := resolve(texts)):
        return None
    name, args = found[-1].name, texts[found[-1].word + 1:]
    if not redirect:
        return None if stdin_of(name, args) != "program" else _Taken(ws[k + 1], ws[k].text == "<<-", " ".join(texts),
                                                                     "", name)
    path = redirect[1].text.rstrip(" \t")
    if args or (r := tool_row(name)) is None or not r.has("pass-through") or redirect[0].text not in (">", ">>") \
            or redirect[1].op or not _PLAIN_FILE.fullmatch(path):
        return None
    # what is written to a configuration or a device stays command text
    if CONFIG_TARGET.search(path) or path.startswith("/dev/") and path != "/dev/null":
        return None
    return _Taken(ws[k + 1], ws[k].text == "<<-", f"{' '.join(texts)} {redirect[0].text} {path}", path, "")


def _placed(line: Line, text: str, enters: Enters | None, at: str) -> list[Placed]:
    """`Line.runs` of `text`, the line or a text it holds, up to a quote left open, the words and the stdin files of each
    command the product's own tuples."""
    return commands_from(line._program(text), Cwd(at, enters, line._program))


def _directions(program: tuple[tuple, ...], cwd: Cwd) -> Callable[[int], str]:
    """Where the commands of `program` run from the directory `cwd` holds: for an offset in its text, the directory
    the changes before the command that holds it leave the shell in (`Line.where`)."""
    marks = [(0, cwd.at)]
    commands_from(program, cwd, marks)
    ends = [end for end, _ in marks]
    return lambda offset: marks[bisect.bisect_right(ends, offset) - 1][1]
