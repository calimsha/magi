"""What the tools of a line name, found by role on the walk's positions: hosts, range pairs and the option that picks
targets at random, each a `Hit` with its tier (`read`), credentials (`credentials`) and the accounts a command acts on
(`subjects`). `docs/architecture/scope.md` describes the design.

- Every command the walk sees run is read, in each text of the line and behind any runner (`walk.Ran`), its words by the
  row of its tool.
- What a sender (`tables.SENDERS`) is handed, or finds on its stdin where the line spells it, is read as a line of its
  own (`_Hits._payload`); an interpreter's program by the command lines its string literals spell (`spelled`).
- In content and on a typed line, whose reader may be no bash, every word that names a program starts its command
  (`_runs`), as in a call of a name the line defines, and what is no word of a command is read too (`_apart`)."""
from __future__ import annotations

import bisect
import functools
import itertools
import posixpath
import re
import shlex
from collections.abc import Callable, Iterator, Sequence
from typing import NamedTuple

from magi.exec.extract.arguments import Exact, arguments, is_text, placed
from magi.exec.extract.hosts import IPV4, SLOTTED, STRING_LIT, slot_hosts
from magi.exec.extract.resolve import classed, language, reached, resolve, slots, stdin_of
from magi.exec.extract.shell import (
    EXPANSION,
    VAR_REF,
    command_name,
    expansion_end,
    opened_at,
    unquote,
    word_parts,
)
from magi.exec.extract.specs import by_name
from magi.exec.extract.tables import (
    ARGUMENT_RUNNERS,
    COMPOUND_HEADS,
    INLINE_FIRST_POSITIONAL,
    INLINE_RUNNERS,
    NETWORK,
    SENDERS,
    Reader,
)
from magi.exec.extract.trace import Env, word_values
from magi.exec.extract.walk import (
    Command,
    Held,
    Kind,
    Line,
    Ran,
    Span,
    Text,
    Tier,
    Token,
    made_at,
    mention_tool,
)

_PAYLOAD_DEPTH = 3      # how deep a payload in a payload is walked
_APART_DEPTH = 3        # how deep a text no command reads (`_apart`) is read in another
# A word holding none of these walks to one bare command word, which names no host: a blank, a separator, a
# substitution's opening.
_COMMAND_TEXT = re.compile(r"[\s;|&`()<>]")
# The parts of a word that expand to text the line does not spell (`shell.word_parts`): a substitution, an
# arithmetic expansion.
_MASKED_PARTS = ("$(", "`", "$((")
_MASK_OPEN = "${__mx"
_MASKED = re.compile(r"\$\{__mx([0-9a-f]*)\}")
# What ends a command inside a word of content, past which its text is a command line of its own (`a|b` is a pattern's).
_CUT = re.compile(r"[;&]")
# What an assignment's name and its `=` are, before the value a word of content may name a program in.
_ASSIGNED = re.compile(r"[A-Za-z_]\w*=")
# In a program's source: a program argument; what stands between two literals of a list; what opens a list or a call
# before its first one, in `_OPENS_WINDOW` characters: a bracket, PowerShell's `&`, a bare call (Perl's `system "nc"`).
_ARGV = re.compile(r"\b(sys|process)\.argv\[(\d+)\]")
_LIST_GAP = re.compile(r"[\s,\[]*")
_OPENS = re.compile(r"(?:[\[({&]|(?:^|[;{}|])[ \t]*[A-Za-z_][\w.:-]*[ \t])\s*\Z", re.MULTILINE)
_OPENS_WINDOW = 256
# A backslash of a literal, but one that continues its line; group 1: the quote it escapes.
_ESCAPED = re.compile(r"\\(?:([\"'])|\\|(?!\n))")
# A host the line does not spell, as the variable nothing traces a hit gives for it: the item a per-item runner fills
# (`xargs nmap`), a payload held too deep to be read.
UNREAD = "${__unread}"
# A program argument as `spelled` writes it.
POSITIONAL = re.compile(r"\$\{(\d+)\}")
# The programs a word of content names that start its command, besides one that runs a program
# (`resolve.language`): a sender, a network tool, a runner of a command line it is given.
_STARTS = SENDERS | NETWORK | INLINE_RUNNERS | ARGUMENT_RUNNERS


class Hit(NamedTuple):
    """A host a tool the walk sees run names, a range, or the option that has it pick its targets at random, and where
    it stands (`walk.Place`)."""
    value: str
    text: int                # which text of the line (`Line.texts`)
    span: Span | None        # the word or the comment of that text it is read in; None for a program's
    at: int                  # where a reference in it is read (`walk.Place.at`)
    command: int | None      # the command of that text that runs it, for a program's
    kind: Kind = Kind.HOST             # or `Kind.RANDOM`
    tier: Tier = Tier.CONTACT          # a mention in a value its tool keeps as text (`arguments.is_text`)


def _masked(written: str, word: str) -> str:
    """Bash word `word`, written as `written`, with each substitution and arithmetic expansion masked as a reference
    that holds its text in hex: a host position reads it as a variable, and `_unmasked` writes it out again."""
    if not any(kind in _MASKED_PARTS for kind, *_ in word_parts(written, quoted=True)):
        return word
    out, pos = [], 0
    while (m := EXPANSION.search(word, pos)) is not None:
        end = expansion_end(word, m.start())
        out += [word[pos:m.start()], _MASK_OPEN, word[m.start():end].encode("utf-8", "surrogatepass").hex(), "}"]
        pos = min(end, len(word))
    out.append(word[pos:])
    return "".join(out)


def _unmasked(host: str) -> str:
    """Host `host`, read in a masked word, with the substitutions masked in it written out again (`_masked`)."""
    return _MASKED.sub(lambda m: bytes.fromhex(m.group(1)).decode("utf-8", "surrogatepass"), host)


def _sent(c: Command, word: int, name: str) -> Iterator[tuple[int, str]]:
    """(word, text) of what sender `name` at word `word` of `c` is handed to send: each argument its row does not place
    (`arguments.placed`), or every word after it where the row does not list the flags (`specs.Row.by`)."""
    row = by_name()[name]
    if row.by != "flags":
        yield from ((k, c.argv[k]) for k in range(word + 1, len(c.argv)))
        return
    for arg in arguments(name, row, Exact(c.argv, word + 1)):
        if arg.value is not None and not placed(arg.slot):
            yield arg.words[-1], arg.value


def _wide(held: Held) -> bool:
    """Whether a dotless scheme-less host counts in text `held` where a URL slot lacks the form `bare` (it may be a file's
    name) or a program spells the line: a command line a command is given to run, not the line itself nor a substitution of it."""
    return held.how in ("words", "stdin")


def _starts(name: str) -> bool:
    """Whether a word of content that names program `name` starts its command."""
    return name in _STARTS or language(name) is not None


def _runs(c: Command, asked: set[int]) -> list[Span]:
    """Where in the text each command stands that a word of `c`, a command of content, starts (`_starts`) and bash does
    not run, to the next such word or the end of `c`. The words `c` only looks up (`asked`) start none."""
    if c.word < len(c.argv) and c.argv[c.word] in COMPOUND_HEADS:
        return []
    found: list[tuple[int, int, int]] = []               # each word that starts a program, and where in it it does
    for j, (word, w) in enumerate(zip(c.argv, c.words, strict=True)):
        # before the command word, an assignment's value: a unit's `ExecStart=/bin/sh -c id`
        off = m.end() if j < c.word and (m := _ASSIGNED.match(word)) else 0
        if j < c.word and not off or j in asked:
            continue
        if _starts(command_name(word[off:])):
            found.append((j, w.span[0], off))
        elif _starts(command_name(w.text[off:])):        # named as written, not as bash makes it (`C:\Tools\nc.exe`)
            found.append((j, w.span[0], w.text.rfind("\\") + 1))
    named = any(j == c.word and not off for j, _, off in found)
    starts = [at + off for j, at, off in found if j > c.word or not named]
    return list(itertools.pairwise([*starts, c.span[1]]))


def _apart(part: Text, content: bool) -> Iterator[tuple[Span, str]]:
    """(where it stands, the text) of what `part` holds that is no word of a command: a here-doc's body, what follows a
    quote left open and, in `content`, a comment after its command, whose arguments it goes on where `#` is a word."""
    starts = [c.span[0] for c in part.commands]
    for n, t in enumerate(part.tokens):
        if t.kind == "body":
            yield t.span, t.text
        elif t.kind == "comment" and content:
            start = t.span[0]
            if n and part.tokens[n - 1].kind == "word":
                start = starts[bisect.bisect_left(starts, start) - 1]
            yield (start, t.span[1]), f"{part.text[start:t.span[0]]} {t.text[1:]}"
        elif part.open and t.kind == "word" and (at := opened_at(t.text)) is not None:
            yield t.span, t.text[at:]


def cased(word: str) -> bool:
    """Whether command word `word` names its program in another case than the program's own, as prose does (`"Host
    header sent"`), a Windows program's file in any."""
    base = posixpath.basename(word)
    return base != base.lower() and not base.lower().endswith(".exe")


def spelled(source: str) -> Iterator[tuple[int, str]]:
    """(where it starts, the line) of each command line the string literals of program source `source` spell: the text
    of each, and the literals of a list or a call from its first, a program's argument (`sys.argv[1]`) as `${1}`."""
    literals = {m.start(): m for m in STRING_LIT.finditer(source)}
    for start, m in literals.items():
        yield start, _body(m, "\\\\")
        words, texts, more = [], [], _OPENS.search(source, max(0, start - _OPENS_WINDOW), start) is not None
        while more:
            own = "${%d}" % max(int(m.group(2)) - (m.group(1) == "process"), 0) if m.re is _ARGV else ""
            words.append(own or shlex.quote(_body(m, "\\")))
            texts.append(own or _body(m, "\\\\"))
            pos = _LIST_GAP.match(source, m.end()).end()  # type: ignore[union-attr]
            if more := (after := _ARGV.match(source, pos) or literals.get(pos)) is not None:
                m = after
        if len(words) > 1:                               # a list's words; literals the source joins (`"nc " "h 80"`)
            yield from ((start, line) for line in dict.fromkeys((" ".join(words), " ".join(texts))))


def _body(m: re.Match[str], backslash: str) -> str:
    """The text of string literal `m`, an escaped quote read, every other backslash written `backslash`: the reader is
    not told which language's escapes they are (`"ping ok\\n"`, PowerShell's `"C:\\Tools\\nc.exe"`)."""
    q = 3 if m.group()[:3] in ('"""', "'''") else 1
    return _ESCAPED.sub(lambda e: e.group(1) or backslash, m.group()[q:-q])


def credentials(line: Line) -> tuple[set[Span], set[str]]:
    """Where `line` spells a value that a tool's row marks as a credential, a user's name apart, and the values that it does
    not spell as they read: one in a text that its holder writes otherwise, and what a variable in one holds."""
    spans, held = set[Span](), set[str]()
    for i in line.invocations():
        words = i.command.words[len(i.command.words) - len(i.words) + i.invocation.word + 1:]
        for a in slots(i.invocation.name, i.args):
            if a.slot is None or a.slot.kind != "credential" or a.slot.part == "user" or not a.value:
                continue
            held.update((word_values(a.value, i.env()) or ()) if "$" in a.value else ())
            if VAR_REF.fullmatch(a.value) is not None:
                continue
            word = words[a.words[-1]]
            at = made_at(word, len(unquote(word.text)) - len(a.value))
            *_, (top, span) = line.places(i.text, word.span if at is None else (at, at + len(a.value)))
            if top == 0:
                spans.add(span)
            else:
                held.add(a.value)
    return spans, held


def subjects(name: str, args: Sequence[str], written: Sequence[Token], env: Callable[[], Env] | None = None) -> tuple[str, ...]:
    """The accounts that command `name` acts on by its row (`Slot.part`): as its `args`, which the text spells `written`, name
    them, behind the realm the command gives, `.` where they are the host's own. The `\\` of a name counts too where a shell takes it
    out: a Windows line and a statement keep it."""
    held = [(a.slot, a.value, written[a.words[-1]].text) for a in slots(name, args) if a.slot is not None and a.value]
    realm, out = "." if classed(name, args, "own-accounts", env) else next((v for s, v, _ in held if s.part == "realm"), ""), list[str]()
    for s, v, raw in (x for x in held if x[0].part == "subject"):
        read = (word_values(v, env()) if env is not None and "$" in v else None) or (v,)
        for text in (*read, *([re.sub("[\"']", "", raw)] if "\\" in raw else ())):
            m = s.matches.compiled().fullmatch(text) if s.matches is not None else None
            who = m[1] if m is not None and m.re.groups else text
            out.append(who if not realm or any(c in who for c in "\\/@=") else f"{realm}\\{who}")
    return tuple(dict.fromkeys(out))


class _Hits:
    """The hits of a line (`read`). `depth`: how deep in payloads it stands; `apart`: how many levels of `_apart` are
    left; `literal`: a program's literal spells it; `mid`: its own commands are words of another command's arguments;
    `shell`: it stands in no program's text, where most words beside a tool's name are none of its arguments."""

    def __init__(self, line: Line, depth: int, apart: int = 0, *, content: Reader | None = None, literal: bool = False,
                 mid: bool = False, shell: bool = True) -> None:
        self.line, self.depth, self.apart, self.mid = line, depth, apart, mid
        self.shell = shell
        self.content, self.literal = content, literal    # `content`: the reader of text nothing may parse as commands
        self.out: list[Hit] = []

    @functools.cached_property
    def held(self) -> set[str]:
        """The texts the line reads."""
        return {held.text for held in self.line.texts if held.read is not None}

    def read(self) -> _Hits:
        for k, held in enumerate(self.line.texts):
            if held.deep:
                continue
            if held.how == "stdin" and held.program:
                self.source(held.text, k, held.anchor or 0, None, [])
            elif held.read is not None:
                self._text(k, held, held.read)
            for span, text in _apart(held.read, self.content is not None) if self.apart and held.read is not None else ():
                self._read(k, span, text, self.depth, self.apart - 1, content=self.content, literal=self.literal)
        return self

    def _text(self, k: int, held: Held, part: Text) -> None:
        """The commands of text `k` (`held`, split as `part`): each of each chain, what each is fed and, in content and
        in a call of a name the line defines (`retry nc h 80`), those a word starts (`_runs`) or holds past a `_CUT`."""
        wide = self.depth > 0 or _wide(held)
        command = not (self.mid and k == 0)
        for c, ran, fed in zip(part.commands, held.ran, held.fed, strict=True):
            for n, r in enumerate(ran):
                if r.word < len(c.argv) and not (self.literal and k == 0 and cased(c.argv[r.word])):
                    self._link(k, held, c, r, wide or n > 0, command)
            for i in resolve(c.argv):                    # a runner's own hosts, whether it is given a command or none
                if i.name in SLOTTED and all(i.word != r.word for r in ran):
                    self._link(k, held, c, Ran(0, i.word, i.name, None, held.at), wide, command)
            self._fed(k, c, ran, fed)
            if self.content or c.name in self.line.defined:
                asked = self._asked(k, c)
                for span in _runs(c, asked):
                    self._read(k, span, part.text[span[0]:span[1]], self.depth, mid=True)
                for j, (w, word) in enumerate(zip(c.words, c.argv, strict=True)):
                    if j not in asked and (cut := _CUT.search(word)) is not None:
                        self._payload(k, w.span, word[cut.end():])

    def _asked(self, k: int, c: Command) -> set[int]:
        """The words of `c`, typed into a session, that it only reads as text where it is a quiet mention command
        (`which nc curl`): a tool's name among them starts no tool."""
        if self.content is not Reader.TYPED or not mention_tool(c) or not self.line.prints.quiet(k, c):
            return set()
        args = ((j, self.line.arg(k, c, j)) for j in range(len(c.words)))
        return {j for j, a in args if a is not None and a.index >= 0 and a.slot is not None and a.slot.kind == "text"}

    def _read(self, k: int, span: Span, text: str, depth: int, apart: int = 0, *, content: Reader | None = None,
              literal: bool = False, mid: bool = False) -> None:
        """Read `text`, which stands at `span` of text `k`, as a line of its own, what it names placed there."""
        for hit in _Hits(self.line.of(text), depth, apart, content=content, literal=literal, mid=mid,
                         shell=self.shell).read().out:
            self._add(hit.value, k, span, hit.kind)

    def _add(self, value: str, k: int, span: Span, kind: Kind = Kind.HOST) -> None:
        """Add `value`, read in what stands at `span` of text `k` (a word, a comment): a reference in it is read where
        that span starts in the line itself, in a text a command of the line holds where that command starts."""
        anchor = self.line.texts[k].anchor
        self.out.append(Hit(value, k, span, span[0] if anchor is None else anchor, None, kind))

    def _filled(self, k: int, c: Command) -> list[str]:
        """The words bash makes of `c` (`_masked`), with `UNREAD` for the item a runner fills: where its mark stands
        (`{}`, or its option's: `xargs -I% nmap %`), else after the words of a command run on a list."""
        argv = [_masked(w.text, a) for w, a in zip(c.words, c.argv, strict=True)]
        if (by := self.line.per_item(k, c)) is None:
            return argv
        i = next(i for i in resolve(by[1].argv) if classed(i.name, (), "fan-out"))
        marks = [a.value or "{}" for a in slots(i.name, by[1].argv[i.word + 1:i.end]) if a.slot is not None and a.slot.keyword]
        mark = marks[-1] if marks else "{}"
        if marks or any(mark in a for a in argv) or by[0] != k or by_name()[i.name].stdin != "list":
            return [a.replace(mark, UNREAD) for a in argv]
        return [*argv, UNREAD]

    def _link(self, k: int, held: Held, c: Command, r: Ran, wide: bool, command: bool) -> None:
        """Add what the tool command `c` runs at its word `r.word` names, sends and is given inline, each at its word.
        `wide`: as `_wide`; `command`: `c` is a command of its own, no words of another command's arguments."""
        name, words = r.name, self._filled(k, c)
        source = Exact(words, r.word + 1, [*(w.text for w in c.words), UNREAD])
        operands: list[str] = []
        pair = False
        for arg, slot, found in slot_hosts(name, source, wide, command, shell=self.shell) if name in SLOTTED else ():
            for h in found:
                at = arg.words[-1] if arg.index < 0 else arg.words[0]
                self._add(_unmasked(h), k, c.words[min(at, len(c.words) - 1)].span)
            if arg.index >= 0 and arg.value is not None:
                operands.append(arg.value)
            elif slot is not None and slot.kind == "random":
                self._add(f"{name} {arg.option}", k, c.words[r.word].span, kind=Kind.RANDOM)
            pair = pair or slot is not None and "range-pair" in slot.forms
        if pair and len(quads := [a for a in operands if IPV4.fullmatch(a) and "/" not in a]) >= 2:
            self._add("-".join(quads[:2]), k, c.words[r.word].span)
        for h in reached(name, words[r.word + 1:]) if command else ():
            self._add(h, k, c.words[r.word].span)
        if r.program is not None:
            self._program(k, held, c, r, name)
        for word, text in _sent(c, r.word, name) if name in SENDERS else ():
            self._payload(k, c.words[word].span, text)

    def _fed(self, k: int, c: Command, ran: tuple[Ran, ...], fed: str | None) -> None:
        """Read what `c` finds on its stdin (`fed`) where the last command of its chain sends it (`ssh h <<EOF`) or
        takes a schedule there (`crontab -`). A program read there (`python3 -`) is one of the line's own texts."""
        last = ran[-1].word if ran else len(c.argv)
        if fed is None or last >= len(c.argv):
            return
        name = ran[-1].name
        if name in SENDERS:
            self._payload(k, c.words[last].span, fed)
        elif stdin_of(name, c.argv[last + 1:]) == "schedule" and self.depth <= _PAYLOAD_DEPTH:
            self._read(k, c.words[last].span, fed, self.depth + 1, content=Reader.CONTENT)

    def shebang(self) -> _Hits:
        """Read the `#!` line that opens the line as the command line the kernel runs, the program it names with its
        argument: the line is a file the kernel may run."""
        first = self.line.itself.tokens[:1]
        if self.line.text.startswith("#!") and first and first[0].kind == "comment":
            self._read(0, first[0].span, first[0].text[2:], self.depth)
        return self

    def _payload(self, k: int, span: Span, text: str) -> None:
        """Read `text`, what a sender at `span` of text `k` is handed, as a line a level deeper, unless it holds no
        command or the line reads it already. One past `_PAYLOAD_DEPTH` is a host not read (`UNREAD`)."""
        if _COMMAND_TEXT.search(text) and text not in self.held:
            if self.depth <= _PAYLOAD_DEPTH:
                self._read(k, span, text, self.depth + 1)
            else:
                self._add(UNREAD, k, span)

    def _program(self, k: int, held: Held, c: Command, r: Ran, name: str) -> None:
        """Read the program an interpreter is given inline (`source`), the words after it its arguments, a reference in
        it read where its command starts, in a text a command of the line holds where that command starts."""
        assert r.program is not None
        word, off = r.program
        first = INLINE_FIRST_POSITIONAL.get(name.rstrip("0123456789."), 1)
        self.source(c.argv[word][off:], k, c.span[0] if held.anchor is None else held.anchor, c.index,
                    [""] * first + list(c.argv[word + 1:]))

    def source(self, source: str, k: int, at: int | None, command: int | None, argv: list[str] | None) -> _Hits:
        """Read program source `source`, held in text `k` by `command`: each line its literals spell, a reference in it
        read at `at` (None: where the literal starts), a positional as its word of `argv` (None: not known)."""
        named = -1
        for start, text in spelled(source):
            hits = (_Hits(self.line.of(text), self.depth, _APART_DEPTH, literal=True, shell=False).read().out
                    if start != named else [])
            named = start if hits else named             # the literals after it are no arguments (`f("ping h", "x")`)
            for hit in hits:
                value, own = hit.value, POSITIONAL.fullmatch(hit.value)
                if own is not None and argv is not None:
                    value = argv[int(own.group(1))] if int(own.group(1)) < len(argv) else ""
                self.out.append(Hit(value, k, None, start if at is None else at, command, hit.kind))
        return self


def _placed(line: Line, reader: Reader, hits: list[Hit]) -> Iterator[Hit]:
    """The hits of `line`, read as `reader` reads it, each with its tier: a contact, but a mention in a value its tool
    keeps as text (`is_text`; what a sender is handed may be a payload)."""
    for hit in hits:
        text = hit.span is not None and reader is not Reader.CONTENT \
            and any(is_text(a, sent=False) for a in line.args_at(hit.text, hit.span[0]))
        yield hit._replace(tier=Tier.MENTION) if text else hit


def read(line: Line, reader: Reader) -> Iterator[Hit]:
    """What the tools of `line` name by role, each with its tier (`_placed`). A typed line, whose reader may be no bash,
    is read as content is; a program's source by the command lines its literals spell."""
    if reader is Reader.PROGRAM:
        found = _Hits(line, 0).source(line.text, 0, None, None, None)
    else:
        content = reader if reader in (Reader.CONTENT, Reader.TYPED) else None
        found = _Hits(line, 0, _APART_DEPTH if content else 0, content=content).read().shebang()
    return _placed(line, reader, found.out)
