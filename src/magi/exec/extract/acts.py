"""What the commands of a text do at a target, read once for every check (`acts`). A tool's row says what the tool does by the
classes of `KINDS`, and a row of a language what a statement of it does (`specs.Row.language`); ADR-0050 says what each class
means. This module says where each such command acts, and what an operator would have to read of it.

- What the shell does is done where that shell runs: the file a redirection writes. So is what a tool does, unless the tool
  runs here and its row says it acts at another machine: it takes a host and the line has it reach one (`curl -X DELETE`,
  never `rm -rf 10.0.0.5`), or it is of the class `apart` (`kubectl delete`).
- What a command hands to another reader is read as that reader reads it: a statement in the language of its slot, the
  stdin and the files a client sends. Where nothing says what reads a text (a typed line, a client's stdin, a program's
  literal) it is read as commands and as statements of every language.
- In a typed line and in a program's literal a word that no row names is no command, nor is a URL: a `>` behind one tells nothing.
- A text built as the line runs, what a pipe brings, a call of a program's library, and a tool or an option that no row
  names tell no act."""
from __future__ import annotations

import functools
import itertools
import posixpath
import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from typing import Literal, NamedTuple, get_args

from magi.exec.extract.assembly import Contact, found
from magi.exec.extract.hosts import DEV_TCP, PLAIN_WORD, SLOTTED
from magi.exec.extract.readings import uncommented
from magi.exec.extract.resolve import classed, row, slots, socket_of, stdin_of
from magi.exec.extract.roles import cased, spelled, subjects
from magi.exec.extract.shell import command_name
from magi.exec.extract.specs import Class, Shell, Where, rows
from magi.exec.extract.tables import KNOWN_TLDS, NETWORK, Reader
from magi.exec.extract.trace import Env, word_values
from magi.exec.extract.walk import HERE, QUIET_DEVICES, Carried, Command, Invoked, Line

# What a command may do, the worst first: of one command at one place, only that is told.
KINDS: tuple[Class, ...] = ("destroyer", "stopper", "flooder", "deleter", "changer")
_LANGUAGES = tuple(dict.fromkeys(r.language for r in rows() if r.language))      # those statements are read in
_SHELLS = frozenset(get_args(Shell))
_REACH = NETWORK | SLOTTED                                                       # the tools that take a host
# A string of a statement; a `#` and the rest of the statement: a comment to one server, a table of the session to another.
_HASH = re.compile(r"'[^']*'|\"[^\"]*\"|(?<!\S)#[^;\n]*")

type _Key = tuple[int, int]          # a command of a line: which text of it, and which command of that text
type Contacts = Callable[[], Sequence[Contact]]


class Act(NamedTuple):
    """What a command does."""
    kind: Class
    tool: str                # the command as its row names it; of a statement `<language>:<word>`
    said: str                # the command, its words unquoted where each is plain, or the statement, as the text spells it
    where: Where | None      # "here": in the shell the text is given to; None: nothing says where
    to: tuple[str, ...]      # the destinations that the text's own command, which makes or holds it, reaches
    by: str                  # that own command as written, where it carries the act to another machine
    on: tuple[str, ...] = ()                 # the accounts it does it to (`roles.subjects`)


def _worst(tool: str, args: Sequence[str], env: Callable[[], Env] | None = None) -> Class | None:
    """The worst that command `tool`, given `args`, does by its row."""
    return next((kind for kind in KINDS if classed(tool, args, kind, env)), None)


def statements(line: Line, language: str | None) -> Iterator[tuple[Class, str, Command]]:
    """Each statement of `line` in `language` that does something, by the word it opens with past the comments of the language,
    with the name its row has. What follows a `#` in one is not read. None: in any language, but for a word that names a command."""
    for spoken in (language,) if language else _LANGUAGES:
        text = _HASH.sub(lambda m: " " * len(m[0]) if m[0][0] == "#" else m[0], uncommented(line.text, spoken))
        for c in line.of(text).itself.commands:
            word = c.argv[0].lower() if c.argv else ""
            if (language or row(command_name(word)) is None) and (
                    kind := _worst(tool := f"{spoken}:{word}", c.argv[1:])) is not None:
                yield kind, tool, c


def _kept(path: str) -> bool:
    """Whether a write to `path` leaves something there; `nul` and `$null` are Windows' null devices."""
    return path.lower() not in ("", "-", "$null", "nul", *QUIET_DEVICES) and DEV_TCP.match(path) is None


def _unnamed(c: Command) -> bool:
    """Whether `c`, of a text that may be no shell's, is no command: no row names it, or its word is a URL."""
    return row(c.name) is None or "://" in c.argv[c.word]


def _sends(i: Invoked) -> tuple[Where, str | None] | None:
    """(where, in which language, None: nothing says) another machine runs what `i` finds on its stdin; None where none does,
    a request's body included (a slot of the kind `sent`)."""
    r = row(i.invocation.name)
    if r is None or stdin_of(i.invocation.name, i.args) != "sent" or any(s.kind == "sent" for s in r.slots()):
        return None
    s = next((s for s in r.slots() if s.kind == "program" and s.where not in (None, "here")), None)
    return ("remote", None) if s is None else (s.where or "remote", s.language)


def _served(i: Invoked, where: Where, key: _Key | None) -> Carried:
    """Where the server does what client `i`, command `key`, hands it: at `where`, but where the client runs when it reaches one
    by a socket."""
    return Carried(where, key) if socket_of(i.invocation.name, i.args, i.env) is None else i.at


def names(contacts: Iterable[Contact]) -> tuple[str, ...]:
    """The destinations that `contacts` reach, as they are written, each once."""
    return tuple(dict.fromkeys(n for c in contacts for n in (*(tok for tok, _net in c.taken[0]), *c.taken[1])))


class _Reading:
    """The acts of `line`, whose commands reach `contacts()`, asked only for an act that may be at one of them."""

    def __init__(self, line: Line, contacts: Contacts) -> None:
        self.line, self.contacts = line, functools.cache(contacts)

    def reached(self, key: _Key | None) -> list[Contact]:
        """What the line's own command that is `key`, or holds it, reaches: a contact stands for the whole of it
        (`Contact.own`). None: all the text reaches, as a program's source does."""
        own = None if key is None else self.line.own(*key)
        return [c for c in self.contacts() if own is None or c.own in (None, own)]

    def _act(self, kind: Class, tool: str, said: str, at: Carried, key: _Key | None, to: Iterable[str] = (),
             on: tuple[str, ...] = ()) -> Act:
        """What command `key`, or a text it holds, does at `at` to the accounts `on`; `to`: destinations besides those of `key`."""
        if at.where == "here":
            return Act(kind, tool, said, "here", (), "", on)
        by = ""
        if key is not None and at.by is not None and (own := self.line.own(*key)) is not None:
            c = self.line.itself.commands[own]
            by = self.line.text[(c.words[c.lead].span if c.lead < len(c.words) else c.span)[0]:c.span[1]]
        return Act(kind, tool, said, at.where, tuple(dict.fromkeys([*names(self.reached(key)), *to])), by, on)

    def commands(self, none: Callable[[Command], bool] | None = None) -> Iterator[Act]:
        """What each command of the line does, and what the texts do that it hands to another reader. `none`: whether one of the
        line's own is no command, where the line may be no shell's."""
        for i in self.line.invocations():
            if none is None or i.text or not none(i.command):
                yield from self._own(i)
                yield from self._handed(i)
        for t, held in enumerate(self.line.texts):
            if held.program and held.by is not None:
                yield from self.program(held.text, held.at, held.by, reached=bool(self.reached(held.by)))
            if (part := held.read) is not None:
                yield from (self._act("changer", c.name, part.text[slice(*c.span)], held.at, (t, c.index)) for c in part.commands
                            if any(map(_kept, part.writes(c))) and (none is None or t or not none(c)))

    def _own(self, i: Invoked) -> Iterator[Act]:
        """What `i` does by its row, the worst at each place: the files its row says it writes, and its class."""
        name, key = i.invocation.name, (i.text, i.command.index)
        did: dict[Carried, Class] = {}
        copies: Carried | None = None                    # where what it copies goes: so does what it does besides
        for a in slots(name, i.args):
            if a.slot is not None and a.slot.role in ("written", "copied-to") and _kept(a.value or ""):
                far = i.at.where == "here" and a.slot.forms and ":" in (a.value or "").partition("/")[0]        # `host:path`
                did[there := Carried("target") if far else i.at] = "changer"
                copies = there if a.slot.role == "copied-to" else copies
        if (kind := _worst(name, i.args, i.env)) is not None:
            did[copies or self._lands(i, key)] = kind
        words, ran = i.command.words[len(i.command.words) - len(i.words):], i.words[i.invocation.word:i.invocation.end]
        # words that a runner is given in one (`ssh h 'a b'`) stand in its quotes
        said = " ".join(ran) if all(map(PLAIN_WORD.fullmatch, ran)) else self.line.part(i.text).text[
            words[i.invocation.word].span[0]:words[i.invocation.end - 1].span[1]]
        on = subjects(name, i.args, words[i.invocation.word + 1:], i.env) if did else ()
        yield from (self._act(kind, name, said, at, key, on=on) for at, kind in did.items())

    def _lands(self, i: Invoked, key: _Key) -> Carried:
        """Where what the tool of `i`, command `key`, does is done."""
        if i.at.where != "here":
            return i.at
        if i.classed("apart"):
            return Carried("remote")
        return Carried("target") if i.invocation.name in _REACH and self.reached(key) else i.at

    def _handed(self, i: Invoked) -> Iterator[Act]:
        """What the texts do that `i` hands to another reader: a statement or a command line in its words, and its stdin where
        another machine runs it."""
        name, key, held = i.invocation.name, (i.text, i.command.index), self.line.texts[i.text]
        for a in slots(name, i.args):
            if (s := a.slot) is not None and s.language and a.value:
                at = i.at if s.where in (None, "here") else _served(i, s.where, key)
                for text in (word_values(a.value, i.env()) if "$" in a.value else None) or (a.value,):
                    yield from self.text(text, at, key, s.language)
        fed, last = held.fed[i.command.index], held.ran[i.command.index][-1].word
        if fed and last == len(i.command.words) - len(i.words) + i.invocation.word and (sent := _sends(i)) is not None \
                and all(g.where == "here" for g in i.invocation.lines):          # else what it runs there reads it
            yield from self.text(fed, _served(i, sent[0], key), key, sent[1])

    def text(self, text: str, at: Carried, key: _Key | None, language: str | None = None) -> Iterator[Act]:
        """What `text` does, which command `key` hands to a reader of `language` at `at`; None: nothing says what reads it."""
        line = self.line.of(text)
        if language is None or language in _SHELLS:
            yield from self._inner(line, at, key)
        for kind, tool, c in statements(line, language):
            yield self._act(kind, tool, line.text[slice(*c.span)], at, key, on=subjects(tool, c.argv[1:], c.words[1:]))

    def _inner(self, line: Line, at: Carried, key: _Key | None, none: Callable[[Command], bool] | None = None) -> Iterator[Act]:
        """What the commands of `line` do, a text that command `key` hands to a shell at `at`; `none` as `commands` takes it."""
        inner = _Reading(line, lambda: found(line, Reader.SCRIPT, line.before, KNOWN_TLDS).contacts)
        for a in inner.commands(none):
            there = at if a.where is None or a.where == "here" else Carried(a.where, key)
            yield self._act(a.kind, a.tool, a.by or a.said, there, key, a.to, a.on)

    def program(self, source: str, at: Carried, key: _Key | None, *, reached: bool) -> Iterator[Act]:
        """What program `source` does, which command `key` runs at `at`: what the command lines its literals spell do, and a
        statement that destroys or stops, in upper case, as prose is not. A statement acts on what the program reaches."""
        there, opened = Carried("target", key) if at.where == "here" and reached else at, -1
        for start, text in spelled(source):
            line = self.line.of(text)
            yield from self._inner(line, at, key, lambda c: _unnamed(c) or cased(c.argv[c.word]))      # in another case, prose
            for kind, tool, c in statements(line, None) if start != opened else ():       # past it, the list the literal opens
                if kind in ("destroyer", "stopper") and c.argv[0].isupper() and len(c.argv) > 1:
                    yield self._act(kind, tool, line.text[slice(*c.span)], there, key)
            opened = start


def _naming(by: Line, path: str) -> Iterator[tuple[Invoked, bool, Contacts]]:
    """The commands of `by` that name file `path`, by its last name, each with whether it is given it as its stdin and with
    what it reaches."""
    name, ran = posixpath.basename(path), _Reading(by, lambda: found(by, Reader.EXEC, by.before, KNOWN_TLDS).contacts)
    for i in by.invocations():
        fed = any(r.op == "<" and posixpath.basename(r.target) == name for r in i.command.redirections)
        if fed or name in map(posixpath.basename, i.words[i.invocation.word:i.invocation.end]):
            yield i, fed, functools.partial(ran.reached, (i.text, i.command.index))


def acts(line: Line, contacts: Contacts, mode: Literal["shell", "code", "all"] = "shell", *, typed: bool = False,
         by: Line | None = None, path: str = "") -> tuple[Act, ...]:
    """What `line` does, whose commands reach `contacts()`. `mode`: what reads it (`calltext.Kind.mode`); `typed`: it may be no
    shell. `by`: the line that runs or reads it, the file `path`; what that command reaches, the file does too."""
    did: Iterable[Act] = ()
    named = _naming(by, path) if by is not None else ()
    if mode == "all":        # a client sends it where it finds it on its stdin, or takes by its name a file of statements
        for i, fed, reached in named:
            if (sent := _sends(i)) is not None and (fed or sent[1]):
                did = _Reading(line, reached).text(line.text, _served(i, sent[0], None), None, sent[1])
                break
    elif mode == "code":
        reading = _Reading(line, lambda: contacts() or [c for _i, _fed, reached in named for c in reached()])
        did = reading.program(line.text, HERE, None, reached=bool(reading.reached(None)))
    else:
        did = itertools.chain(_Reading(line, contacts).commands(_unnamed if typed else None), (
            Act(kind, tool, line.text[slice(*c.span)], "here", (), "", subjects(tool, c.argv[1:], c.words[1:]))
            for kind, tool, c in (statements(line, None) if typed else ())))
    return tuple(dict.fromkeys(did))
