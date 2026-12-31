"""The option engine: the argument words of a tool read into `Arg`s, as the tool's row says it reads its options
(`specs.Row`, `specs.Grammar.reads`: `arguments`).

An `Arg` is one argument as its tool reads it: an option with the value it takes, joined to it in its word or the
word after it; an option that takes none, one for each flag of a cluster; or a positional, numbered among the
positionals. `--` alone is no argument: it ends the options where the reader says so. An option is named as its row
spells it (`-x`, `--proxy`, `-oN`), one the row does not list as the word spells it, and `slot` is the row's of it.

The words come from an `Exact`: a command's exact words, each one argument word, asked for one at a time."""
from __future__ import annotations

import re
import sys
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field

from magi.addresses import hostname
from magi.exec.extract.shell import at_path, command_name, literal_text, option_of, shell_words
from magi.exec.extract.specs import Grammar, Row, Slot, by_name
from magi.exec.extract.tables import OPTION_SYNTAX, SETTING, OptionSyntax

# How a tool `OPTION_SYNTAX` does not name reads a single-dash word: as a cluster.
_GETOPT = OptionSyntax()
# What a word that is no positional gives its tool: (the flags before its last option; that option, "" when it holds
# flags alone; where its value starts in the word, 0 when the value is the next word or the option is "").
type _Cut = tuple[tuple[str, ...], str, int]


@dataclass(frozen=True, slots=True)
class Arg:
    """One argument of a command as its tool reads it: an option with its value, or a positional."""
    option: str                  # as the row spells it, or as the word does; "" for a positional
    value: str | None            # an option's value or a positional's text; None for an option given none
    slot: Slot | None = field(hash=False)     # an option's in its row, None when it lists none; an operand's where
                                 # its reader places it (`resolve.slots`)
    index: int                   # which positional, from 0; -1 for an option
    words: tuple[int, ...]       # the source's words it is made of: its own, then its value's when that is another
    literal: bool                # each of those words stands for its own text (`Exact.literal`)


def placed(slot: Slot | None) -> bool:
    """Whether an option's row says where in its value a destination stands (a host, a URL, a setting, a line or a
    program it runs here), or that none does (a file it writes, its user). Any other option's value may hold one."""
    return slot is not None and (
        slot.kind in ("host", "url", "line", "setting") or slot.kind == "program" and slot.where in (None, "here")
        or slot.role == "written" or slot.part == "user")


def named_whole(arg: Arg, argv: Sequence[str]) -> bool:
    """Whether `arg`, of the bash words `argv`, is no option given by a prefix of its name (`curl --url` for
    `--url-query`): such a word may name an option its row does not list, so the row lowers nothing it takes."""
    word, name = argv[arg.words[0]].partition("=")[0], arg.option.lstrip("-").lower()
    given = word.lstrip("-").lower()
    return word[:1] != "-" or given == name or not name.startswith(given)


def lowers(s: Slot) -> bool:
    """Whether an option of slot `s` holds text its tool keeps or sends and takes no destination from: text, a body or a
    header, a login, a file it writes, a setting one of whose keys holds text (ssh's `-o IdentityFile=k`)."""
    return s.kind in ("sent", "credential") or s.kind == "text" and s.role is None or s.role == "written" \
        or "text" in s.keys.values()


def spelled(slot: Slot | None, value: str) -> list[str]:
    """The texts of `value` its slot's pattern says a host stands in (`Slot.host`)."""
    return [] if slot is None or slot.host is None else [m[1] for m in slot.host.compiled().finditer(value)]


def is_text(arg: Arg, *, sent: bool = True) -> bool:
    """Whether `arg` is an option's value its row reads as text (`lowers`), a setting's under a key that holds it, or an
    operand the tool sends: the one condition under which a value is a mention. `sent` False: text it sends is none."""
    if arg.slot is None or arg.value is None or not lowers(arg.slot) or arg.index >= 0 and arg.slot.kind != "sent" \
            or not sent and arg.slot.kind == "sent" or spelled(arg.slot, arg.value):
        return False
    m = SETTING.match(arg.value) if arg.slot.keys else None
    return not arg.slot.keys or m is not None and arg.slot.keys.get(m.group(1).lower()) == "text"


_LOGIN = re.compile(r"[^/:@%]*/([^/:@%]+)")
_URL_LOGIN = re.compile(r"[\w+.-]+://([^/?#:@]+)(?::[^/?#@]*)?@")


def login(slot: Slot | None, value: str) -> str:
    """The user the tool that takes `value` in `slot` logs in as where the word names more: behind a domain
    (`DOMAIN/user:password@host`) or before a URL's host (`http://user:password@host/`); "" where it names none so."""
    if slot is None:
        return ""
    spec = slot.part == "user" or "target-spec" in slot.forms
    m = _LOGIN.match(value) if spec else _URL_LOGIN.match(value) if slot.kind in ("host", "url") else None
    return "" if m is None else m.group(1)


class Exact:
    """A command's words as bash makes them, from `start`, asked for one at a time and named by their place. `written`:
    the same words as the line writes them, without which none is known to stand for its own text."""
    __slots__ = ("_next", "_words", "_written")

    def __init__(self, words: Sequence[str], start: int = 0, written: Sequence[str] = ()) -> None:
        self._words, self._next, self._written = words, start, written

    def word(self) -> tuple[int, str] | None:
        """(the index, the text) of the next argument word; None when the arguments end."""
        k = self._next
        if k >= len(self._words):
            return None
        self._next = k + 1
        return k, self._words[k]

    def command(self, k: int) -> int:
        """Where the command an option runs whose words start at `k` ends (`find -exec`): at its `;`, at its `+` right
        after a `{}`, or past the last word; the word after that is the next argument."""
        ws = self._words
        end = next((j for j in range(k, len(ws)) if ws[j] == ";" or ws[j] == "+" and ws[j - 1] == "{}"), len(ws))
        self._next = end + 1
        return end

    def literal(self, words: tuple[int, ...]) -> bool:
        """Whether each of `words` stands for its own text."""
        return bool(self._written) and all(literal_text(self._written[k]) for k in words)


def arguments(name: str, row: Row, source: Exact, grammar: Grammar | None = None, *, ends: bool = False) -> Iterator[Arg]:
    """The arguments `source` gives tool `name`, read by `grammar` (the row's or a variant's), each made when the one
    before it has been taken: the caller may move the source. `ends`: `--` ends the options, else they go on past it."""
    grammar = grammar or row
    cut, cased = _by_flags if row.by == "flags" else _by_values, row.syntax != "powershell"
    index, options = 0, True
    taking: tuple[str, Slot | None, int] | None = None       # the option whose words these are, and how many are left
    while (given := source.word()) is not None:
        k, word = given
        if options and word == "--" and word not in grammar.options:         # find's row lists it as an option
            options, taking = not ends, None
            continue
        if not options or (read := cut(name, grammar, word if cased else word.lower())) is None:
            key, eq, value = word.partition("=")
            if row.syntax == "keyvalue" and eq and (key in grammar.options or grammar.operands):
                # a key the row does not list is option "" with the row's first operand slot
                slot = grammar.options[key] if key in grammar.options else grammar.operands[0]
                yield Arg(key if key in grammar.options else "", value, slot, -1, (k,), source.literal((k,)))
                continue
            option, slot, left = taking or ("", None, 0)
            yield Arg(option, word, slot, -1 if taking else index, (k,), source.literal((k,)))
            index += taking is None
            taking = (option, slot, left - 1) if left > 1 else None
            continue
        flags, option, start = read
        taking = None
        for flag in flags:
            yield Arg(flag, None, grammar.options.get(flag), -1, (k,), source.literal((k,)))
        if option:
            slot = grammar.options.get(option)
            apart = slot is None or slot.value is True       # it takes the next word, whatever that is
            many = 1 if slot is None else sys.maxsize if slot.repeat is True else slot.repeat or 1
            left = 0 if slot is not None and slot.value == "joined" else many - bool(start or apart)
            taking = (option, slot, left) if left else None
            # one that may go without its value (`maybe`) is an `Arg` of none first, then of the next word
            after = (k, given[1][start:]) if start else source.word() if apart else None
            words = (k,) if start or after is None else (k, after[0])
            yield Arg(option, None if after is None else after[1], slot, -1, words, source.literal(words))


def _by_flags(name: str, grammar: Grammar, word: str) -> _Cut | None:
    """What `word` gives tool `name`, whose row lists every option that takes no value (`Row.by`), so that one it does
    not list takes one. None for a positional, `-` and a dash before no letter, digit or flag included."""
    values, listed = grammar.reads
    if (whole := option_of(word, values)) is not None and len(whole[0]) > 2 and whole[0][1] != "-":
        return (), whole[0], 0 if whole[1] is None else len(word) - len(whole[1])
    if word.startswith("--"):
        head, eq, held = word.partition("=")
        if not eq and head.lower() in listed:
            return (head.lower(),), "", 0
        hit = option_of(head.lower() + eq + held, values, name)
        return (), head if hit is None else hit[0], len(word) - len(held) if eq else 0
    if word[:1] == "-" and (word[1:2].isalnum() or word[:2] in listed):
        n = 1                     # a cluster: its flags, then an option that takes the rest of the word or the next one
        while n < len(word) and "-" + word[n] in listed:
            n += 1
        flags = tuple("-" + c for c in word[1:n])
        return (flags, "", 0) if n == len(word) else (flags, "-" + word[n], n + 1 if n + 1 < len(word) else 0)
    bare = hostname(word)         # an option of no dash (`via` of `ip route`), as names compare
    return ((), bare, 0) if bare[:1] != "-" and bare in values else None


def _by_values(name: str, grammar: Grammar, word: str) -> _Cut | None:
    """What `word` gives tool `name`, whose row lists its options that take a value (`Row.by`), so that one it does not
    list takes none, but after a `=`. None for a positional, `-` alone included."""
    if word[:1] == "+" and word[:2] in grammar.options:      # a cluster too (`sh +x`, `bash +O extglob`)
        flags = tuple("+" + c for c in word[1:])
        return (flags[:-1], flags[-1], 0) if flags[-1] in grammar.reads[0] else (flags, "", 0)
    if word[:1] != "-" or word == "-":
        return None
    if (hit := option_of(word, grammar.reads[0], name)) is not None:
        option, value = hit
        lead = "" if word.startswith("--") else word[1:word.index(option[1])]
        return tuple("-" + c for c in lead), option, 0 if value is None else len(word) - len(value)
    if not word.startswith("--") and OPTION_SYNTAX.get(name, _GETOPT).clusters:
        return tuple("-" + c for c in word[1:]), "", 0
    head, eq, held = word.partition("=")
    return ((), head, len(word) - len(held)) if eq else ((head,), "", 0)


# The tools that make a new path and print it.
_MAKERS = {name: row for name, row in by_name().items() if any(s.role == "made" for s in row.operands)}
# The variable that holds the directory for temporary files, and the directory where nothing sets it.
_TMP, _TMP_UNSET = "TMPDIR", "/tmp"
# A word that is the substitution of one command, whose errors may go nowhere.
_PRINTED = re.compile(r"""("?)(?:\$\(|(`))([^()`|;&<>\n]+)(?:2>\s*/dev/null\s*)?(?(2)`|\))\1""")


def made(raw: str, values: Callable[[str], tuple[str, ...] | None]) -> tuple[str, ...] | None:
    """The path that the command whose substitution shell word `raw` is makes and prints, a relative one from `./` on, as no
    host is written. `values`: those of a word. None where it makes none or the line does not tell its place."""
    m = _PRINTED.fullmatch(raw)
    words = [values(w.text) or () for w in shell_words(m[3])] if m is not None else []
    argv = [vals[0] for vals in words if len(vals) == 1 and vals[0].split() == [vals[0]]]
    row = _MAKERS.get(command_name(argv[0])) if argv and len(argv) == len(words) else None
    if row is None:
        return None
    args = list(arguments(row.names[0], row, Exact(argv, 1), ends=True))
    names = [a.value or "" for a in args if a.index >= 0]
    if len(names) > 1 or any(a.index < 0 and a.option not in row.options for a in args):
        return None
    dirs = [a.value for a in args if a.slot is not None and a.slot.role == "made-in"] or ["." if names else None]
    held = values(f"${_TMP}") if None in dirs else ()
    return None if held is None else tuple(at_path(d, *names or ["XXXXXXXXXX"]) for d in (*filter(None, dirs), *held))


def temporary(text: str) -> dict[str, tuple[str, ...]]:
    """The directory for temporary files, as the variable that holds it, where `text` runs a tool that asks it and does not
    name that variable: nothing sets it there. One that `text` names is known by what it is set to alone."""
    return {_TMP: (_TMP_UNSET,)} if _TMP not in text and any(name in text for name in _MAKERS) else {}
