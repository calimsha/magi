"""What a crack is given, as the brute-force guard decides by it (`bruteguard`).

A word list is known by its file name, without extension and compression, in whatever directory the pod keeps it. One a worker
wrote (`Runs.hand_written`) is a list of its own and never the pod's. The table `content/hash-accounts.yaml` says which hashes
name the account they belong to, and which of those accounts have a password that a system made."""
from __future__ import annotations

import logging
import re
import secrets
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import Literal, NamedTuple

from pydantic import BaseModel, ConfigDict, Field

from magi.config import tables
from magi.exec.extract.resolve import by_list, slots
from magi.exec.extract.shell import literal_text, unquote
from magi.exec.extract.trace import word_values
from magi.exec.extract.walk import Invoked
from magi.exec.service import POD_FAILURES
from magi.redaction import looks_like_secret

log = logging.getLogger(__name__)

FILE = "hash-accounts.yaml"
READ_MAX = 4 * 1024 * 1024        # bytes read of a hash file; a larger list is none that a worker wrote by hand
WORDS_MAX = 4096                  # bytes read of a word list, to tell one that holds default passwords alone
SHOWN = 5                         # accounts a refusal names
_ENDS = re.compile(r"(?:\.(?:txt|lst|list|dic|dict|wordlist))?(?:\.tar)?(?:\.(?:gz|bz2|xz|zst|zip|7z))?$", re.IGNORECASE)
# a hash whole, as its own form tells it from a file's name: a crypt string, a capture's line or hex digits, with the fields
# before and after it (`user:hash:salt`)
_FORM = re.compile(r"(?:[^\s/:]*:)*(?:\$[\w.-]+\$\S+|WPA\*\S+|(?:\*|0x)?[0-9A-Fa-f]{16,}(?::\S*)?)")
# $1 the directory, $2 what parts the answers, $3 the bytes digested, then for each file how many bytes are shown and its name
_READ = r"""cd -- "$1" 2>/dev/null; m=$2; d=$3; shift 3
while [ $# -gt 1 ]; do n=$1; f=$2; shift 2; case $f in "~/"*) f=$HOME/${f#"~/"};; esac; echo "$m"; [ -f "$f" ] || continue
head -c "$d" -- "$f" | sha256sum; head -c "$n" -- "$f"; echo; done; echo "$m" """


class Kind(BaseModel):
    """A row of the table: a kind of account and the hashes that name one."""
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
    lines: list[re.Pattern[str]] = Field(min_length=1)
    account: re.Pattern[str]
    generated: str = ""
    default: Literal["lower", "same"] | None = None


class Hash(NamedTuple):
    """A hash of a crack's input: what tells it, or its account in a realm, from others, and what its kind says of the account."""
    key: str
    account: str = ""
    generated: str = ""
    default: str | None = None


class Wordlist(NamedTuple):
    name: str                        # its file name without its ends
    own: bool                        # the pod holds it and no worker wrote it
    words: frozenset[str] | None     # its words, None for a list of more than `WORDS_MAX` bytes


class Named(NamedTuple):
    """What the line of a crack names."""
    tool: str
    by_list: bool                    # its guesses are the words of `lists` alone, as `rules` change them
    inputs: tuple[str, ...]
    lists: tuple[str, ...]
    rules: tuple[str, ...]
    written: frozenset[str]          # those of `inputs` that are a hash, spelled out on the line


@dataclass(frozen=True)
class Attack:
    """A crack as the pod's files say it."""
    named: Named
    hashes: tuple[Hash, ...]
    lists: tuple[Wordlist, ...]
    absent: str                      # an input that neither a file of the pod nor a hash on the line explains, "" for none

    @cached_property
    def generated(self) -> list[Hash]:
        return [h for h in self.hashes if h.generated]

    @property
    def defaults(self) -> bool:
        """Whether its guesses are the default passwords of accounts of its input, unchanged by any rule."""
        words = {h.default for h in self.generated}
        return self.named.by_list and not self.named.rules and all(x.words and x.words <= words for x in self.lists)

    def of(self, allowed: Iterable[str]) -> bool:
        """Whether its guesses all come from the pod's own copies of the word lists `allowed`."""
        names = {stem(x) for x in allowed}
        return self.named.by_list and all(x.own and x.name in names for x in self.lists)


def load(content: Path) -> dict[str, Kind]:
    """The kinds of account of the content directory `content`, by id in file order."""
    return tables.load(content / FILE, Kind, "id")


_TABLE = tables.Table(FILE, load)


def stem(name: str) -> str:
    """What a word list is known by: its file name without directory, extension and compression, in lower case."""
    base = name.strip().rsplit("/", 1)[-1]
    return (_ENDS.sub("", base) or base).casefold()


def named(i: Invoked) -> Named:
    """What the crack `i` names, each word by the one value the line gives its variables."""
    def value(raw: str) -> str:
        found = word_values(raw, i.env()) if "$" in raw else None
        return found[0] if found and len(found) == 1 else raw
    read = slots(i.invocation.name, i.args)

    def part(of: str) -> tuple[str, ...]:
        return tuple(value(a.value) if a.value is not None else a.option for a in read if a.slot is not None and a.slot.part == of)
    lists, inputs = part("words"), part("hash")
    # a variable's value is spelled out on the line where it stands for its own text, and a word where the shell leaves it as it is
    spelled = {unquote(w.text) for w in i.command.words if literal_text(w.text)}
    return Named(i.invocation.name, bool(lists) and by_list(i.invocation.name, i.args, i.env), inputs, lists, part("rules"),
                 hashes(x for x in inputs if x in spelled or literal_text(x)))


def hashes(inputs: Iterable[str]) -> frozenset[str]:
    """Those of `inputs` that are a hash by their own form."""
    return frozenset(x for x in inputs if _FORM.fullmatch(x))


def whose(line: str) -> Hash:
    """The hash that `line` of an input holds, by the first row of the table that names its account."""
    for kind in _TABLE.read().values():
        for form in kind.lines:
            if (m := form.match(line)) is None or (a := kind.account.fullmatch(account := m["account"])) is None:
                continue
            said = m.groupdict()
            key = f"{realm}\0{account}".casefold() if (realm := said.get("realm")) else said.get("hash") or line
            word = a.groupdict().get("word") or account
            return Hash(key, account, kind.generated,
                        None if kind.default is None else word.lower() if kind.default == "lower" else word)
    return Hash(line)


def look(ctx, text, crack: Named, at: str) -> Attack | None:
    """`crack` of the call's text `text` as the files of the pod it runs in say it, a relative path from directory `at`; None
    when the pod cannot be asked."""
    mark = f"__MAGI_{secrets.token_hex(8)}__"
    asked = [(READ_MAX, x) for x in crack.inputs] + [(WORDS_MAX, x) for x in crack.lists]
    try:
        code, out, _ = text.shell.ex.sh(_READ, args=[at or ".", mark, str(READ_MAX), *(str(w) for a in asked for w in a)])
    except POD_FAILURES as e:        # neither a value nor the error's text is logged: either may be a credential
        log.warning("brute-force guard: the pod could not be asked for the files of a crack (%s)", type(e).__name__)
        return None
    answers = out.split(f"{mark}\n")[1:-1]
    if code != 0 or len(answers) != len(asked):
        return None
    files = [(a[:64], a.partition("\n")[2].removesuffix("\n")) if a else None for a in answers]
    held = list(zip(crack.inputs, files, strict=False))
    lists = tuple(Wordlist(stem(name), f is not None and not ctx.store.runs.hand_written(f[0]),
                           None if f is None or len(f[1].encode()) >= WORDS_MAX else frozenset(f[1].split()))
                  for name, f in zip(crack.lists, files[len(held):], strict=True))
    lines = [x.strip() for name, f in held for x in ([name] if f is None else f[1].splitlines()) if x.strip()]
    return Attack(crack, tuple(dict.fromkeys(map(whose, lines))), lists,
                  next((name for name, f in held if name not in crack.written and (f is None or not f[1].strip())), ""))


def shown(hashes: Sequence[Hash]) -> str:
    """The accounts of `hashes` as a refusal names them, and how many of the hashes name none."""
    names = list(dict.fromkeys(h.account for h in hashes if h.account and looks_like_secret(h.account) is None))
    rest = len(hashes) - len(names)
    more = names[SHOWN:]
    said = [*names[:SHOWN], *([f"{len(more)} more accounts"] if more else []), *([f"{rest} hash(es)"] if rest else [])]
    return ", ".join(said)


def generated_refusal(a: Attack) -> str:
    """Why no word list is tried on accounts whose password a system made, and the one guess that is."""
    whose = dict.fromkeys(h.generated for h in a.generated)
    words = list(dict.fromkeys(h.default for h in a.generated if h.default))
    return (f"refused: no word list holds the password of {shown(a.generated)}: {'; '.join(whose)}. Leave each such hash out of "
            "the input to go on with the others, and ask for no gate."
            + (f" One guess is worth making, the default of an account set up in advance: a list that holds {', '.join(words[:SHOWN])} "
               f"{'and the like ' if len(words) > SHOWN else ''}alone, tried without rules, needs no gate." if words else ""))


def stopped(ctx, jid: str) -> str:
    """What the wait on job `jid` says where the harness stopped its crack; "" for any other job."""
    c = ctx.store.runs.cracks().get(jid)
    if c is None or not c.stopped:
        return ""
    return ("the harness stopped this crack: nothing else was left to do in the run, and a crack holds no run open. It is on "
            "record as unfinished. Do not start it again; say so in your hand-back.")
