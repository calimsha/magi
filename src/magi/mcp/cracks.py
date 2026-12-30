"""What a crack is given and what came of it, as the brute-force guard decides by it (`bruteguard`) and as the ledger keeps it
(`state/cracks.py`).

A word list is known by its file name, without extension and compression, in whatever directory the pod keeps it. One a worker
wrote (`Runs.hand_written`) is a list of its own and never the pod's. The table `content/hash-accounts.yaml` says which hashes
name the account they belong to, and which of those accounts have a password that a system made."""
from __future__ import annotations

import logging
import re
import secrets
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import Any, Literal, NamedTuple

from pydantic import BaseModel, ConfigDict, Field

from magi.config import tables
from magi.exec.extract.resolve import by_list, row, slots
from magi.exec.extract.trace import word_values
from magi.exec.extract.walk import Invoked
from magi.exec.service import POD_FAILURES, job_file
from magi.redaction import looks_like_secret
from magi.state import cracks as CR

log = logging.getLogger(__name__)

FILE = "hash-accounts.yaml"
READ_MAX = 4 * 1024 * 1024        # bytes read of a hash file; a larger list is none that a worker wrote by hand
WORDS_MAX = 4096                  # bytes read of a word list, to tell one that holds default passwords alone
PRINTED_MAX = 64 * 1024           # bytes read of the end of a job's stdout and of its stderr
KEPT = 100                        # hashes the ledger names one by one; more count as one input
SHOWN = 5                         # accounts a refusal names
_ENDS = re.compile(r"(?:\.(?:txt|lst|list|dic|dict|wordlist))?(?:\.tar)?(?:\.(?:gz|bz2|xz|zst|zip|7z))?$", re.IGNORECASE)
_LITERAL = re.compile(r"[$*]|[0-9A-Fa-f]{16}")       # what a hash given on the line holds near its start, and a file's name does not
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
    """A hash of a crack's input: what tells it, or its account, from others, and what its kind says of the account."""
    key: str
    known: bool = False              # `key` is its account's in a realm, however the hash was made
    account: str = ""
    generated: str = ""
    default: str | None = None


class Wordlist(NamedTuple):
    name: str                        # its file name without its ends
    own: bool                        # the pod holds it and no worker wrote it
    words: frozenset[str] | None     # its words, None for a list of more than `WORDS_MAX` bytes
    by: str                          # its digest, with the rules it is tried with


class Named(NamedTuple):
    """What the line of a crack names."""
    tool: str
    by_list: bool                    # its guesses are the words of `lists` alone, as `rules` change them
    inputs: tuple[str, ...]
    lists: tuple[str, ...]
    rules: tuple[str, ...]
    format: str = ""                 # what the line says the hashes are


@dataclass(frozen=True)
class Attack:
    """A crack as the pod's files say it."""
    named: Named
    hashes: tuple[Hash, ...]
    lists: tuple[Wordlist, ...]
    absent: str                      # an input that is neither a file of the pod nor a hash, "" for none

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

    def on(self, h: Hash) -> str:
        """By which digest the ledger knows hash `h`: read as another format it is another try, but for a known account."""
        return h.key if h.known else CR.digest(h.key, self.named.format)

    @cached_property
    def event(self) -> dict[str, Any]:
        """What the ledger keeps of it (`models.CrackAttack`)."""
        on = sorted(set(map(self.on, self.hashes)))
        return {"on": on if len(on) <= KEPT else [CR.digest("hashes", *on)], "hashes": len(on),
                "by": [x.by for x in self.lists] if self.named.by_list else [],
                "lists": [x.name if looks_like_secret(x.name) is None else "a list whose name is withheld" for x in self.lists]}


class Repeat(NamedTuple):
    """A crack that tried the same before, and what it `found` as its tool says it; `again`: the accounts or hashes it tried."""
    job: str
    found: str
    again: tuple[Hash, ...]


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
    lists = part("words")
    return Named(i.invocation.name, bool(lists) and by_list(i.invocation.name, i.args, i.env), part("hash"), lists, part("rules"),
                 " ".join(part("format")).casefold())


def whose(line: str) -> Hash:
    """The hash that `line` of an input holds, by the first row of the table that names its account."""
    for kind in _TABLE.read().values():
        for form in kind.lines:
            if (m := form.match(line)) is None or (a := kind.account.fullmatch(account := m["account"])) is None:
                continue
            said = m.groupdict()
            known = bool(said.get("realm"))
            key = (CR.digest("account", said["realm"].casefold(), account.casefold()) if known
                   else CR.digest("hash", said.get("hash") or line))
            word = a.groupdict().get("word") or account
            return Hash(key, known, account, kind.generated,
                        None if kind.default is None else word.lower() if kind.default == "lower" else word)
    return Hash(CR.digest("hash", line))


def look(ctx, text, crack: Named) -> Attack | None:
    """`crack` of the call's text `text` as the files of the pod it runs in say it; None when the pod cannot be asked."""
    mark = f"__MAGI_{secrets.token_hex(8)}__"
    rules = [r for r in crack.rules if not r.startswith("-")]
    asked = [(READ_MAX, x) for x in crack.inputs] + [(WORDS_MAX, x) for x in crack.lists] + [(0, x) for x in rules]
    try:
        code, out, _ = text.shell.ex.sh(_READ, args=[text.ends or ".", mark, str(READ_MAX), *(str(w) for a in asked for w in a)])
    except POD_FAILURES as e:        # neither a value nor the error's text is logged: either may be a credential
        log.warning("brute-force guard: the pod could not be asked for the files of a crack (%s)", type(e).__name__)
        return None
    answers = out.split(f"{mark}\n")[1:-1]
    if code != 0 or len(answers) != len(asked):
        return None
    files = [(a[:64], a.partition("\n")[2].removesuffix("\n")) if a else None for a in answers]

    def mine(name: str, file: tuple[str, str] | None) -> list[str]:
        """What tells what `name` gives from others: the file's name, and its digest too where a worker wrote it."""
        return [name] if file is None else [stem(name), *([file[0]] if ctx.store.runs.hand_written(file[0]) else [])]
    n, m = len(crack.inputs), len(crack.inputs) + len(crack.lists)
    changed = [x for name, f in zip(rules, files[m:], strict=True) for x in mine(name, f)] + ["-" for _ in crack.rules[len(rules):]]
    lists = []
    for name, f in zip(crack.lists, files[n:m], strict=True):
        known = mine(name, f)
        words = None if f is None or len(f[1].encode()) >= WORDS_MAX else frozenset(f[1].split())
        lists.append(Wordlist(known[0], f is not None and len(known) == 1, words, CR.digest("list", *known, "rules", *changed)))
    held = [(name, f) for name, f in zip(crack.inputs, files[:n], strict=True)]
    lines = [x.strip() for name, f in held for x in ([name] if f is None else f[1].splitlines()) if x.strip()]
    return Attack(crack, tuple(dict.fromkeys(map(whose, lines))), tuple(lists),
                  next((name for name, f in held if f is None and _LITERAL.search(name) is None), ""))


def came_to(ex, jid: str, tool: str, runs: int) -> dict[str, Any]:
    """How job `jid`, whose line held `runs` cracks with `tool`, ended by what it printed (`models.CrackRun`)."""
    says = found.attack if (found := row(tool)) is not None else None
    if says is None:
        return {"whole": False}
    _, out, _ = ex.sh('for f in "$1" "$2"; do tail -c "$3" -- "$f" 2>/dev/null; echo; done',
                        args=[job_file(jid, "out"), job_file(jid, "err"), str(PRINTED_MAX)])

    def last(of) -> str | None:
        got = of.compiled().findall(out)
        return got[-1][:40] if got else None
    return {"whole": sum(1 for _ in says.whole.compiled().finditer(out)) >= runs,
            "found": last(says.found), "reached": last(says.reached)}


def repeated(ctx, attack: Attack) -> Repeat | None:
    """The newest crack that tried a hash or an account of `attack` with the same lists and rules, all the way through."""
    by, on = set(attack.event["by"]), set(attack.event["on"])
    if not by:
        return None
    for c in reversed(CR.cracks(ctx.store).values()):
        again = {key for key in on if {(key, x) for x in by} <= c.tries}
        if not again:
            continue
        try:
            end: Mapping[str, Any] = c.end or came_to(ctx.exec, c.job, c.tool, len(c.attacks))
        except POD_FAILURES:
            continue
        if end.get("whole"):
            return Repeat(c.job, end.get("found") or "", tuple(h for h in attack.hashes if attack.on(h) in again) or attack.hashes)
    return None


def install(ctx) -> None:
    """Have the session's exec service record each job that starts with a crack the guard passed (`WorkerContext.cracking`)."""
    def started(jid: str) -> None:
        held: Sequence[Attack] = tuple(ctx.cracking)
        ctx.cracking.clear()                 # a batch starts a job for each of its commands
        if held and ctx.scope_item:
            ctx.store.apply({"kind": CR.KIND, "scope_item": ctx.scope_item, "job": jid, "tool": held[0].named.tool,
                             "status": "started", "attacks": [a.event for a in held]}, actor=ctx.actor, stamp=ctx.stamp)
    ctx.exec.on_job_start = started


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


def repeat_refusal(a: Attack, r: Repeat) -> str:
    """Why the same guesses are not tried again, and what they gave."""
    return (f"refused: job {r.job} tried {shown(r.again)} with {', '.join(x.name for x in a.lists)} and the same rules, and went "
            f"through all of it{f' (its tool found {r.found})' if r.found else ''}: the same guesses give the same answer. Read what it "
            "found (its output, the tool's --show). Leave those out of the input to go on with the others; another list or other "
            "rules are a new crack.")


def stopped(ctx, jid: str) -> str:
    """What the wait on job `jid` says where the harness stopped its crack; "" for any other job."""
    c = CR.cracks(ctx.store).get(jid)
    if c is None or c.end is None or not c.end.get("stopped"):
        return ""
    return ("the harness stopped this crack: nothing else was left to do in the run, and a crack holds no run open. It is on "
            "record as unfinished. Do not start it again; say so in your hand-back.")
