"""What the text of a call logs in as: the accounts, with how many passwords, how often and where. `loginguard` counts by it.

- A command's login is what its tool's row says of its words: an account, a password, a list of either, `user@host`. A URL's, a
  form's and a `Basic` header's are read of any command that reaches a destination.
- A program's is each place of its source that gives a password to a request or to a call that logs in, and each command line that
  its literals spell. A Python program is read by its own grammar, any other by its lines.
- How often a login is sent is told by the loops and the functions around it (`noiseguard.Repeats`), and of a text that another runs
  by how often that does.
- What the text does not tell is None. A login that names no account is none, but for a form that holds a password.

What is not seen is told beside C7 in docs/security.md."""
from __future__ import annotations

import ast
import base64
import itertools
import math
import posixpath
import re
import shlex
import warnings
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from collections.abc import Collection, Iterable, Iterator, Sequence
from functools import cached_property
from typing import TYPE_CHECKING, NamedTuple
from urllib.parse import unquote, unquote_plus

from magi.exec.extract import roles
from magi.exec.extract.arguments import Arg
from magi.exec.extract.assembly import Contact
from magi.exec.extract.resolve import row, slots
from magi.exec.extract.shell import command_name
from magi.exec.extract.specs import Class
from magi.exec.extract.tables import SETTING
from magi.exec.extract.trace import word_values
from magi.exec.extract.walk import Invoked, Line
from magi.exec.scope import explicit
from magi.state import access as AC

from .credguard import NOT_READ
from .noiseguard import _LIB, WAYS, At, Repeats, _holders
from .rounds import LOOP, SOURCE, Block, _given, combined

if TYPE_CHECKING:
    from .calltext import CallText


class Word(NamedTuple):
    """An account, a password or a list of them as a text gives it."""
    values: tuple[str, ...] | None        # what it may hold; None: the text does not tell
    listed: str = ""                      # as `Slot.listed`: it names a list, or may
    fills: tuple[str, str] = ("", "")     # of a word list: the text its words stand in, and what stands for them there
    often: int | None = 1                 # of an account: how often at most the text sends one login with it


class Login(NamedTuple):
    """What one command, or one place of a program, sends to each of its destinations: each account with each password."""
    to: tuple[str, ...]                   # as `credguard.destinations` names them
    names: tuple[Word, ...]
    secrets: tuple[Word, ...] = ()
    through: tuple[Word, ...] = ()        # word lists each word of which is one more request
    hosts: tuple[Word, ...] = ()          # lists of destinations
    bodies: tuple[str, ...] = ()          # files it sends, each of which may hold a form
    realm: str = ""                       # that its line gives the accounts
    local: bool = False                   # the accounts are those of each host asked, unless their own name says another realm
    often: int | None = 1                 # how often it is sent, for the accounts of `bodies`
    given: int = -1                       # which text of the line's `given` holds what it is given, -1 the last: all of the line

    def repeated(self, n: int | None) -> Login:
        """The login of a text that runs `n` times."""
        return self._replace(often=_product(self.often, n), names=tuple(w._replace(often=_product(w.often, n)) for w in self.names))


def _product(*counts: int | None) -> int | None:
    return combined(math.prod, counts)


# --- how often -----------------------------------------------------------------------------------------------------
def _binds(b: Block) -> set[str]:
    """The words of the head of loop `b` that may be the variables it gives its items to."""
    head, *rest = re.split(r"\b(?:in|of|as)\b", b.header, maxsplit=1)
    return set(re.findall(r"\w+", b.header if rest and re.search(r"\bas\b", b.header) else head))


def _often(repeats: Repeats, at: At, variables: Collection[str] = (), values: int = 1) -> int | None:
    """How often the text comes to `at`, None where it does not tell. With `variables`, how often at most with one of the
    `values` that they hold: a loop that goes through them comes to each of the others too."""
    loops = [b for b in repeats.loops if b.kind == LOOP]
    ways = [rs for _, _, rs in itertools.islice(repeats.ways(at, loops), WAYS + 1)]
    rounds = lambda b: b.rounds if b.rounds is None or _binds(b).isdisjoint(variables) else max(1, b.rounds - values + 1)
    return None if len(ways) > WAYS else combined(sum, [_product(*map(rounds, rs)) for rs in ways])


def _repeats(line: Line, runs: list[Invoked]) -> Repeats:
    return Repeats(line, runs, {k: held.read.text for k, held in enumerate(line.texts) if held.read is not None})


# --- the names a text gives ----------------------------------------------------------------------------------------
_VARIABLES = re.compile(r"\$\{?([A-Za-z_]\w*)")
# an account and the password behind it (`user:password`, `user%password`), no `:` of an expansion between them
_LOGIN = re.compile(r"((?:\$\{[^}]*\}|\$\([^)]*\)|[^:%])+)[:%](.*)", re.DOTALL)
_USERINFO = re.compile(r"(?P<web>https?)?[\w+.-]*://(?P<who>[^\s/?#\"'`]+)@", re.IGNORECASE)
_SPEC = re.compile(r"([^\s@]+[:/\\%][^\s@]*)@[\w.-]+")         # a target of a tool no row reads (`corp/user:password@host`)
# the value of a `Basic` header: as sent, or as a shell makes it (`$(echo -n user:password | base64)`)
_BASIC = re.compile(r"\bbasic\s+(?:\$\((?:echo|printf)\s+(?:-\w+\s+)*[\"']?(?P<said>[^\s\"'|)]+)|(?P<sent>\S*))", re.IGNORECASE)
_SWITCH = re.compile(r"/(?:(?P<user>u(?:ser(?:name)?)?)|(?P<realm>d(?:omain)?)|(?P<secret>p(?:ass(?:word)?|th)?|hash)):(?P<value>.+)",
                     re.IGNORECASE | re.DOTALL)
_DN = re.compile(r"(?:cn|uid)=([^,]+)", re.IGNORECASE)
_FILLED = re.compile(r"\{[^{}]*\}|%[sd]|\$\w")          # what a runner fills (`xargs -I{}`), or a program in a text of its own

# A field of a form, a body, a connection string or a call, with what it holds: `"k": v`, `["k"] = v`, `("k", v)`, `{k: v`, `k=v`
# and `<k>v`.
_FIELD = re.compile(r"""(?:\\?["'](?P<a>\w[\w.\[\]-]*)\\?["']\]?\s*(?:=>|[:=])(?!=)\s*|\(\s*["'](?P<b>\w[\w.\[\]-]*)["']\s*,\s*"""
                    r"""|(?<=[{,(])\s*(?P<c>\w+)\s*(?::|=>)\s*|(?:^|(?<=[\s?&"'`(,;{]))(?P<d>\w[\w.\[\]-]*)=(?!=)|<(?P<e>[\w:.-]+)>)"""
                    r"""(?P<v>[bfruBFRU]{0,2}(?P<q>\\?["'`]).*?(?P=q)|[^\s,;&)\]"'`<\\]*)""", re.MULTILINE)
_SECRET = re.compile(r"(?:\w*_)?(?:[a-z]*passw\w*|[a-z]*passwd|passphrase|(?:user|login|ssh|db|smb)?pass|[a-z]*pwd|pw)\d*")
_HINT = re.compile(r"pass|pw", re.IGNORECASE)           # of every name that `_SECRET` takes
_ACCOUNT = re.compile(r"(?:\w*_)?(?:[a-z]*user(?:_?(?:name|id|login|email))?|login(?:_?(?:name|id|user|email))?|account(?:_?(?:name|id))?|"
                      r"[a-z]*e?_?mail|uid|uname|usr|log|identifier|principal|nick(?:_?name)?)")


def _key(name: str) -> str:
    """The name of a field, the last of a path of names (`user[login]`, `form.user`), its parts told apart by `_`."""
    last = name.rstrip("]").rsplit("[", 1)[-1].rsplit(".", 1)[-1]
    return re.sub(r"\W+", "_", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", last)).lower()


def _secret(name: str) -> bool:
    return _SECRET.fullmatch(_key(name)) is not None


def _account(name: str) -> bool:
    return _ACCOUNT.fullmatch(_key(name)) is not None and not _secret(name)


class Field(NamedTuple):
    at: int                               # where it starts in its text
    name: str
    value: str                            # without its quotes, or the escapes of a form
    quoted: bool


def _fields(text: str) -> list[Field]:
    out = []
    for m in _FIELD.finditer(text):
        value = m["v"][m["v"].index(m["q"]) + len(m["q"]):-len(m["q"])] if m["q"] else m["v"] if "{" in m["v"] else unquote_plus(m["v"].rstrip("}"))
        out.append(Field(m.start(), next(m[k] for k in "abcde" if m[k]), value, bool(m["q"])))
    return out


def form(texts: Iterable[str]) -> tuple[dict[str, int], str] | None:
    """(the accounts that the fields of `texts` give, each with how many logins of one body are as it; a password of them); None where
    they give no password. A body holds as many logins as one of its fields gives a password."""
    found = [f for text in texts if _HINT.search(text) for f in _fields(text)]
    if not (secrets := [f for f in found if _secret(f.name)]):
        return None
    many, names = max(Counter(f.name for f in secrets).values()), Counter(f.value for f in found if f.value and _account(f.name))
    return {n: k if names.total() == many else many for n, k in names.items()} or {AC.UNNAMED: many}, secrets[0].value


def _basic(m: re.Match[str]) -> str | None:
    """The `account:password` of a `Basic` header; None where it does not tell."""
    if m["said"]:
        return m["said"]
    try:
        text = base64.b64decode(m["sent"], validate=True).decode()
    except (ValueError, UnicodeDecodeError):
        return None
    return text if ":" in text else None


def who(text: str, *, plain: bool = False) -> tuple[str, str]:
    """(the realm, "" for none; the account) that a login as `text` names: `REALM\\name`, `realm/name` unless `plain`, `name@realm` or
    a directory's `cn=name,…`; what stands behind a `:` or a `%` is left out."""
    if (m := _DN.match(text)) is not None:
        return ".".join(re.findall(r"\bdc=([\w-]+)", text, re.IGNORECASE)), m[1]
    text = re.split("[:%]", text, maxsplit=1)[0]
    if "\\" in text or "/" in text and not plain:
        realm, _, name = (text if plain else text.replace("/", "\\")).rpartition("\\")
        return realm.rsplit("\\", 1)[-1], name
    name, _, realm = text.rpartition("@") if "@" in text else (text, "", "")
    return realm, name


# --- the commands of a line ----------------------------------------------------------------------------------------
def _reach(contacts: Iterable[Contact]) -> tuple[str, ...]:
    """The destinations of `contacts`, those that stand where a command takes its host, `NOT_READ` for one it does not spell."""
    return tuple(dict.fromkeys(d for c in contacts for d in (*map(str.lower, explicit(*c.taken)), *([NOT_READ] if c.unread else ()))))


class _Commands:
    """The commands of `line` that log in. `to`: where each goes, of a line that a program spells; else where `contacts` say."""

    def __init__(self, line: Line, contacts: Sequence[Contact], to: tuple[str, ...] = ()) -> None:
        self.line, self.contacts, self.to = line, contacts, to
        self.runs = list(line.invocations())

    @cached_property
    def repeats(self) -> Repeats:
        return _repeats(self.line, self.runs)

    @cached_property
    def given(self) -> tuple[list[tuple[str, tuple[int, ...]]], dict[int | None, int]]:
        return self.line.given()

    def read(self) -> Iterator[Login]:
        runs: dict[At, list[Invoked]] = {}
        for i in self.runs:
            runs.setdefault((i.text, i.command.index), []).append(i)
        for at, of in runs.items():
            yield from _Command(self, at, of).read()

    @cached_property
    def goes(self) -> dict[At, list[Contact]]:
        out = defaultdict[At, list[Contact]](list)
        for c in self.contacts:
            out[c.text, c.command].append(c)
        return out

    def reached(self, at: At) -> tuple[str, ...]:
        """The destinations of the command at `at`, else of the nearest that holds it."""
        return self.to or next(filter(None, (_reach(self.goes.get(h, ())) for h in _holders(self.line, at))), ())

    def holds(self, at: At) -> int:
        """Which text of `given` holds what the command at `at` is given."""
        return self.given[1].get(self.line.own(*at), self.given[1][None])

    def said(self, at: At) -> str:
        """All that the command at `at` is given: its own words, the pipe it reads, the variables it names."""
        todo, out = [self.holds(at)], dict[int, str]()
        while todo:
            if (k := todo.pop()) not in out:
                out[k], more = self.given[0][k]
                todo += more
        return "\n".join(out[k] for k in sorted(out))


class _Command:
    """What the words of the command at `at`, whose invocations are `runs`, say of its login."""

    def __init__(self, line: _Commands, at: At, runs: list[Invoked]) -> None:
        self.line, self.at, self.runs = line, at, runs
        self.names, self.secrets, self.pairs, self.hosts = list[Word](), list[Word](), list[Word](), list[Word]()
        self.lists = dict[str, str]()                   # what stands for the words of a word list, and the list
        self.fields, self.sent, self.bodies, self.urls = list[str](), list[str](), list[str](), list[str]()
        self.realm, self.local = "", False
        self.item = line.line.per_item(at[0], runs[0].command) is not None

    def _classed(self, of: Class) -> bool:
        return any(i.classed(of) for i in self.runs)

    def read(self) -> Iterator[Login]:
        for i in self.runs:
            for a in slots(i.invocation.name, i.args):
                self._take(i, a)
            said = {k: m["value"] for w in i.args if (m := _SWITCH.fullmatch(w)) for k in ("user", "realm", "secret") if m[k]}
            if "user" in said and "secret" in said:
                self._user(i, said["user"])
                self.secrets += self._word(i, said["secret"])
                self.realm = self.realm or said.get("realm", "")
            for w in i.args if row(i.invocation.name) is None else ():
                self._spec(i, w)
        told = self.realm or any(who(name)[0] for w in self.names for name in w.values or ())
        to = self.line.reached(self.at) or ((NOT_READ,) if told else ())
        if not to and not self.hosts:
            return
        self._form()
        if self._classed("own-guesses"):
            self.names.append(Word(None, often=None))
        if self._classed("in-pairs") and (len(self.secrets) > 1 or any(w.listed for w in self.secrets)):
            self.secrets = []                           # the nth account with the nth password: one try of each
        used = set[str]()
        names, secrets = self._filled(self.names, used), self._filled(self.secrets, used)
        login = Login(to, (), hosts=tuple(self.hosts), realm=self.realm, local=self.local or self._classed("own-accounts"),
                      often=self._often(), given=self.line.holds(self.at))
        sent = None if self._classed("uncounted") or self.item else self._requests(len(to))
        if names or self.bodies:
            yield login._replace(names=tuple(names), secrets=tuple(secrets), bodies=tuple(self.bodies), through=tuple(
                Word((path,), "file") for key, path in self.lists.items() if key not in used)).repeated(sent)
        if self.pairs:
            yield login._replace(names=tuple(self.pairs)).repeated(sent)

    def _often(self, variables: Collection[str] = (), values: int = 1) -> int | None:
        return _often(self.line.repeats, self.at, variables, values)

    def _requests(self, to: int) -> int | None:
        """How many requests go to one of `to` destinations; None where a URL stands for many."""
        if any(re.search(r"(?<!\$)\{[^{}]*,[^{}]*\}|\[\w+-\w+(?::\d+)?\]", u) for u in self.urls):
            return None
        return max(1, math.ceil(len(self.urls) / max(1, to)))

    def _word(self, i: Invoked, raw: str, listed: str = "", *, parted: bool = False) -> list[Word]:
        """What `raw`, as `i` is given it, may hold; with `parted`, a word for each that bash makes of a variable at its blanks."""
        if "$" not in raw and "`" not in raw:
            return [Word(None if self.item and _FILLED.search(raw) else (raw,), listed, often=self._often())]
        values = word_values(raw, i.env()) or None
        if parted and values is not None and any(re.search(r"\s", v) for v in values):
            return [Word((w,), listed, often=self._often()) for v in values for w in v.split()]
        return [Word(values, listed, often=self._often(_VARIABLES.findall(raw), len(values or ())))]

    def _user(self, i: Invoked, raw: str, listed: str = "", *, parted: bool = False) -> None:
        """Add the account that `raw` names, and the password behind it."""
        if (m := _LOGIN.fullmatch(raw)) is not None and _DN.match(raw) is None:
            self.names += self._word(i, m[1])
            self.secrets += self._word(i, m[2])
        elif raw:
            self.names += self._word(i, raw, listed, parted=parted)

    def _spec(self, i: Invoked, word: str) -> None:
        if (m := _SPEC.fullmatch(word)) is not None and "://" not in word:
            self._user(i, m[1])

    def _take(self, i: Invoked, a: Arg) -> None:
        """Add what argument `a` of `i` says."""
        s, value = a.slot, a.value
        if value is None:
            return
        if s is None:
            self._spec(i, value)
            return
        written = i.command.words[len(i.command.words) - len(i.words) + i.invocation.word + 1:]
        listed, parted = s.listed or "", '"' not in written[a.words[-1]].text
        if s.part == "each":
            self.secrets += [Word(None)] * len(set(value))
        elif s.part == "realm":
            self.realm = next(iter(self._word(i, value)[0].values or ()), "")
        elif s.part == "pair":
            self.pairs += self._word(i, value, listed)
        elif s.kind in ("host", "url"):
            self._place(i, a)
        elif s.part == "user":
            self._user(i, value, listed, parted=parted)
        elif s.kind == "credential" or listed:
            self.secrets += self._word(i, value, listed, parted=parted)
        elif s.kind == "wordlist":
            for path, _, key in (f.partition(":") for f in value.split(",")) if s.forms else [(re.sub(r"\Afile,", "", value), "", "")]:
                self.lists[key or (f"FUZ{len(self.lists) + 1}Z" if self.lists else "FUZZ")] = path
        elif s.kind == "file":
            self.hosts += [Word((value,), "file")] if s.role == "list" else []
        elif s.keys and (m := SETTING.match(value)) is not None and m[1].lower() == "user":
            self._user(i, m[2])
        elif s.kind == "sent":
            self.sent.append(value)
            self.bodies += [value[1:]] if value[:1] == "@" and value[1:] not in ("", "-") else []
            if (m := _BASIC.search(value)) is not None:
                self.local = True
                if (text := _basic(m)) is None:
                    self.names.append(Word(None, often=self._often()))
                else:
                    self._user(i, text)
        elif s.kind in ("setting", "text"):
            self.fields.append(value)
            self._spec(i, value)

    def _place(self, i: Invoked, a: Arg) -> None:
        """Add what `a`, a destination, says: who logs in there, whether it names a list of them, and what its query holds."""
        s, value = a.slot, a.value or ""
        assert s is not None
        self.urls += [value] if s.kind == "url" else []
        self.hosts += [Word((value,), "either")] if s.role == "list" else []
        self.sent.append(value)
        if (m := _USERINFO.match(value)) is not None:
            self._user(i, unquote(m["who"]))
            self.local = self.local or m["web"] is not None
        elif "://" not in value and "@" in (spec := value if "target-spec" in s.forms else re.split(r"[/?#]", value, maxsplit=1)[0]):
            self._user(i, spec.rpartition("@")[0])

    def _form(self) -> None:
        """Add the login of the fields that the command sends or is given, those of a body that a variable or a pipe holds too."""
        sent = form(self.sent)
        if sent is None and any("$" in f or f.startswith("@-") for f in self.sent):
            sent = form([self.line.said(self.at)])
        self.local = self.local or sent is not None
        if (sent := sent or form(self.fields)) is None:
            return
        if self._classed("burst"):                      # its keywords stand for its own lists, which the options may name
            self.names += [] if self.names else [Word(None, often=None)]
            return
        i, (accounts, secret) = self.runs[-1], sent
        self.names += [w._replace(often=_product(w.often, n)) for name, n in accounts.items() if name != AC.UNNAMED or not self.names
                       for w in self._word(i, name)]
        self.secrets += self._word(i, secret)

    def _filled(self, words: list[Word], used: set[str]) -> list[Word]:
        """`words`, one that a word list fills as that list; `used` gathers what stands for the lists that fill one."""
        out = []
        for w in words:
            text = w.values[0] if w.values and not w.listed else ""
            key = next((k for k in self.lists if k in text), "")
            if not key:
                out.append(w)
            elif key in used:                           # the account's own word is its password
                out.append(Word(None))
            else:
                used.add(key)
                out.append(w._replace(values=(self.lists[key],), listed="file", fills=(text, key)))
        return out


# --- the source of a program ---------------------------------------------------------------------------------------
# a call whose first two arguments are a login, one that opens a client which is none of the web, and one that sends no text of its
# arguments
_AUTH = re.compile(r"\w*(?:basic|digest|ntlm)\w*auth\w*|basic_?auth|log_?in|logon|authenticate|set_?credentials|simple_bind\w*", re.IGNORECASE)
_CLIENT = re.compile(r"\w*connect\w*|connection|log_?in|logon|\w*bind\w*|open", re.IGNORECASE)
_QUIET = re.compile(r"print\w*|log|debug|info|warn\w*|error|exception|exit|input|search|\w*match|find\w*|compile|sub|r?split|replace|r?index|"
                    r"(?:starts|ends)with|add_argument", re.IGNORECASE)
_QUIET_LINE = re.compile(r"\s*(?:#|//|(?:print\w*|echo|puts|say|warn|die|console\.\w+)\b|(?:async\s+)?(?:function|def|sub)\b)")


class _Program:
    """The logins of a program's source `line`, each at the destinations `to`, read by its lines."""

    def __init__(self, line: Line, to: tuple[str, ...]) -> None:
        self.line, self.source, self.to = line, line.text, to or (NOT_READ,)
        self.lines, self.web = self.source.split("\n"), _LIB.search(line.text) is not None

    @cached_property
    def repeats(self) -> Repeats:
        return _repeats(self.line, [])

    def _often(self, at: int, variables: Collection[str] = (), values: int = 1) -> int | None:
        return _often(self.repeats, (SOURCE, at), variables, values)

    def _statement(self, at: int) -> str:
        """The lines of the statement that line `at` ends or stands in."""
        return "\n".join(self.lines[max(0, at - 3):at + 1])

    def _login(self, at: int, names: Iterable[Word], local: bool) -> Login:
        """The login that line `at` sends, at the destinations that its statement spells, else at every one of the program."""
        said = self._statement(at).lower()
        return Login(tuple(t for t in self.to if t in said) or self.to,
                     tuple(names) or (Word((AC.UNNAMED,), often=self._often(at)),), (Word(None),), local=local)

    def _held(self, at: int, name: str) -> Word:
        """What `name` of the program holds on line `at`."""
        return Word(None, often=self._often(at))

    def _named(self, at: int, w: Word) -> Word:
        """Account `w` of a text on line `at`, one that is a name of the program as what that holds."""
        if w.values is None or not any(map(_FILLED.search, w.values)):
            return w._replace(often=_product(w.often, self._often(at)))
        held = self._held(at, m[1]) if (m := re.fullmatch(r"[$#]?\{(\w+)\}", w.values[0])) is not None else Word(None, often=self._often(at))
        return w._replace(values=held.values, often=_product(w.often, held.often))

    def _text(self, at: int, text: str) -> Iterator[Login]:
        """The logins that `text`, spelled on line `at`, holds: a form's, a URL's, a `Basic` header's, a command line's."""
        if (sent := form([text])) is not None and re.search(r"[&{<;]|=[^\s,]+\s+\w+=", text):
            yield self._login(at, [self._named(at, Word((name,), often=n)) for name, n in sent[0].items()], True)
        for m in _USERINFO.finditer(text):
            yield self._login(at, [self._named(at, Word((unquote(re.split("[:%]", m["who"], maxsplit=1)[0]),)))], m["web"] is not None)
        if (m := _BASIC.search(text)) is not None and "uthorization" in text:
            yield self._login(at, [self._header(at, m)], True)
        if " " in text and (first := text.split()[:1]) and row(command_name(first[0].strip("'\""))) is not None:
            for x in _Commands(self.line.of(text), (), self.to).read():
                yield x._replace(names=tuple(self._named(at, w) for w in x.names), often=_product(x.often, self._often(at)), given=-1)

    def _header(self, at: int, m: re.Match[str]) -> Word:
        """The account of a `Basic` header on line `at`."""
        text = _basic(m)
        return Word(None if text is None or _FILLED.search(text) else (text.partition(":")[0],), often=self._often(at))

    def read(self) -> Iterator[Login]:
        """The login of each line that gives a password to a field, as the accounts of the fields beside it, else of those near it,
        else of all; and those of its texts."""
        lines, spelled = self.lines, [*roles.spelled(self.source)]
        starts = [*itertools.accumulate((len(ln) + 1 for ln in lines), initial=0)]
        line_of = lambda at: bisect_right(starts, at) - 1
        forms = sorted((start, start + len(text)) for start, text in spelled if form([text]) is not None)
        ends = [*itertools.accumulate((end for _, end in forms), max)]
        on = defaultdict[int, list[Field]](list)             # the fields of each line, but for those of a text's form
        for f in _fields(self.source) if _HINT.search(self.source) else ():
            if not (n := bisect_left(forms, (f.at,))) or f.at >= ends[n - 1]:
                on[line_of(f.at)].append(f)
        every = [f for of in on.values() for f in of if _account(f.name)]
        for at, here in [*on.items()]:
            if not any(_secret(f.name) for f in here) or _QUIET_LINE.match(lines[at]) or not re.search(r"[(\[{,]", lines[at]):
                continue
            near = [f for n in range(at - 3, at + 4) for f in on.get(n, ()) if _account(f.name)]
            accounts = [f for f in here if _account(f.name)] or near or every
            yield self._login(at, [Word((f.value,) if f.quoted and not _FILLED.search(f.value) else None, often=self._often(at)) for f in accounts],
                              self.web)
        seen = set[tuple]()
        for start, text in spelled:
            at = line_of(start)
            for x in self._text(at, text) if not _QUIET_LINE.match(lines[at]) else ():
                if (key := (at, *(w.values for w in x.names))) not in seen:
                    seen.add(key)
                    yield x


class _Python(_Program):
    """The logins of a Python program, read by its grammar."""

    def __init__(self, line: Line, to: tuple[str, ...], tree: ast.Module) -> None:
        super().__init__(line, to)
        self.nodes = [*ast.walk(tree)]
        self.lists = _given(self.nodes)                 # the value of each name that keeps it
        self.functions = {n.name: n for n in self.nodes if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)}
        sets = Counter(n.id for n in self.nodes if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store))
        sets.update(n.arg for n in self.nodes if isinstance(n, ast.arg))
        self.once = {t.id: n.value for n in self.nodes if isinstance(n, ast.Assign) for t in n.targets
                     if isinstance(t, ast.Name) and sets[t.id] == 1}
        # the lines that a loop repeats, its target and what it goes through: the loops, then the comprehensions
        self.turns = [(n.body[0].lineno - 1, n.body[-1].end_lineno or 0, n.target, n.iter) for n in self.nodes if isinstance(n, ast.For | ast.AsyncFor)]
        self.turns += [(n.lineno - 1, n.end_lineno or 0, g.target, g.iter) for n in self.nodes
                       if isinstance(n, ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp) for g in n.generators]

    @cached_property
    def calls(self) -> dict[str, list[ast.Call]]:
        out = defaultdict[str, list[ast.Call]](list)
        for n in self.nodes:
            if isinstance(n, ast.Call) and _called(n) in self.functions:
                out[_called(n)].append(n)
        return out

    @cached_property
    def statements(self) -> dict[int, tuple[int, int]]:
        """The lines of the innermost statement around each line: the walk of the tree comes to an inner one after its outer."""
        return {at: (n.lineno - 1, n.end_lineno or 0) for n in self.nodes if isinstance(n, ast.stmt) for at in range(n.lineno - 1, n.end_lineno or 0)}

    def _statement(self, at: int) -> str:
        return "\n".join(self.lines[slice(*self.statements.get(at, (0, 0)))])

    def read(self) -> Iterator[Login]:
        fields = [v for n in self.nodes for k, v in self._pairs(n) if _account(k)]
        texts, inner = list[tuple[int, str, int]](), set[int]()
        for n in self.nodes:
            at = getattr(n, "lineno", 1) - 1
            pairs, client = self._pairs(n), _CLIENT.fullmatch(_called(n)) is not None
            if any(_secret(k) for k, _ in pairs):
                accounts = [v for k, v in pairs if _account(k)] or fields
                yield self._login(at, [self._value(at, v) for v in accounts], self.web and not client)
            if (login := self._positional(n)) is not None:
                yield self._login(at, [self._value(at, login)], self.web and not client)
            for k, v in pairs:
                if _key(k) == "authorization" and (m := _BASIC.match(_flat(v) or "")) is not None:
                    yield self._login(at, [self._header(at, m)], True)
            if isinstance(n, ast.Call) and _QUIET.fullmatch(_called(n)) or isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant):
                inner |= {id(x) for x in ast.walk(n)}
            elif (text := _flat(n)) is not None:
                inner |= {id(x) for x in ast.walk(n)} - {id(n)}
                texts.append((at, text, id(n)))
        for at, text, n in texts:
            if n not in inner:
                yield from self._text(at, text)

    def _pairs(self, n: ast.AST) -> list[tuple[str, ast.expr]]:
        """The names of fields that node `n` gives a value, with it: a dict's, a call's, `d["k"] = v`, a list of `("k", v)`. A key
        without quotes is one too: a line of JavaScript is often a whole Python one."""
        match n:
            case ast.Dict(keys, values):
                names = (getattr(k, "id", getattr(k, "value", None)) for k in keys)
                return [(k, v) for k, v in zip(names, values, strict=True) if isinstance(k, str)]
            case ast.Call(keywords=given) if _called(n) not in self.functions:
                return [(k.arg, k.value) for k in given if k.arg]
            case ast.Assign([ast.Subscript(_, ast.Constant(str(k)))], v):
                return [(k, v)]
            case ast.List(elts) | ast.Tuple(elts):
                return [(x.elts[0].value, x.elts[1]) for x in elts if isinstance(x, ast.Tuple) and len(x.elts) == 2
                        and isinstance(x.elts[0], ast.Constant) and isinstance(x.elts[0].value, str)]
        return []

    def _positional(self, n: ast.AST) -> ast.expr | None:
        """The account that stands before its password (`HTTPBasicAuth(u, p)`, `c.login(u, p)`, `auth=(u, p)`, `s.auth = (u, p)`)."""
        match n:
            case ast.Call(_, [name, _, *_]) if _AUTH.fullmatch(_called(n)) and _called(n) not in self.functions:
                return name
            case ast.keyword("auth", ast.Tuple([name, _])) | ast.Assign([ast.Attribute(_, "auth")], ast.Tuple([name, _])):
                return name
        return None

    def _value(self, at: int, e: ast.expr) -> Word:
        names = set[str]()
        values = self._values(at, e, names, 0)
        return Word(values, often=self._often(at, names, len(values or ())))

    def _held(self, at: int, name: str) -> Word:
        return self._value(at, ast.Name(name, ast.Load()))

    def _values(self, at: int, e: ast.expr, names: set[str], depth: int) -> tuple[str, ...] | None:
        """The texts that `e` may be on line `at`, None where the source does not tell: a literal's, those of a name set once, those
        a loop goes through, those that the calls of a function give its argument. `names` gathers the names read."""
        match e:
            case ast.Constant(str(text)):
                return (text,)
            case ast.Call(ast.Attribute(inner, "encode" | "strip"), _):
                return self._values(at, inner, names, depth)
            case ast.Name(name) if depth < 4:
                names.add(name)
                bound = [(items, place) for first, end, target, items in self.turns if first <= at < end
                         for place, t in enumerate(getattr(target, "elts", [target])) if isinstance(t, ast.Name) and t.id == name]
                if bound:
                    return self._items(at, *bound[-1], names, depth)
                return self._values(at, self.once[name], names, depth + 1) if name in self.once else self._arguments(at, name, names, depth)
        return None

    def _items(self, at: int, items: ast.expr, place: int, names: set[str], depth: int) -> tuple[str, ...] | None:
        """The values that a loop over `items` gives the name at `place` of its targets."""
        items = self.lists.get(items.id, items) if isinstance(items, ast.Name) else items
        if not isinstance(items, ast.List | ast.Tuple | ast.Set) or not items.elts:
            return None
        return _all(self._values(at, x.elts[place] if isinstance(x, ast.Tuple) and place < len(x.elts) else x, names, depth + 1) for x in items.elts)

    def _arguments(self, at: int, name: str, names: set[str], depth: int) -> tuple[str, ...] | None:
        """The values that the calls of the function around line `at` give its argument `name`."""
        of = max((f for f in self.functions.values() if f.lineno - 1 <= at < (f.end_lineno or 0)), key=lambda f: f.lineno, default=None)
        if of is None or name not in (args := [x.arg for x in of.args.args if x.arg not in ("self", "cls")]):
            return None
        given = [(n.lineno - 1, (dict(zip(args, n.args)) | {k.arg: k.value for k in n.keywords if k.arg}).get(name))
                 for n in self.calls.get(of.name, ())]
        return _all(None if e is None else self._values(line, e, names, depth + 1) for line, e in given)


def _all(each: Iterable[tuple[str, ...] | None]) -> tuple[str, ...] | None:
    """The values of `each`, once each; None for none, and where one is not told."""
    out = dict[str, None]()
    for values in each:
        if values is None:
            return None
        out |= dict.fromkeys(values)
    return tuple(out) or None


def _called(n: ast.AST) -> str:
    """The last name of what `n` calls, "" where it is no call of a name."""
    return getattr(n.func, "attr", getattr(n.func, "id", "")) if isinstance(n, ast.Call) else ""


def _flat(e: ast.AST) -> str | None:
    """The text that string expression `e` makes, or the command line that a list spells, what it does not spell as `{name}`; None
    for any other."""
    hole = lambda x: f"{{{getattr(x, 'id', '')}}}"
    match e:
        case ast.Constant(str(text)):
            return text
        case ast.JoinedStr(parts):
            return "".join(hole(p.value) if isinstance(p, ast.FormattedValue) else _flat(p) or "" for p in parts)
        case ast.BinOp(left, ast.Add(), right) if (texts := (_flat(left), _flat(right))) != (None, None):
            return "".join(hole(x) if t is None else t for t, x in zip(texts, (left, right), strict=True))
        case (ast.List([ast.Constant(str()), _, *_] as words) | ast.Tuple([ast.Constant(str()), _, *_] as words)):
            return " ".join(hole(w) if (t := _flat(w)) is None else shlex.quote(t) for w in words)
    return None


def _program(line: Line, to: tuple[str, ...]) -> list[Login]:
    """The logins of the program whose source is `line`."""
    try:
        with warnings.catch_warnings(action="ignore"):                    # of an escape that no string has
            of = _Python(line, to, ast.parse(line.text))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        of = _Program(line, to)
    return [*of.read()]


# --- a text of a call ----------------------------------------------------------------------------------------------
def _runs(text: CallText) -> tuple[int | None, bool]:
    """(how often the line that runs, reads or holds `text` does so; whether what reads it sends more requests than one)."""
    if text.within is not None:                         # a here-doc of a line
        of = _Commands(text.within[0], ())
        at = of.line.holder(0, max(0, text.within[1] - 2))[0]
        return (1 if at is None else _often(of.repeats, (0, at))), False
    if text.by is None:
        return 1, False
    of, name = _Commands(text.by, ()), posixpath.basename(text.path)
    runs = [i for i in of.runs if any(posixpath.basename(w) == name for w in i.words)]
    many = any(i.classed("uncounted") or any(a.slot is not None and a.slot.kind == "wordlist" for a in slots(i.invocation.name, i.args)) for i in runs)
    places = {(i.text, i.command.index) for i in runs}
    return combined(sum, [_often(of.repeats, x) for x in places]) if places else 1, many


def read(text: CallText) -> tuple[Login, ...]:
    """The logins of `text`, each as often as the call runs it."""
    line, contacts, found = text.line, text.named.contacts, list[Login]()
    if text.kind.mode == "code":
        found = _program(line, _reach(contacts))
    elif text.kind.mode == "shell":
        commands = _Commands(line, contacts)
        found += commands.read()
        for held in line.texts:
            if held.program and held.by is not None:
                found += [x.repeated(_often(commands.repeats, held.by))._replace(given=commands.holds(held.by))
                          for x in _program(line.of(held.text), commands.reached(held.by))]
    elif (sent := form([line.text])) is not None:       # a request or a configuration that a command reads
        found.append(Login(_reach(contacts) or (NOT_READ,), tuple(Word((name,), often=n) for name, n in sent[0].items()), (Word(None),), local=True))
    if not found:
        return ()
    often, many = _runs(text)
    return tuple(x.repeated(None if many else often) for x in found)
