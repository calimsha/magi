"""The noise guard: a burst of requests at one host, and a full collection of an AD domain, wait for a `noise` gate.
docs/architecture/worker-tools.md (The noise guard) tells why, and why scanners are not held here.

The guard estimates how many requests a text sends, and asks of what they carry only whether it is a password:
- A burst is `BURST_MIN` requests or more on one destination, `GUESS_MIN` where each may try another password (`_logins`,
  `_PASSWORD`), or a run of a tool of `CRACKERS`. Loops in one another multiply, loops after one another add up, and a
  count that the text does not state is unbounded. A list is counted wherever the text spells it.
- A `sleep` of `SPACING_S` or more spaces a loop's requests, or two loops. Nothing spaces those that run in parallel.
- The destination is that of the commands that repeat. One of several hosts passes; one not spelled is the row's host.

A decision stands on the burst's form (`gate_ask.burst_form`) at the row's host, and a form covers itself alone. The guard
draws no rate token: a command line costs one, however many requests its loop sends. It stops a model that skips the gate by
mistake, not one that hides the loop in another program."""
from __future__ import annotations

import contextlib
import functools
import itertools
import math
import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import TYPE_CHECKING, NamedTuple

from magi.exec.extract.assembly import Contact, Found
from magi.exec.extract.files import effects
from magi.exec.extract.resolve import slots, stdin_of
from magi.exec.extract.shell import VAR_REF, literal_text, may_spell, unquote
from magi.exec.extract.specs import rows
from magi.exec.extract.tables import BUILTINS, KEYWORDS, NETWORK
from magi.exec.extract.trace import Env, binds, varies, word_values
from magi.exec.extract.walk import Command, Invoked, Line, Token, only_mentions
from magi.exec.scope import explicit
from magi.redaction import looks_like_secret
from magi.state import access as AC
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state.fold.gates import opens
from magi.state.refusal import GateDecided
from magi.state.tracks import hostkey

from .guard import Ask
from .rounds import INLINE, LOOP, SOURCE, Block, blocks, combined, stated

if TYPE_CHECKING:
    from magi.state import EventStore
    from magi.state.models import GateFact

    from .calltext import CallText

# Tools whose whole job is repeated guesses: a run is a burst whatever its list holds.
CRACKERS = frozenset(n for r in rows() if "burst" in r.classes for n in r.names)
# `GUESS_MIN` is low since an account locks at a few tries, and none is counted where no limit on logins holds (`loginguard`).
BURST_MIN, GUESS_MIN, SPACING_S = 100, 10, 1.0
WAYS = 1000                                # `WAYS`: the most ways to one command that are followed
SHOWN = 5                                  # the lines of refused logins that `seen` gives; the rest is counted
type At = tuple[int, int | None]           # a command: which text of the line holds it, and which of that text it is
COLLECTION = "full-collection"             # the tool that a full collection's form names, whichever collector runs
ASKS_ALL = "contacts every computer of the domain, in scope or not, for its sessions and local groups"
_COLLECTORS = re.compile("|".join(sorted(re.escape(n) for r in rows() if r.under("sweep") for n in r.names)),
                         re.IGNORECASE)


@dataclass(frozen=True)
class Volume:
    """What a text repeats on one destination."""
    count: int | None              # the requests; None: the text does not state how many
    kind: str                      # of repeat, as a refusal words it
    bodies: tuple[str, ...]        # the statements that repeat, off which the endpoint is read
    on: str | None                 # the destination, "" one the text does not spell; None: several, or none
    tool: str | None = None        # the tool its form names, if any
    guess: bool = False            # whether each request tries a password

    @property
    def bursts(self) -> bool:
        return self.count is None or self.count >= (GUESS_MIN if self.guess else BURST_MIN)


# --- what repeats --------------------------------------------------------------------------------------------------
# A text that spells none of these, as written or under its quotes (`may_spell`: `hy""dra`), repeats no request.
_CUE = re.compile(r"\b(?:for|while|until|foreach|gather|Executor|Pool|Thread|Promise|Parallel|times|" + "|".join(sorted(
    n for r in rows() if r.under("burst") for n in r.names)) + r")\b|range\(|\.\.", re.IGNORECASE)
_FANOUT = re.compile(r"ThreadPool|ProcessPool|Executor\(|asyncio\.(?:gather|TaskGroup)|Promise\.all|"
                     r"threading\.Thread|multiprocessing|\bPool\(|Parallel\(|\bgo\s+func\b|Task\.Run|"
                     r"ForEach-Object\s+-Parallel", re.IGNORECASE)

_QUOTED = re.compile(r"\$'(?:\\.|[^'\\])*'|'[^']*'|\$?\"(?:\\.|[^\"\\])*\"", re.DOTALL)
_EACH = re.compile(r"\$(?:@|\{!?\w*(?:@|\[@\]))")                 # `"$@"`, `"${a[@]}"`: as many words as it holds
_WHOLE = re.compile(r"\"?\$(?:\{(\w+)(?:\[[@*]\])?\}|(\w+))\"?")     # a word that is one variable, or all an array holds


def _one_word(word: str) -> bool:
    """Whether bash makes one word of `word`, a word of a loop's list: one that stands for its own text, or one with no
    expansion, brace or glob but a `?` outside its quotes and no list inside them (`_EACH`)."""
    return literal_text(word) or literal_text(_QUOTED.sub("", word).replace("?", "_")) and _EACH.search(word) is None


def _given(line: Line) -> dict[str, tuple[str, ...]]:
    """The words, as written, of each variable that the shell text of `line` sets once: an array's, or the one of a text. None
    where the text changes what parts them (`IFS`)."""
    made = dict[str, list[tuple[str, ...]]]()
    for e in effects(line):
        for name in e.names:
            made.setdefault(name, []).append((e.words or ()) if e.op in ("array", "assign") else ())
    return {} if "IFS" in made else {name: words for name, (words, *more) in made.items() if words and not more}


def _traced(text: str, env: Callable[[], Env]) -> str:
    """Shell text `text` with the value of each variable the line gives one, a word's double quotes left out (`seq 1 "$N"`)."""
    held = lambda m: vals[0] if (vals := word_values(m.group(), env())) is not None and len(vals) == 1 else m.group()
    return re.sub(r'"([^"\s]+)"', r"\1", VAR_REF.sub(held, text))


_SLEEP = re.compile(r"\bsleep\b[ \t]*\(?[ \t]*(?:-(?:s(?:econds)?|(m)(?:illiseconds)?)[ \t]+)?(\d+(?:\.\d+)?)?",
                    re.IGNORECASE)


def _spaced(body: str) -> bool:
    """Whether `body` sleeps `SPACING_S` or more between its requests. A sleep whose length the text does not state counts:
    it is the model's own pacing."""
    return any(m[2] is None or float(m[2]) / (1000 if m[1] else 1) >= SPACING_S for m in _SLEEP.finditer(body))


# --- what makes a request ------------------------------------------------------------------------------------------
_VERB = re.compile(r"[\"'](?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)[\"']")
_DIRECT = re.compile(r"\burlopen\s*\(|(?<![\w.])fetch\s*\(|Invoke-(?:WebRequest|RestMethod)|\b(?:iwr|irm)\b|= *& *curl\b|"
                     r"\b(?:curl_exec|http_get|getUrl)\s*\(", re.IGNORECASE)
_SPAWN = re.compile(r"(?:subprocess|os\.system|os\.popen|Popen|child_process|\bexec|spawn|\bsystem|shell_exec)\b[^\n]*"
                    r"\b(?:curl|wget)\b")
_METHOD = re.compile(r"\.(?:get|post|put|patch|delete|head|options|request|send)\s*\(")
_LIB = re.compile(r"\b(?:requests|httpx|aiohttp|urllib3?|http\.client|httplib|axios|got|superagent|undici|reqwest|"
                  r"net/http|Net::HTTP|LWP|HttpClient|WebClient|XMLHttpRequest)\b")

# A password's field in a request or a call, an option or a `/p:` switch that holds one, a login in a URL or a target, and the
# calls that log in. A one-time code is none.
_PASSWORD = re.compile(r"(?:(?:password|passwd|passphrase)[\w-]*|(?:(?<![a-z])|(?<=ssh))(?:pass|pwd|pw)\d*)[\\\"'\]]*\s*(?:=(?!=)|:|>)"
                       r"|(?<!\S)--?pass(?:word|wd)?\s+[^\s-]|(?<![^\s\"'])/p:"
                       r"|[\w}]:[^\s/@\"']+@|\bauth\s*=\s*\(|BasicAuth\b|\bAuthorization\W+\w?\W?Basic\b|\.login\s*\(", re.IGNORECASE)


def _login(i: Invoked) -> list[Token]:
    """The words of the login, user and password, that the row of `i` names; none without a password (`-u user`)."""
    held = [(a.words, a.value, a.slot.part) for a in slots(i.invocation.name, i.args)
            if a.value and a.slot is not None and a.slot.kind == "credential"]
    given = i.command.words[len(i.command.words) - len(i.words) + i.invocation.word + 1:]
    return [given[n] for words, *_ in held for n in words] if any(part != "user" or any(
        re.search(r"[:%].", v) for v in (value, *(word_values(value, i.env()) or ()))) for _, value, part in held) else []


def _logins(line: Line, runs: list[Invoked]) -> tuple[set[At], dict[int, str]]:
    """The commands whose login may change from one round to the next: by a variable that a loop or a function binds, an
    argument, a substitution or a runner's item; and the texts a shell reads, the words of every other login left blank."""
    tries, texts = set[At](), {k: held.read.text for k, held in enumerate(line.texts) if held.read is not None}
    names = {n for k in texts for start, end in line.part(k).repeated() for n, _ in binds(texts[k][start:end])}
    item = re.compile("|".join((r"(?<!\$)\{[^{}]*\}", *(re.escape(a.value) for i in runs if i.classed("fan-out") for a in slots(
        i.invocation.name, i.args) if a.value and a.slot is not None and a.slot.keyword))))
    for i, words in ((i, _login(i)) for i in runs):
        # the shell that hands a line on fills in what the line has in single quotes
        if any(varies(w.text, names) and (i.text or not literal_text(w.text)) for w in words) or (
                any(item.search(w.text) for w in words) and line.per_item(i.text, i.command)):
            tries.add((i.text, i.command.index))
            continue
        for k, (start, end) in (place for w in words for place in line.places(i.text, w.span)):
            texts[k] = f"{texts[k][:start]}{' ' * (end - start)}{texts[k][end:]}"
    return tries, texts


def _asks(c: Command) -> bool:
    """Whether `c`, a command that contacts a destination, makes the request itself. A printer (`echo http://h/$i >> urls`)
    and bash's own words (`H=10.0.0.1`, `[`) do not."""
    return bool(c.name) and c.name not in BUILTINS and c.name not in KEYWORDS and not only_mentions(c)


def _sends(body: str, text: str) -> bool:
    """Whether `body`, part of `text`, holds an HTTP client call or verb literal, or a spawned curl."""
    return any(p.search(body) for p in (_VERB, _DIRECT, _SPAWN)) or bool(_METHOD.search(body) and _LIB.search(text))


# --- what repeats it -----------------------------------------------------------------------------------------------
# A line that hands each item of a list to a call, several at once (`ex.map(get, range(30))`), and one that states a repeat.
_SPREAD = re.compile(r"\.\w*map\w*\(")
_REPEATS = re.compile(r"\b(?:for|while|until|foreach|times|seq)\b|range\(|\.\.|\.\w*map\w*\(", re.IGNORECASE)


# --- the most on one destination -----------------------------------------------------------------------------------
def _holders(line: Line, at: At) -> list[At]:
    """Command `at` of `line`, then each that holds it, inside out."""
    return [at] if at[0] == SOURCE or (by := line.texts[at[0]].by) is None else [at, *_holders(line, by)]


def _repeats(line: Line, runs: list[Invoked], texts: dict[int, str]) -> Iterator[Block]:
    """Each block of the texts of `line` a shell reads, one that stands in another after it, its body as `texts` has it."""
    env = lambda k, c: functools.partial(line.trace(line.before, k).at, c.span[0])
    given = functools.cache(lambda: _given(line))

    def words(word: str, seen: Callable[[], Env]) -> int | None:
        """How many words bash makes of `word`, one of a loop's list; None where the text does not tell. Outside quotes it parts
        what a variable holds at the blanks."""
        if _one_word(word):
            return 1
        held = given().get(m[1] or m[2], ()) if (m := _WHOLE.fullmatch(word)) is not None else ()
        if held and word[0] == '"' and all(map(_one_word, held)):
            return len(held)
        if held and word[0] != '"' and all(literal_text(w) and not re.search(r"[*\[]", unquote(w)) for w in held):
            return sum(len(unquote(w).split()) for w in held)
        return stated(_traced(word, seen))

    for k, part in ((k, held.read) for k, held in enumerate(line.texts) if held.read is not None):
        for name, n, body in (b for b in part.bodies() if b[2]):
            c, (start, end) = part.commands[n], (part.commands[body[0]].span[0], part.commands[body[-1]].span[1])
            header, seen = part.text[c.span[0]:start], env(k, c)
            items = c.words[c.word + 3:] if c.argv[c.word + 2:c.word + 3] == ("in",) else ()
            counts = [words(w.text, seen) for w in items] or [stated(_traced(header, seen))]
            yield Block(name, header, texts[k][start:end], body, n, 1 if name else combined(sum, counts), k)
    at_once = {(i.text, i.command.index) for i in runs if i.classed("burst")}      # `xargs -P`, `parallel`, `curl -Z`
    for i in (i for i in runs if i.invocation.name in NETWORK | CRACKERS):
        tool, (k, c) = i.invocation.name, line.per_item(i.text, i.command) or (i.text, i.command)
        if tool in CRACKERS:
            k, c, count, kind = i.text, i.command, None, f"brute-force tool ({tool})"
        elif (k, c.index) in at_once:
            whole, (start, end), tool, kind = line.part(k).text, c.span, None, "parallel fan-out"
            fed = re.split(r";|\bdo\b", whole[:start])[-1] + _QUOTED.sub("", whole[start:end])      # its pipeline, not the line it runs
            count = stated(_traced(fed, env(k, c))) if c.through else sum("://" in w for w in i.args) or None
        else:
            continue
        yield Block("", "", " ".join(c.argv), range(c.index, c.index + 1), c.index, count, k, kind, tool)


class Repeats:
    """What `line` repeats, and how its text comes to a command. `runs`: its invocations; `texts`: its texts that a shell reads, as
    a loop's body shows them."""

    def __init__(self, line: Line, runs: list[Invoked], texts: dict[int, str]) -> None:
        text, lines = line.text, line.text.split("\n")
        self.line, self.parallel = line, _FANOUT.search(text) is not None
        programs = {at: held.text for held in line.texts if held.program and (at := text.find(held.text)) >= 0}
        every = [*_repeats(line, runs, texts), *blocks(text, programs.items()), *(Block("", ln, ln, range(n, n + 1), n, stated(ln)) for n, ln in enumerate(lines)
                                                         if self.parallel and _SPREAD.search(ln) and not INLINE.search(ln))]
        self.functions, self.loops = [b for b in every if b.name], [b for b in every if not b.name]
        self.commands: dict[At, Command] = {(k, c.index): c for k in texts for c in line.part(k).commands if c.joiner != "("}    # no function's head
        self.said: dict[At, str] = {at: texts[at[0]][slice(*c.span)] for at, c in self.commands.items()} | {
            (SOURCE, n): ln for n, ln in enumerate(lines)}

    @functools.cached_property
    def calls(self) -> dict[str, list[At]]:
        """The commands and the lines of the source that call each function."""
        by, names = defaultdict[tuple[bool, str], list[At]](list), {f.name for f in self.functions}
        for at, ln in self.said.items():
            for name in names.intersection(re.findall(r"\w+", ln) if at[0] == SOURCE else (self.commands[at].name,)):
                by[at[0] == SOURCE, name].append(at)
        return {f.name: [at for at in by[f.text == SOURCE, f.name] if at != (SOURCE, f.opens)] for f in self.functions}

    def ways(self, at: At, loops: Sequence[Block], seen: tuple[str, ...] = ()) -> Iterator[tuple[tuple[At, ...], tuple[At, ...], list[Block]]]:
        """For each way the text comes to command `at`: the commands that lead to it, those that hold it and the calls of the
        function it stands in, then itself; those that lead to the innermost loop around it; those of `loops`, outermost first."""
        of = min((f for f in self.functions if f.text == at[0] and at[1] in f.inside), key=lambda f: len(f.inside), default=None)
        here = [r for r in loops if r.text == at[0] and at[1] in r.inside and (of is None or r.opens in of.inside)]
        outer = _holders(self.line, at)[1:2] if of is None else self.calls[of.name] if of.name not in seen else []
        led = itertools.chain.from_iterable(self.ways(a, loops, (*seen, of.name if of else "")) for a in outer) if outer else [((), (), [])]
        for way, stands, rs in led:
            yield (*way, at), (*(way if at[0] != SOURCE else ()), (at[0], here[-1].opens)) if here else stands, [*rs, *here]


def _most(vs: Iterable[Volume]) -> Volume | None:
    """The largest of `vs`, one that is a burst first."""
    return max(vs, key=lambda v: (v.bursts, v.count is None, v.count or 0), default=None)


def _one(contacts: Iterable[Contact]) -> str | None:
    """The one destination of `contacts`, as `Volume.on` holds it."""
    hosts = {h for c in contacts for h in explicit(*c.taken)}
    return hosts.pop() if len(hosts) == 1 else "" if not hosts and any(c.unread for c in contacts) else None


def volume(line: Line, named: Callable[[], Found]) -> Volume | None:
    """The most requests that `line` repeats on one destination with nothing that spaces them, a burst first; None when it
    repeats none. `named` is asked only where the text spells a repeat."""
    if not may_spell(_CUE, line.spelled(text := line.text)):
        return None
    runs, contacts, lines = list(line.invocations()), named().contacts, text.split("\n")
    tries, texts = _logins(line, runs)
    every = Repeats(line, runs, texts)
    functions, commands, said, calls, parallel = every.functions, every.commands, every.said, every.calls, every.parallel
    # in a program's source, one that does send in its body: a line may hold a comprehension beside a request
    loops = [b for b in every.loops if b.text != SOURCE or _sends(b.body, text)
             or any(re.search(rf"\b{f.name}\b", b.body) for f in functions if f.text == SOURCE)]
    reach = {(c.text, c.command): _one([c]) for c in contacts if c.unread or explicit(c.ips, c.hosts)}
    # a request contacts a destination (or its loopback: `ssh h 'curl localhost'`), reads its targets on stdin or is a client's call
    asked = {at for c in contacts if (at := (c.text, c.command)) in commands and _asks(commands[at])
             and not reach.keys().isdisjoint(_holders(line, at))}
    asked |= {(i.text, i.command.index) for i in runs if i.invocation.name in NETWORK and stdin_of(i.invocation.name, i.args) == "list"}
    sending = {h for at in asked for h in _holders(line, at)}
    asked |= ({at for at, ln in said.items() if _sends(ln, text)} | {(r.text, r.opens) for r in loops if r.kind != LOOP}) - sending
    came = lambda at: itertools.islice(every.ways(at, loops), WAYS)
    # a shell's text sleeps by a command, a program's where the pattern stands
    sleeps = [at for at, c in commands.items() if _SLEEP.fullmatch(c.name) and _spaced(" ".join(c.argv[c.word:]))]
    sleeps += [part.by for part in line.texts if part.read is None and part.by is not None and _spaced(part.text)]
    pauses = [way for at in sleeps for way, *_ in came(at)] + [(at,) for at, ln in said.items() if at[0] == SOURCE and _spaced(ln)]
    rests = {at for way in pauses for at in way}
    paced = lambda r: r.kind == LOOP and not parallel and any((r.text, n) in rests for n in r.inside)
    logins = {rs[-1] for at in tries for *_, rs in came(at) if rs}
    owner = dict[At, Block](((r.text, n), r) for r in loops for n in r.inside if (r.text, n) in said)
    quiet = said.keys() - sending - asked
    # by the destination, a loop's own where it is not spelled, and the pauses before it
    whole, found = _one(contacts), dict[tuple[object, int], dict[tuple[At, ...], Volume]]()
    for at in sorted(asked):
        on = next((reach[h] for h in _holders(line, at) if h in reach), whole)
        for _, stands, rs in came(at):
            if on is None or not rs or paced(r := rs[-1]):
                continue
            # a password is in its own commands, in a function they call or in what the loops around it set
            told = [said[a] for a, o in owner.items() if o is r or o in rs and a in quiet]
            told += [f.body for f in functions if any(owner.get(a) is r for a in calls[f.name])]
            guess = r.tool is None and (r in logins or any(map(_PASSWORD.search, told)))
            v = Volume(combined(math.prod, [1 if paced(o) else o.rounds for o in rs]), r.kind, (r.body,), on, r.tool, guess)
            some = found.setdefault((on or stands, 0 if parallel else sum(way < stands for way in pauses)), {})
            some[stands] = _most((some.get(stands, v), v)) or v
    sums = [replace(top, count=combined(sum, [v.count for v in some]), guess=all(v.guess for v in some),
                    bodies=top.bodies if top.bursts else tuple(b for v in some for b in v.bodies))
            for vs in found.values() for some in ([v for v in vs.values() if v.guess], [*vs.values()]) if (top := _most(some)) is not None]
    if parallel and asked and (n := stated("\n".join(filter(_REPEATS.search, lines)))):    # apart from the call it is for
        sums.append(Volume(n, "parallel fan-out", (text,), whole, guess=not sums and _PASSWORD.search(text) is not None))
    return _most(v for v in sums if v.on is not None)


# --- where ---------------------------------------------------------------------------------------------------------
_URL_PATH = re.compile(r"https?://[^/\s\"'`]+(/[^\s\"'`?#<>);|&]*)")
_QUOTED_PATH = re.compile(r"[\"'](/[\w.~%$-][^\s\"'?#]*)[\"']")


def endpoint(body: str) -> tuple[str | None, str]:
    """The literal path that the repeated statements request, None where they name none or a variable one (`/items/$i`),
    and what a gate shows of it: a variable path up to its variable (`/items/…`)."""
    m = _URL_PATH.search(body) or _QUOTED_PATH.search(body)
    if not m:
        return None, ""
    path = m.group(m.lastindex or 1)
    if cut := re.search(r"[$%{*]", path):
        return None, path[:cut.start()].rsplit("/", 1)[0] + "/…"
    literal = path.rstrip("/") or None
    return literal, literal or ""


def collection(line: Line) -> Volume | None:
    """The full AD collection `line` runs (class `sweep`), or None."""
    if not may_spell(_COLLECTORS, line.spelled(line.text)):
        return None
    name = next((i.invocation.name for i in line.invocations() if i.classed("sweep")), None)
    return None if name is None else Volume(None, f"full AD collection ({name})", (), "", COLLECTION)


class Reading(NamedTuple):
    """What the guard decides a burst by; `ask` and `word` are read at one head."""
    volume: Volume
    on: str                        # its destination and endpoint
    reach: str                     # what a decision of its form covers, in words
    ask: Ask
    word: GA.Word | None           # what stands of its form on the host


@dataclass(frozen=True)
class Ruling:
    """The refusal, '' where the text passes, and the `noise` gate whose answer the refused call waits for."""
    refusal: str = ""
    ask: Ask | None = None

    @property
    def refused(self) -> bool:
        return bool(self.refusal)

    @property
    def asks(self) -> tuple[Ask, ...]:
        return () if self.ask is None else (self.ask,)


def seen(store: EventStore, target: str) -> dict[str, GateFact]:
    """The fact of a `noise` gate that lists the refused logins seen in the realms of `target`, a row or a destination;
    nothing where no policy is known. A line that reads as a secret is withheld: the store would refuse the whole gate."""
    with store.pinned():
        lines = AC.lockout_lines(AC.lockouts(store.state, store.map, target, datetime.now(UTC)), SHOWN)
    shown = [x if looks_like_secret(x) is None else "a line withheld: it reads as a secret" for x in lines]
    return {GA.LOCKOUT_SEEN: [*shown, AC.SEEN_NOTE]} if shown else {}


def read(ctx, text: CallText) -> Reading | None:
    """What the guard decides `text` by; None when it holds no full collection and no burst on one destination."""
    v = collection(text.line) or volume(text.line, lambda: text.named)
    if v is None or not v.bursts or not (
            where := v.on or hostkey(ctx.scope_item or (ctx.worker_id if v.tool == COLLECTION else ""))):
        return None
    host, ends = hostkey(ctx.scope_item or where), {*map(endpoint, v.bodies)}
    ep, shown = (None, "") if v.tool or len(ends) != 1 else ends.pop()
    form = GA.burst_form(ep, v.tool)
    on = f"{where}{shown}"
    reach = f"{GA.burst_reach(host, form)} ({form})"
    what = (f"{v.kind} from {on}: it {ASKS_ALL}" if v.tool == COLLECTION else
            f"loud request burst: {v.kind} on {on} — gate the request count and rate before it runs")
    ev = GA.gate("noise", ctx.scope_item or ctx.worker_id, f"{what}; approve it for good: {reach}", burst=[form])
    with ctx.store.pinned():
        found = GA.opened(ctx.store.state, ev, anywhere=True, status="pending")
        word = GA.stands(ctx.store.projected(GT.HISTORY), GA.BURST, form, ctx.scope_item or where)
        if word is None and found is None:
            ev["facts"] |= seen(ctx.store, where)
        return Reading(v, on, reach, Ask(ev, found), word)


def decided(ctx, got: Reading | None) -> Ruling:
    """Refuse a burst unless an approval of its form stands on the host. A form that stands denied asks for no gate."""
    if got is None:
        return Ruling()
    if why := ctx.refused(got.ask.event):
        return Ruling(why)
    if got.word is not None and got.word.status == "approved":
        return Ruling()
    v, on = got.volume, got.on
    if got.word is not None:
        return Ruling(f"refused: {got.word.by} denied {got.reach} — a hard block, no gate opens again. Do not reshape it "
                      "(spread, slow, split or rewrite the requests); carry on with other work and say so in your "
                      "hand-back.")
    if v.tool == COLLECTION:
        return Ruling(f"refused: a {v.kind} {ASKS_ALL}. The collection method DCOnly reads the domain controller alone "
                      "and needs no gate: run that first. " + (
                          f"A noise gate is open for the full one, asking for {got.reach} (rules/core.md §2)."
                          if opens(ctx.role, "noise") else f"A {ctx.role} session holds no gate: hand the full one back."),
                      got.ask if opens(ctx.role, "noise") else None)
    least = f"{GUESS_MIN}+ unspaced that each try a password" if v.guess else f"{BURST_MIN}+ unspaced"
    many = f"{v.count}" if v.count is not None else "an unbounded number of"
    said = f"refused: a {v.kind} sends {many} requests to {on} ({least} is a loud burst)"
    if not opens(ctx.role, "noise"):
        return Ruling(f"{said} and a {ctx.role} session holds no gate — do not run it: hand back that exact step (the "
                      "command and why) and stop. Do not reshape it to get past this check.")
    return Ruling(f"{said} — a noise gate is open for it, asking for {got.reach} (rules/core.md §2). Do not reshape it to "
                  "get past this check (best effort: a hidden or renamed loop is still the operator's call).", got.ask)


def record(ctx, ruling: Ruling) -> str:
    """Ask for the ruling's gate unless the read found it pending; the refusal. A gate decided since the read takes no
    opening: the session learns the decision from the call's wait for the answer, or from its next call."""
    if ruling.ask is not None:
        ctx.live()
        if not ruling.ask.asked:
            with contextlib.suppress(GateDecided):
                ctx.store.apply(ruling.ask.event, actor=ctx.actor, stamp=ctx.stamp)
    return ruling.refusal
