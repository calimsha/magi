"""Groups of runs side by side, read from their ledgers alone (`magi eval report`): what each run came to, and
whether two groups lie apart. `docs/architecture/tooling.md` tells the rule and which runs count (Comparing groups
of runs).

Each figure of a run is a least and a most (`Figure`), better when lower: one number, but for a goal the run
did not reach. That one costs more than any price when the run had nothing left to try, and more than the run
spent when a ceiling cut it. The verdict is on the one measure named before the figures are read; the others
are printed with none. What ran a run is read from its `run.start`; a ledger without one says so and is not
guessed at."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import cached_property
from math import comb, inf
from typing import TYPE_CHECKING, Any, Literal

from . import account as ACC
from . import gates as GT
from . import goals as GL
from . import invariants as INV
from .gate_table import COST_CEILING, STANDSTILL
from .kinds import OPERATOR
from .metrics import answered_messages, counts, fmt_secs
from .runs import tool_results

if TYPE_CHECKING:
    from .store import EventStore

LEAST = 3                                                   # the runs a side below which no two groups lie apart
START, END = "run.start", "run.end"
BROKEN = ("runner down", "content", "interrupted")          # the ends of a run that broke (`models.RunEndWhy`)
# the operator's records that direct nothing: his answers to what a run asked, with the requests that carry them and the
# goals they declare met, and his notes
ANSWERS = frozenset({"request", "gate.open", "gate.decide", "gate.close", "goal.confirm", "goal.met", "journal"})
OWN = ("code", "content/", "role ", "binding ", "harness ")    # what the operator changes between runs, by its names' openings

Figure = tuple[float, float]
Reading = Literal["BETTER", "WORSE", "inside the noise"]
NOISE: Reading = "inside the noise"


def _words(text: str) -> list[str]:
    return re.findall(r"\w+", text.casefold())


@dataclass(frozen=True)
class Sample:
    """One run as the comparison reads it: the `name` it is shown by, its ledger and, per binding, the models that
    served it."""
    name: str
    run: INV.Run
    served: Mapping[str, Sequence[str]]

    @cached_property
    def marks(self) -> list[dict[str, Any]]:
        """Its milestones (`account.milestones`)."""
        return ACC.milestones(self.run)["marks"]

    @cached_property
    def goals(self) -> dict[str, str]:
        """The sentence of each result goal in force that the run was given, by id: none that its planner stated from a record."""
        return {g["id"]: g["text"] for g in GL.in_force(self.run.st) if g["kind"] == "result" and not GL.record(g)}

    @cached_property
    def starts(self) -> list[dict[str, Any]]:
        """Its recorded starts, oldest first; none when a run of it ended that recorded no start."""
        found = INV.of_kind(self.run, START)
        ends = INV.of_kind(self.run, END)
        return [] if ends and (not found or ends[0]["seq"] < found[0]["seq"]) else found

    @cached_property
    def _asks(self) -> set[str]:
        return {g["ask"] for g in GT.pending(self.run.st) if g["handler"] == INV.COORDINATOR and g.get("ask")}

    @cached_property
    def capped(self) -> bool:
        """Whether a ceiling ended it: its spend's, or the sessions it was allowed."""
        return COST_CEILING in self._asks or any(e["why"] == "spawns spent" for e in INV.of_kind(self.run, END)[-1:])

    def _steered(self, last: int) -> dict[str, int]:
        """What the operator did, by kind, between its start and position `last` of its end, that directed it: his
        records but ANSWERS and the messages a turn of the planner took for a question."""
        began = next((e["seq"] for e in (*self.starts, *INV.of_kind(self.run, INV.SPAWN))), last)
        kinds = answered_messages(self.run.events)
        return counts(e["kind"] for e in self.run.events if began < e["seq"] < last and e.get("actor") == OPERATOR
                      and e["kind"] not in ANSWERS and kinds.get(e["seq"]) != "question")

    @cached_property
    def left_out(self) -> str | None:
        """Why it says nothing about what ran it; None for a run that counts."""
        last = INV.ended(self.run)
        if last is None or any(e["seq"] > last for e in self.starts[-1:]):
            return "incomplete: its ledger records no end of the run"
        end = INV.of_kind(self.run, END)[-1]
        if end["why"] in BROKEN:
            return f"broken: it ended on `{end['why']}`"
        if end["cause"] == OPERATOR and not (end["why"] == "ask" and self._asks & {COST_CEILING, STANDSTILL}):
            return f"incomplete: it ended {end['status']} on `{end['why']}`"
        if did := self._steered(last):
            return "steered by the operator: " + ", ".join(f"{k} ({n})" for k, n in did.items())
        if moved := _moved([{k: v for k, v in _recorded(e).items() if k.startswith(OWN)} for e in self.starts]):
            return f"its runs were run by different things: {', '.join(moved)}"
        return None

    def upto(self, goal: str | None, field: str, whole: float) -> Figure | None:
        """The figure `field` of the milestone of `goal`, `whole` being the run's; None when it holds no such goal, or
        holds it met with no step that names it."""
        g = GL.find(self.run.st, goal) if goal is not None else None
        if g is None:
            return None
        if not GL.met(self.run.st, g):
            return (whole if self.capped else inf, inf)
        return _one(next((m[field] for m in self.marks if m["kind"] == "goal" and m["id"] == goal), None))

    def goal(self, words: list[str]) -> str | None:
        """The goal whose sentence is `words`, else the one that holds each of them. ValueError when more than one does."""
        if (whole := next((gid for gid, text in self.goals.items() if _words(text) == words), None)) is not None:
            return whole
        found = [gid for gid, text in self.goals.items() if set(words) <= set(_words(text))]
        if len(found) > 1:
            raise ValueError(f"{self.name}: `{' '.join(words)}` names {len(found)} goals: "
                             + "; ".join(f"{g} {self.goals[g]}" for g in found))
        return found[0] if found else None


def sample(store: EventStore, name: str) -> Sample:
    """The run `store`'s ledger holds, read at one head."""
    with store.pinned():
        return Sample(name, INV.recorded(store), store.runs.served_models())


# ---------------------------------------------------------------- the measures

@dataclass(frozen=True)
class Measure:
    """A figure of a run that is better when lower: what it is called, how it is written, how a run gives it (None: its
    ledger does not hold it) and the goal of the run it goes up to (None: it is of the whole run)."""
    label: str
    shown: Callable[[float], str]
    of: Callable[[Sample], Figure | None]
    goal: Callable[[Sample], str | None] = lambda s: None

    def same(self, other: Measure, samples: Iterable[Sample]) -> bool:
        """Whether this and `other` are one figure of each of `samples`."""
        return self.shown == other.shown and all((self.goal(s), self.of(s)) == (other.goal(s), other.of(s)) for s in samples)


def _usd(v: float) -> str:
    return f"${v:.2f}"


def _number(v: float) -> str:
    return f"{v:g}"


def _one(v: float | None) -> Figure | None:
    return None if v is None else (v, v)


def _refused(s: Sample) -> int | None:
    held = [r for x in s.run.sessions if (r := tool_results(x)) is not None]
    return sum(sum(r["refused"].values()) for r in held) if held else None


WHOLE: Mapping[str, Measure] = {
    "spend": Measure("spend, whole run", _usd, lambda s: _one(INV.spent(s.run))),
    "time": Measure("time, whole run", fmt_secs, lambda s: _one(ACC.live_s(s.run))),
    "sessions": Measure("sessions", _number, lambda s: _one(len(s.run.sessions))),
    "gates": Measure("gates the operator decided", _number,
                     lambda s: _one(sum(not d["by_policy"] for d in s.run.decisions))),
    "refused": Measure("refused tool calls", _number, lambda s: _one(_refused(s))),
}


def _to_goal(what: str, words: str) -> Measure:
    """The cost or the time (`what`) up to the goal `words` name."""
    def goal(s: Sample) -> str | None:
        return s.goal(_words(words))
    label = f"{what} up to the goal `{words}`"
    if what == "cost":
        return Measure(label, _usd, lambda s: s.upto(goal(s), "spent_usd", INV.spent(s.run)), goal)
    return Measure(label, fmt_secs, lambda s: s.upto(goal(s), "since_start_s", ACC.live_s(s.run)), goal)


def measure(text: str) -> Measure:
    """The measure `text` names: one of WHOLE, or `cost:` or `time:` with words of a goal's sentence. ValueError for any
    other."""
    what, _, words = (x.strip() for x in text.partition(":"))
    if words and what in ("cost", "time"):
        return _to_goal(what, words)
    if not words and what in WHOLE:
        return WHOLE[what]
    raise ValueError(f"{text!r} is no measure: cost:<words of a goal>, time:<words of a goal>, {', '.join(WHOLE)}")


def _to_each_goal(samples: Sequence[Sample]) -> list[Measure]:
    """The cost and the time up to each goal that every run of `samples` words alike."""
    texts = [{" ".join(_words(t)): t for t in s.goals.values()} for s in samples]
    return [_to_goal(what, t) for key, t in (texts[0] if texts else {}).items() if all(key in x for x in texts)
            for what in ("cost", "time")]


# ---------------------------------------------------------------- the rule

def chance(n: int, m: int) -> int:
    """Two groups of `n` and `m` runs of one thing lie wholly apart, either way, one time in this many."""
    return comb(n + m, n) // 2


def reading(before: Sequence[Figure], after: Sequence[Figure]) -> Reading:
    """What `after` is to `before`, lower being better: apart only when every run of one lies beyond every run
    of the other, with LEAST runs a side or more."""
    if min(len(before), len(after)) < LEAST:
        return NOISE
    if max(most for _, most in after) < min(least for least, _ in before):
        return "BETTER"
    if max(most for _, most in before) < min(least for least, _ in after):
        return "WORSE"
    return NOISE


# ---------------------------------------------------------------- what runs a run

Named = Mapping[str, tuple[Any, str]]        # by name, a value to compare and how it is shown


def _recorded(start: Mapping[str, Any]) -> Named:
    """What `run.start` records: each digest, with what a reader calls it."""
    names = start.get("names") or {}
    return {k: (d, f"{names[k]} [{d[7:15]}]" if k in names else d[7:15]) for k, d in start["digests"].items()}


def _held(s: Sample) -> Named:
    """What any ledger holds of what a run was asked; its goals and its targets are told apart, not shown."""
    e = s.run.st.get("engagement") or {}
    return {**{k: (e.get(f), str(e.get(f))) for k, f in (("kind of work", "work"), ("target owner", "owner"), ("mode", "mode"))},
            "goals": (sorted(" ".join(_words(t)) for t in s.goals.values()), ""),
            "targets": (sorted(x["value"] for x in s.run.st.get("scope") or () if x["section"] == "in"), "")}


def _moved(runs: Sequence[Named]) -> list[str]:
    """The names whose value is not one over `runs`."""
    return [k for k in dict.fromkeys(k for r in runs for k in r) if any(r.get(k, (None,))[0] != runs[0].get(k, (None,))[0]
                                                                       for r in runs)]


def _shown(runs: Sequence[Named], name: str) -> str:
    return ", ".join(sorted({r[name][1] if name in r else "not set" for r in runs}))


def _between(before: Sequence[Named], after: Sequence[Named]) -> list[str]:
    """The names whose values in one group are not those of the other, each with both when they are shown."""
    out = []
    for name in _moved([*before, *after]):
        a, b = ([r.get(name, (None,))[0] for r in g] for g in (before, after))
        if any(v not in b for v in a) or any(v not in a for v in b):
            told = f"{_shown(before, name)} -> {_shown(after, name)}"
            out.append(f"{name}: {told}" if told != " -> " else name)
    return out


def _setups(samples: Sequence[Sample]) -> list[Named]:
    """What ran each run of `samples` whose ledger records it, at each of its starts."""
    return [_recorded(e) for s in samples for e in s.starts]


def _served(samples: Sequence[Sample]) -> list[Named]:
    """The models that served the bindings of `samples`, a binding only where every run used it."""
    both = set.intersection(*(set(s.served) for s in samples)) if samples else set()
    return [{f"served {b}": (list(s.served[b]), ", ".join(s.served[b])) for b in sorted(both)} for s in samples]


# ---------------------------------------------------------------- the report

Group = tuple[str, Sequence[Sample]]


def _figures(m: Measure, samples: Iterable[Sample]) -> list[Figure | None]:
    return [m.of(s) for s in samples]


def _figure_text(m: Measure, f: Figure | None) -> str:
    if f is None:
        return "not recorded"
    least, most = f
    return m.shown(least) if most < inf else "not reached" if least == inf else f"not reached by {m.shown(least)}"


def _row(m: Measure, figures: Sequence[Figure | None]) -> str:
    """The figures of one group, lowest first."""
    return "  ".join(_figure_text(m, f) for f in sorted(figures, key=lambda f: f or (inf, inf))) or "none"


def _said(m: Measure, groups: Sequence[Group]) -> Reading:
    before, after = ([f for f in _figures(m, s) if f is not None] for _, s in groups)
    whole = all(m.of(x) is not None for _, s in groups for x in s)
    return reading(before, after) if whole else NOISE


def _verdict(m: Measure, groups: Sequence[Group]) -> list[str]:
    said, (n, k) = _said(m, groups), (len(s) for _, s in groups)
    luck = f" (by luck alone 1 time in {chance(n, k)})" if said != NOISE else \
        f" ({LEAST} runs a side are the least that can show a difference)" if min(n, k) < LEAST else ""
    width = max(len(name) for name, _ in groups)
    return [f"MEASURE {m.label}", *(f"  {name:{width}s}  {_row(m, _figures(m, s))}" for name, s in groups),
            f"  {said}{luck}"]


def _others(named: Measure | None, groups: Sequence[Group]) -> list[str]:
    """Every other measure, its figures by group and, for two groups, whether they lie apart."""
    every = [s for _, g in groups for s in g]
    rows = [m for m in (*_to_each_goal(every), *WHOLE.values()) if named is None or not m.same(named, every)]
    pair = len(groups) > 1
    out = ["OTHER MEASURES, no verdict" if pair else "MEASURES"]
    apart = 0
    for m in rows:
        said = _said(m, groups) if pair else NOISE
        apart += said != NOISE
        out.append(f"  {m.label}" + (f": {'apart' if said != NOISE else said}" if pair else ""))
        width = max(len(name) for name, _ in groups)
        out += [f"    {name:{width}s}  {_row(m, _figures(m, s))}" for name, s in groups]
    if apart:
        out.append(f"  {apart} of {len(rows)} lie apart; by luck alone 1 in {chance(*(len(s) for _, s in groups))} would")
    return out


def _differences(groups: Sequence[Group]) -> list[str]:
    """What differs between the groups, and what differs within one."""
    out = []
    readers = (lambda s: [_held(x) for x in s], _served, _setups)
    if len(groups) > 1:
        told = [x for read in readers if all(sides := [read(s) for _, s in groups]) for x in _between(*sides)]
        told += [f"what ran the {name} is not recorded, so what else differs is not known"
                 for name, s in groups if any(not x.starts for x in s)]
        out += ["WHAT DIFFERS BETWEEN THE GROUPS", *(f"  {x}" for x in told or ["nothing that is recorded"])]
    for name, s in groups:
        if within := [x for read in readers if (one := read(s)) for x in _moved(one)]:
            out.append(f"  within {name}, run by run: {', '.join(within)}")
    return out


def _what_ran(groups: Sequence[Group]) -> list[str]:
    """What ran each group's runs, those run by the same things on one line."""
    out = ["WHAT RAN THEM"]
    for name, samples in groups:
        by: dict[str, list[str]] = {}
        for s in samples:
            named = _recorded(s.starts[0]) if s.starts else {}
            by.setdefault("; ".join(f"{k} {v}" for k, (_, v) in named.items() if k.startswith(("code", "content/", "role ")))
                          or "not recorded", []).append(s.name)
        out += [f"  {name}, {', '.join(names)}: {ran}" for ran, names in by.items()]
    return out


def _run(s: Sample) -> list[str]:
    """One run: how it ended and its milestones, each with the cost and the time up to it."""
    end = INV.of_kind(s.run, END)[-1]
    clock = "since the run started" if s.starts else "since the ledger's first event: no start of the run is recorded"
    return [f"  {s.name}: {end['status']} ({end['why']}), {_usd(INV.spent(s.run))}, {fmt_secs(ACC.live_s(s.run))} {clock}",
            *(f"    {_usd(m['spent_usd'])}  {fmt_secs(m['since_start_s'])}  {m['kind']} {m['name']}" for m in s.marks)]


def render(groups: Sequence[Group], named: Measure | None = None) -> str:
    """The report on one group of runs, or on two with the measure `named` before their figures were read. ValueError when
    that measure names more than one goal of a run."""
    out: list[tuple[str, str]] = [(s.name, s.left_out) for _, g in groups for s in g if s.left_out]
    kept = [(name, [s for s in g if not s.left_out]) for name, g in groups]
    if named is not None:
        out += [(s.name, f"its ledger does not hold the {named.label}") for _, g in kept for s in g if named.of(s) is None]
        kept = [(name, [s for s in g if named.of(s) is not None]) for name, g in kept]
    parts = [*([_verdict(named, kept)] if named is not None else []),
             [f"LEFT OUT {len(out)}" if out else "LEFT OUT none", *(f"  {name}: {why}" for name, why in out)]]
    if any(g for _, g in kept):
        parts += [_differences(kept), _others(named, kept), _what_ran(kept),
                  ["MILESTONES (cost and time up to each)", *(line for _, g in kept for s in g for line in _run(s))]]
    return "\n\n".join("\n".join(p) for p in parts if p)
