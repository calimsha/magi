"""A command that waits for the operator and runs once when he allows it (`gate_table.ONCE`), as the delete guard and the act
guard put it to him: how a gate names a command and what brings it to its shell, and `Guard`'s three steps over the
questions of a text (`Question`).
- The step of a gate names each statement, its place and what decides that place, with a digest of each text it does not
  show in full, so that an approval covers one command at one place.
- An approval is read as a text is checked and used once the call's last check has passed. The other checks of the same line
  pass on it too (`WorkerContext.granted`), and no other line of the call does (`WorkerContext.held_uses`)."""
from __future__ import annotations

import functools
import hashlib
import re
from collections.abc import Callable, Collection, Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, NamedTuple

from magi.exec.extract.acts import Act
from magi.exec.extract.roles import credentials
from magi.exec.extract.shell import VAR_REF
from magi.exec.extract.specs import Class
from magi.exec.extract.walk import split_text, walk
from magi.redaction import redact_command, redact_secret_text
from magi.state import Refused
from magi.state import gate_ask as GA
from magi.state import gate_table as TB
from magi.state import gates as GT
from magi.state.fold.gates import opens
from magi.state.refusal import ApprovalLeft, ApprovalSpent, StatementDenied

from .pocguard import WORKSPACE

if TYPE_CHECKING:
    from .calltext import CallText

_WHAT_MAX, _SAID_MAX = 200, 600                # characters of one statement, and of all that a step names
_WORD_MAX, _VIA_MAX = 80, 300                  # characters of one word, and of the whole, of a command a gate names


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:8]


def masked(text: str) -> str:
    """Command text `text` with no password in it: none that `redact_command` knows and none that a tool's row marks."""
    spans, held = credentials(walk(text))
    for start, end in sorted(spans, reverse=True):
        text = f"{text[:start]}***{text[end:]}"
    for value in sorted(filter(None, held), key=len, reverse=True):
        text = re.sub(rf"(?<!\w)(-[\w-]*=?)?{re.escape(value)}(?!\w)", lambda m: f"{m[1] or ''}***", text)
    return redact_command(text)


def say(statement: str, mask: Callable[[str], str] = redact_secret_text) -> str:
    """A statement as a gate names it: on one line, secrets redacted, and a digest of the whole where it is cut."""
    s = " ".join(mask(statement).split())
    return s if len(s) <= _WHAT_MAX else f"{s[:_WHAT_MAX]}… [{digest(s)}]"


def _refers(text: str) -> list[str]:
    """The variables that `text` refers to, each once."""
    return list(dict.fromkeys(m.group("b") or m.group("n") for m in VAR_REF.finditer(text)))


def _told(text: str, name: str, values: Sequence[str]) -> str:
    """What variable `name` holds as a gate says it of command text `text`: masked where a password stands in its place."""
    said = "|".join(values)
    put = VAR_REF.sub(lambda m: said if (m.group("b") or m.group("n")) == name else m.group(), text)
    return said if masked(put).count(said) == put.count(said) else "***"


def written(text: str, holds: Callable[[str], Sequence[str] | None] | None = None, fed: Iterable[str] = (), refs: str = "") -> str:
    """Command text as a gate names it: secrets redacted, cut with a digest of the whole, then what each variable that it and
    `refs` refer to `holds` and a digest of each text `fed` to it, so that a change of any asks a new gate."""
    whole, parts, last = " ".join(masked(text).split()), [], 0
    for start, end in (t.span for t in split_text(whole).tokens if t.kind == "word"):
        if end - start > _WORD_MAX:
            parts += [whole[last:start + _WORD_MAX], "…"]
            last = end
    short = "".join([*parts, whole[last:]])
    if len(short) > _VIA_MAX:
        short = f"{short[:_VIA_MAX]}…"
    said, both = [f"`{short}`" if short == whole else f"`{short}` [{digest(whole)}]"] if whole else [], f"{text}\n{refs}"
    if values := [f"{n}={_told(both, n, v)}" for n in _refers(both) if holds is not None and (v := holds(n))]:
        said.append(say(f"with {', '.join(values)}"))
    return " ".join([*said, *(f"<<[{digest(body)}]" for body in fed)])


def brought(text: CallText) -> list[str]:
    """How a gate names what brings `text` to its shell: the session it is typed into, after the line that opened the client
    of a remote pane and the last one since that handed the terminal to another program, and the line that runs or reads
    the file it is."""
    shell, by = text.shell, text.by
    after = [written(line, env.get) for line, env in filter(None, (shell.handed[0] if shell.elsewhere() else None, shell.handed[1]))]
    typed = f"typed into session {shell.name}" + (f" after {', then '.join(after)}" if after else "")
    file = f"in a file {written(by.text, by.before.get)} runs or reads [{digest(text.whole.text)}]" if by is not None else ""
    return [p for p in (typed if shell.name else "", file) if p]


class Placed(NamedTuple):
    """An act of a text (`acts.Act`) as a gate names it."""
    act: Act
    what: str          # the command, or the statement
    machine: str       # where it is done
    via: str           # what carries it there

    @property
    def place(self) -> str:
        return ", ".join(filter(None, (f"on {self.machine}", self.via)))


def _texts(text: CallText) -> Iterator[CallText]:
    """`text`, then the here-docs it runs, each as the program that reads it does."""
    yield text
    for doc in text.docs:
        yield from _texts(doc)


def _holds(text: CallText) -> Callable[[str], Sequence[str] | None]:
    """What a variable that `text` refers to holds there."""
    return text.line.env(text.line.before).named if text.kind.mode == "shell" else lambda _name: None


def _spelled(text: CallText) -> str:
    """The line `text` as a gate names it, each here-doc in it by a digest of its body."""
    raw, bodies = text.whole.text, [(t.span[0], t.here.past) for t in text.whole.itself.tokens if t.here is not None]
    kept = zip([0, *(end for _start, end in bodies)], [*(start for start, _end in bodies), len(raw)], strict=True)
    return written("".join(raw[a:b] for a, b in kept), fed=[raw[start:end] for start, end in bodies])


def placed(text: CallText, kinds: Collection[Class]) -> list[Placed]:
    """What `text` does at a target, of the classes `kinds`, with what the here-docs do that it runs, and what it destroys in the
    pod. Each names the line it stands in, unless it spells all of it already."""
    texts = list(_texts(text))
    did = [(held, a) for held in texts for a in held.acts if a.kind in kinds]
    razed = [p for held in texts for p in held.razed] if "destroyer" in kinds else []
    if not did and not razed:
        return []
    start, traced, line = text.start, functools.cache(_holds), _spelled(text) if text.by is None else ""
    known = [f"run from {start}" if isinstance(start, str) and start not in ("", WORKSPACE) else "", *brought(text)]
    out: list[Placed] = []
    for held, a in did:
        by, said = " ".join(a.by.split()), " ".join(a.said.split())
        carrier = written(by, traced(held), refs=said)
        machine = say(", ".join(a.to)) if a.to else ("a machine that the command does not name" if a.where else
                                                     "a machine that nothing tells, the pod or another")
        out.append(Placed(a, say(said, masked), machine, ", ".join(filter(None, (f"through {carrier}" if by else carrier, *known)))))
    return [p if not line or line == f"`{p.what}`" or line in p.via else
            p._replace(via=", ".join(filter(None, (p.via, f"in the line {line}")))) for p in (*out, *razed)]


class Words(NamedTuple):
    """How a session is told of what waits."""
    name: str          # what it is, after "a" or "this"
    back: str          # what a session that opens no gate of it hands back
    meanwhile: str     # what a session does while the gate waits
    after: str         # what it does once the operator denied it


@dataclass(frozen=True)
class Question:
    """What a text asks of the operator by one gate."""
    ask: str                              # a name of `gate_table.ONCE`
    words: Words
    said: str                             # what waits, as the gate and a refusal name it
    facts: dict[str, list[str]]           # what the gate records, the `statements` that a denial bars among them
    denied: tuple[str, ...] = ()          # those that the operator denied on the row
    left: int = 0                         # how many approvals of the step are unused

    @property
    def kind(self) -> str:
        return TB.TABLE[self.ask].policy

    @property
    def step(self) -> str:
        """The step of its gate, which is the gate's identity on its row."""
        return (f"{TB.ONCE[self.ask]}{self.said} — approve: this command runs once, there; deny: these statements are refused "
                "for good on this row")


def question(ask: str, words: Words, held: Iterable[tuple[str, str]], **facts: list[str]) -> Question:
    """The question of `ask` about `held`: each statement with its place. Where they are cut a digest of the whole keeps two
    texts apart."""
    said = "; ".join(f"{what} ({place})" for what, place in held)
    return Question(ask, words, said if len(said) <= _SAID_MAX else f"{said[:_SAID_MAX]}… [{digest(said)}]", facts)


@dataclass(frozen=True)
class Ruling:
    """What is ruled of a text by its questions."""
    refusal: str = ""                       # "": it passes
    waits: tuple[Question, ...] = ()        # those whose gates the refusal asks for
    uses: tuple[Question, ...] = ()         # those whose approval the pass uses

    @property
    def refused(self) -> bool:
        return bool(self.refusal)


def read(ctx, questions: Iterable[Question]) -> tuple[Question, ...]:
    """Those of `questions` that the running line has passed on no approval yet, each with what the ledger says of it."""
    asked = tuple(q for q in questions if q.step not in ctx.granted)
    return _at_head(ctx, asked) if any(opens(ctx.role, q.kind) for q in asked) else asked


def _at_head(ctx, asked: Sequence[Question]) -> tuple[Question, ...]:
    """`asked` as one head of the ledger decides them, without the approvals that the call's other lines hold."""
    row = ctx.scope_item or ctx.worker_id

    def at(h: GT.History) -> tuple[Question, ...]:
        barred = h.barred(row)
        return tuple(replace(q, denied=tuple(s for s in q.facts["statements"] if s in barred),
                             left=max(0, h.single_use(row, q.step, q.ask) - ctx.held_uses(q.step))) for q in asked)
    return GT.recorded(ctx.store, at)


def decided(ctx, asked: tuple[Question, ...] | None) -> Ruling:
    """Refuse the text unless each of `asked` has an approval left. It then passes only provisionally: the ledger decides the
    use in `record`."""
    for q in asked or ():
        if why := ctx.refused({"kind": q.kind}):
            return Ruling(why)
        if not opens(ctx.role, q.kind):
            return Ruling(f"refused: a {q.words.name} ({q.said}) waits for the operator's decision in every mode, and a "
                          f"{ctx.role} session holds no {q.kind} gate — hand back {q.words.back}. Do not reshape it to get past "
                          "this check.")
        if q.denied:
            return Ruling(_denied(q, q.denied))
    waits = tuple(q for q in asked or () if not q.left)
    return Ruling(_asked(waits), waits) if waits else Ruling(uses=asked or ())


def record(ctx, ruling: Ruling) -> str:
    """Use the approvals a pass takes, or open the gates a refusal asks for, in one write; the refusal, '' for a pass. The
    ledger takes a use only while an approval is left and no statement of the gate is denied (`docs/security.md`, G3)."""
    asked, row = ruling.waits or ruling.uses, ctx.scope_item or ctx.worker_id
    if not asked:
        return ruling.refusal
    ctx.live()
    try:
        if ruling.uses:
            ctx.store.apply_many([{"kind": GT.USE, "scope_item": row, "next_step": q.step} for q in asked], actor=ctx.actor,
                                 stamp=ctx.stamp)
            return ""
        gates = [GA.gate(q.kind, row, q.step, ask=q.ask) | {"facts": q.facts} for q in asked]
        # one pending at the ledger's present head, not at the one `read` saw, is not opened again
        if new := [g for g in gates if GA.opened(ctx.store.state, g, status="pending") is None]:
            ctx.store.apply_many(new, actor=ctx.actor, stamp=ctx.stamp)
    except ApprovalSpent:                   # another call used one since the history was read: what is left decides
        return record(ctx, decided(ctx, _at_head(ctx, asked)))
    except StatementDenied as e:            # the operator denied it since the history was read: the use or the opening
        return _denied(next((q for q in asked if not set(e.statements).isdisjoint(q.facts["statements"])), asked[0]), e.statements)
    except ApprovalLeft:                    # another line of the call holds it, or it came since the read found none left
        return (f"refused: an approval of {_named('this', asked)} is left, and it covers one run — send the command once, the "
                "same way and to the same place.")
    except Refused as e:
        return (f"refused: {_named('a', asked)} waits for the operator's decision, and the ledger refused its gate "
                f"({e}) — hand back {asked[0].words.back}. Do not reshape it to get past this check.")
    return ruling.refusal


def _named(article: str, asked: Iterable[Question]) -> str:
    return " and ".join(f"{article} {q.words.name} ({q.said})" for q in asked)


def _asked(waits: Sequence[Question]) -> str:
    """The refusal of a text whose gates are open."""
    asks = "; ".join(f"{_named('a', [q])} waits for the operator's decision in every mode — a {q.kind} gate is open for it "
                     "(rules/core.md §2)" for q in waits)
    return (f"refused: {asks}: an approval{' of each' if len(waits) > 1 else ''} lets this same command run once, at that same "
            f"place. {waits[0].words.meanwhile}. Do not reshape it to get past this check (best effort: the same step written "
            "another way is still the operator's call).")


def _denied(q: Question, statements: Iterable[str]) -> str:
    """The refusal of a text of whose question `q` the operator denied `statements` on the session's row."""
    return (f"refused: the operator denied this {q.words.name} ({'; '.join(statements)}) — a hard block on this row, no "
            f"gate opens again. Do not reshape it; {q.words.after}.")
