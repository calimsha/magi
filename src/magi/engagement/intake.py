"""Brief intake: what the operator wrote in brief.md, turned into engagement data. brief.md itself is never modified, and a
session but the planner's reads it only while nobody has turned it into data (`unread_brief`).

The planner answers a `BriefIntake`, a model's reading. Of its scope, order and rules of engagement only what the brief
writes out is kept (`_Written`), and a prohibition in any case, since it only restricts. An exclusion wins over an
inclusion. A rate, a window or a blackout that engagement.yaml holds is never replaced. The operator is told what was
left out and what was recorded in other words than read (`IntakeResult.left_out`, `recorded`).

The same reading holds every ban, the brief's and those of `roe.prohibited`, against the harness's scans, which no ban in
words reaches: one that forbids a scan whole joins `roe.scan.never`, any other is the operator's to settle
(`IntakeResult.unclear`). A brief merged before is read for its bans alone (`Texts`).

Eleven more settings are read each with its sentence (`IntakeSetting`) and tried through the settings' own check; one that
cannot stand is the operator's. Every setting is applied once for a sentence, so what he takes back or changes is not set
again (`_Pairs`), and its change is recorded with what each sentence brought of it. So are three lists of the brief's
sentences, `roe.about`, `roe.rating` and `roe.delivery`. Conduct and hints are standing orders, which
`coordinator/startup.py` records. Of all these a model chooses the sentence, and the words are the brief's
(`_in_its_words`); what no sentence of it gives is dropped and asks nobody. A reading that brings nothing is refused.

Provided secrets go to `creds/`, and the texts for prompts name each by its pod reference."""
from __future__ import annotations

import contextlib
import hashlib
import json
import re
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from functools import cached_property
from itertools import accumulate
from math import log
from os.path import commonprefix
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal, NamedTuple

from pydantic import BaseModel, Field, ValidationError, create_model, field_validator
from pydantic.fields import FieldInfo

from magi.addresses import host_of, network
from magi.config.defaults import value_at
from magi.fileio import write_atomic
from magi.redaction import MIN_LITERAL_SECRET, REDACTED_SECRET, is_name, redact_secret_text
from magi.state import EventStore
from magi.state import goals as GL
from magi.state.models import NO_TARGET, CredType, ScopeKind
from magi.state.store import owner_gates_secrets

from .endpoints import METHODS, documents
from .layout import BRIEF_FILE, INTAKE_MARKER
from .loader import (
    EngagementEdit,
    EngagementError,
    add_scope_entry,
    catalogue,
    edit_engagement,
    heads,
    load_engagement,
    provide,
    read_doc,
    recorded_pair,
    says,
    terms,
)
from .models import (
    Engagement,
    LoginLimit,
    PipelineName,
    ProvidedSecret,
    Roe,
    ScopeEntry,
    SecretUnreadable,
    Window,
    egress_net,
    entry_value,
    order_problems,
    per_finding_fields,
    per_finding_only,
)
from .profile import OwnerProfile, WorkProfile, scan_in_force
from .settings import SPECS, SettingError, changed, effective_of, parse_value

REDACTED = "[secret: {ref}]"
READ_MAX = 400_000      # characters of a brief the planner is handed, some 100,000 tokens: a model of 200,000 holds them beside the rest of its prompt


class IntakeCred(BaseModel):
    type: CredType = "password"
    username: str | None = None      # verbatim from the brief, when the secret belongs to an account
    name: str | None = None          # short label for a secret without an account (bearer-admin, api-prod)
    secret: str                      # verbatim from the brief
    use: str | None = None           # how to present it (header, host) — never the secret
    targets: list[str] = Field(default_factory=list)   # scope values the brief says it is for alone


class IntakeScope(BaseModel):
    kind: ScopeKind
    value: str                       # verbatim from the brief
    commit: str | None = None


class IntakeOrder(BaseModel):
    value: str                       # a scope.in value (verbatim) the brief says waits, or whose source code it names
    after: list[str] = Field(default_factory=list)    # the scope.in values whose work must finish first
    code: str | None = None          # the scope.in repo holding this target's source code


def _roe_terms(*names: str) -> dict[str, Any]:
    """The `Roe` fields `names` as create_model takes them: type, default and bounds, without the settings help."""
    return {n: (Roe.model_fields[n].annotation,
                FieldInfo.merge_field_infos(Roe.model_fields[n], description=None, json_schema_extra=None))
            for n in names}


def _dated(v: Window | list[Window] | None) -> Window | list[Window] | None:
    """A reading's window or blackouts without the spans that name no end: a model's `{}` states none."""
    if isinstance(v, list):
        return [w for w in v if w.start or w.end]
    return v if v and (v.start or v.end) else None


# the RoE terms a brief states
IntakeRoe = create_model("IntakeRoe", **_roe_terms("allowed", "prohibited", "ineligible", "contacts", "egress_allow",
                                                   "rate_limit_rps", "window", "blackout"),
                         __validators__={"dated": field_validator("window", "blackout")(_dated)})


class IntakeGoal(BaseModel):
    text: str                        # one sentence of what the brief says the engagement is for (a flag, an access)
    kind: Literal["result", "coverage"] = "result"
    rows: list[str] = Field(default_factory=list)   # the scope.in values it is about, verbatim; none: the engagement


class IntakeBan(BaseModel):
    sentence: str                    # the ban, verbatim from the brief or `roe.prohibited`
    pipelines: list[PipelineName]    # the scans of the catalogue it forbids, or may forbid
    whole: bool = False              # it forbids each of them on every host and at every hour, beyond doubt


class IntakeSetting(BaseModel):
    key: Literal["roe.refused", "roe.scan.headers", "roe.scan.user_agent", "roe.forbidden_paths", "roe.depth", "scope.login_only",
                 "roe.sources.github_orgs", "roe.crack_lists", "roe.logins", "roe.reserved_accounts", "deliverable.min_severity"]
    value: str                       # one value as `magi set` takes it; of a list one item
    sentence: str                    # what the brief says of it, verbatim
    whole: bool = False              # of `roe.refused`: it forbids every step of the kind, beyond doubt


class IntakeWords(BaseModel):
    sentence: str                    # one sentence of the brief, verbatim
    context: str = ""                # the heading over it or the line that opens its list or paragraph, verbatim, where it needs one to be understood


class IntakeOrdered(IntakeWords):
    entries: list[str] = Field(default_factory=list)      # the scope.in values the sentence or such a line over it names, verbatim; none: the engagement


class BriefIntake(BaseModel):
    credentials: list[IntakeCred] = Field(default_factory=list)
    scope_in: list[IntakeScope] = Field(default_factory=list)
    scope_out: list[IntakeScope] = Field(default_factory=list)
    order: list[IntakeOrder] = Field(default_factory=list)    # the brief's sequencing between scope.in entries
    first: list[str] = Field(default_factory=list, description=(
        "what the brief asks to be tested before the rest: the scope.in value verbatim where the brief names it for this, "
        "else the brief's own words"))
    goals: list[IntakeGoal] = Field(default_factory=list)     # the goals the brief names
    roe: IntakeRoe = Field(default_factory=IntakeRoe)     # type: ignore[valid-type]
    settings: list[IntakeSetting] = Field(default_factory=list)
    bans: list[IntakeBan] = Field(default_factory=list)       # the bans that forbid a scan of the harness, or may
    conduct: list[IntakeOrdered] = Field(default_factory=list)      # what only a model can keep to
    hints: list[IntakeOrdered] = Field(default_factory=list)        # what helps on a part of the scope
    rating: list[IntakeWords] = Field(default_factory=list)         # how findings are rated, what is known or accepted already
    delivery: list[IntakeWords] = Field(default_factory=list)       # what the report has to be, when and for whom
    about: list[IntakeWords] = Field(default_factory=list)          # whose system it is and what the test is for
    # the sentences, verbatim, that say nothing beyond a target, a login, a goal or an endpoint the engagement holds or gets
    held: list[str] = Field(default_factory=list)


class Told(NamedTuple):
    """What a reading gives the sessions as a standing order."""
    text: str                        # the brief's words, on one line
    sentence: str
    under: tuple[str, ...]           # the lines over it that it uses: the one before it in `text`, and those that name its `entries`
    entries: tuple[str, ...]         # the scope.in values it is about, each written in the sentence or over it; none: the engagement


@dataclass
class IntakeResult:
    creds: list[str] = field(default_factory=list)       # ledger references
    scope_in: list[str] = field(default_factory=list)
    scope_out: list[str] = field(default_factory=list)
    roe: list[str] = field(default_factory=list)         # roe fields changed
    order: list[str] = field(default_factory=list)       # "<value> after <values>" set on scope.in entries
    first: list[str] = field(default_factory=list)       # the scope.in entries marked `first`
    dropped: list[str] = field(default_factory=list)     # why extracted items were not kept (no secret values)
    left_out: list[str] = field(default_factory=list)    # those of `dropped` that are the operator's to settle
    recorded: list[str] = field(default_factory=list)    # rules kept in other words, or not found in the brief
    settings: list[str] = field(default_factory=list)    # the values set, each with its sentence
    never: list[str] = field(default_factory=list)       # the pipelines a ban keeps from starting, with its sentence
    unclear: list[str] = field(default_factory=list)     # the bans that may forbid a pipeline, with which: the operator's to settle
    told: list[Told] = field(default_factory=list)       # the conduct and the hints read
    laid: Laid = field(default_factory=lambda: Laid(""))  # the brief they were read from
    orders: list[str] = field(default_factory=list)      # the ids of those recorded
    words: list[str] = field(default_factory=list)       # the settings that gained a sentence of the brief, once for each
    unread: str = ""                                     # the sentence or heading of brief.md nothing was read from on
    stamp: str = ""                                      # of the texts whose bans were judged (`Texts.stamp`)

    def leave_out(self, why: str) -> None:
        """Drop an item of the scope, the order, the priorities, the rules or the goals, and owe it to the operator."""
        why = redact_secret_text(why)
        self.dropped.append(why)
        self.left_out.append(why)

    def record(self, how: str) -> None:
        """Note, for the operator, a rule that is kept otherwise than the brief or the reading writes it."""
        self.recorded.append(redact_secret_text(how))

    def summary(self) -> str:
        parts = [f"{k}: {', '.join(v)}" for k, v in (("credentials", self.creds), ("scope.in", self.scope_in),
                                                      ("scope.out", self.scope_out), ("roe", self.roe),
                                                      ("order", self.order), ("named first", self.first), ("recorded for the operator to confirm", self.recorded),
                                                      ("set", self.settings), ("sentences for the sessions", [f"{n} in {k}" for k, n in Counter(self.words).items()]), ("standing orders", self.orders), ("kept from starting by a ban", self.never),
                                                      ("bans for the operator to decide on", self.unclear),
                                                      ("not read, from here on", [self.unread] if self.unread else []),
                                                      ("dropped", self.dropped)) if v]
        return "brief intake — " + ("; ".join(parts) if parts else "nothing to extract")


def sha256_of(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _read_brief(d: Path) -> str:
    p = d / BRIEF_FILE
    return p.read_text() if p.exists() else ""


def _marked(d: Path) -> dict[str, Any]:
    """What `.brief-intake.json` holds; nothing where there is none or it does not read."""
    try:
        held = json.loads((d / INTAKE_MARKER).read_text())
    except (OSError, ValueError):
        return {}
    return held if isinstance(held, dict) else {}


def mark(d: str | Path, **said: Any) -> None:
    """Write `said` into `.brief-intake.json` beside what else it holds; None takes a name out."""
    held = {k: v for k, v in {**_marked(Path(d)), **said}.items() if v is not None}
    write_atomic(Path(d) / INTAKE_MARKER, json.dumps(held) + "\n")


@dataclass(frozen=True)
class Texts:
    """What a reading is of: brief.md, the `bans` of `roe.prohibited` and the catalogue of the pipelines; `marked`: what
    the marker held as they were read."""
    brief: str
    bans: tuple[str, ...]
    catalogue: str
    marked: Mapping[str, Any]

    @cached_property
    def stamp(self) -> str:
        return f"sha256:{sha256_of(json.dumps([self.brief, self.bans, self.catalogue]))}"      # labelled, so no gate reads a secret in it

    @cached_property
    def part(self) -> str:
        """The brief as the planner is handed it: whole, or its paragraphs within READ_MAX."""
        if len(self.brief) <= READ_MAX:
            return self.brief
        ends = (self.brief.rfind(end, 1, READ_MAX) for end in ("\n\n", "\n"))
        return self.brief[:next((n for n in ends if n > 0), READ_MAX)]

    @property
    def changed(self) -> bool:
        """The brief is not the one last merged."""
        return self.marked.get("brief") != sha256_of(self.brief)

    @property
    def fresh(self) -> bool:
        """`changed`, and it has text to read."""
        return bool(self.brief.strip()) and self.changed

    @property
    def held(self) -> bool:
        """The operator wrote something a ban can stand in."""
        return bool(self.bans) or says(self.brief)

    @property
    def due(self) -> bool:
        return self.fresh or (self.held and self.marked.get("read") != self.stamp)

    @property
    def approved(self) -> bool:
        """The operator let a run start on these texts with their bans unread."""
        return self.marked.get("approved") == self.stamp


def to_read(d: str | Path, eng: Engagement) -> Texts:
    """The texts of the engagement `eng` in `d` as they stand."""
    return Texts(_read_brief(Path(d)), tuple(eng.roe.prohibited), catalogue(), _marked(Path(d)))


def secret_gated(d: str | Path) -> bool:
    """Whether the target owner of the engagement in `d` gates secrets. It fails closed: an unreadable file or ledger,
    or one that names no owner, counts as gated."""
    try:
        doc, pair = read_doc(d), recorded_pair(d)
    except (OSError, EngagementError, UnicodeDecodeError):
        return True
    return owner_gates_secrets(pair.owner if pair else doc.get("owner"))


def current_brief(d: str | Path) -> str:
    """The brief as a prompt carries it, with every provided secret as its reference. EngagementError when engagement.yaml,
    which names them, does not read."""
    brief = _read_brief(d := Path(d))
    return _provided_as_refs(d, load_engagement(d), brief) if brief.strip() else brief


def unread_brief(d: str | Path) -> str:
    """`current_brief` while no reading of it was merged and it says anything, else '': what of it concerns a session then
    stands in the rules of engagement and the standing orders."""
    brief = _read_brief(d := Path(d))
    return current_brief(d) if says(brief) and _marked(d).get("brief") != sha256_of(brief) else ""


_BREAKS = re.compile(r"[\s,;|()<>\[\]\"'`]+")         # what parts a brief's words
_EMPHASIS = re.compile(r"^[*_]+(?!\.)")                # markdown before a word, never the `*.` of a wildcard name
# A date or a date-time as ISO 8601 writes it (a blank for its `T`, `UTC` for its `Z`), not one followed by a time or a
# zone this does not read (`09:00 CET`), which would read as another instant.
_INSTANT = re.compile(r"\d{4}-\d\d-\d\d(?:[ T]\d\d:\d\d(?::\d\d)?(?: ?(?:Z|UTC)\b|[+-]\d\d:\d\d)?)?"
                      r"(?!\d|:|[ T]\d\d:| ?[A-Z]{2,5}\b)")
_A_SECOND = r"(?!\d|\.\d)[^\d.\n]{0,40}?(?:rps\b|/ ?s(?:ec(?:ond)?)?\b|(?:per|a|each) second\b)"


def _name(value: str) -> str:
    """A name, an address or a URL as `_Written` compares one: lower case, without the punctuation that ends it."""
    return value.strip().lower().rstrip(".!?:*_/")


def _names(brief: str) -> Iterator[str]:
    """Each name and address `brief` writes out, in the forms a reading may give it: a URL also without its scheme, a
    `<repo>@<commit>` by its halves, a wildcard's domain. The host of a network or a mail address is none."""
    for raw in _BREAKS.split(brief):
        word = _name(_EMPHASIS.sub("", raw))
        bare = word.partition("://")[2]
        yield from (word, bare, entry_value(word), word.removeprefix("*."))
        if "/" in word and "@" in word:
            yield from word.rpartition("@")
        if network(word) is None and (bare or "@" not in word):
            yield host_of(word) or ""


_JOINS = "./:@?&=%#~+"                                  # what joins the parts of a name, an address or a URL
# a name, an address or a URL whole, its hyphens too, else a word of the language, which a hyphen parts
_WORD = re.compile(rf"[^\W_]+(?:[-_]+[^\W_]+)*(?:[{_JOINS}]+[^\W_]+(?:[-_]+[^\W_]+)*)+|[^\W_]+(?:['\u2019]+[^\W_]+)*")
_EXACT = re.compile(rf"[\d{_JOINS}]")                    # in a word that is none of the language
_ITEM = re.compile(r"(?:[-*+]|\d{1,3}[.)])\s+")         # what opens an item of a Markdown list
# The end of a sentence and what closes with it, before anything but a small letter; the stop of an initial or of an
# abbreviation written with stops (`e.g.`) ends none.
_STOP = re.compile(r"((?<![\s.(][^\W\d_])[.!?]+[\"'\u201d\u2019)\]*_`]*)\s+(?=[^\sa-z])")
TIED = 0.8             # the share of a reading's words, by weight, from which a sentence is the one it was read from


_HEADING = re.compile(r"#{1,6}(?=\s)")
_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)


class Part(NamedTuple):
    level: int                       # a heading's, 0 for a sentence
    text: str                        # on one line
    over: tuple[str, ...]            # what stands over it, the outermost first: headings, and the line that opens its list or its paragraph


def _parts(brief: str) -> Iterator[Part]:
    """The headings and sentences of the Markdown text `brief`. A heading or a row of a table is one sentence, and a comment is
    none."""
    block, over, depth = list[str](), list[tuple[int, str]](), 0       # `over`: lines by their depth, a heading's its level

    def put(level: int, *sentences: str) -> Iterator[Part]:
        """`sentences` under each line less deep, or just before and ending in a colon. The first opens the others, the last what follows."""
        lines = [t for n, (d, t) in enumerate(over, 1) if d < depth or (d, n) == (depth, len(over)) and t.rstrip("*_").endswith(":")]
        over[:] = [*(x for x in over if x[0] < depth), (depth, sentences[-1])]
        return (Part(level, s, (*lines, *sentences[:min(n, 1)])) for n, s in enumerate(sentences))

    for line in [*_COMMENT.sub(" ", brief).expandtabs(4).splitlines(), ""]:
        text = line.strip().lstrip("> \t")
        lone, item, said = text[:1] in ("#", "|"), _ITEM.match(text), _WORD.search(text)
        if block and (lone or item or not said):
            yield from put(0, *_STOP.sub(r"\1\n", " ".join(" ".join(block).split())).split("\n"))
            block.clear()
        if lone and said:
            heading = _HEADING.match(text)
            depth = heading.end() if heading else 8
            yield from put(depth if heading else 0, " ".join(text.strip("#| \t").split()))
        elif said:
            depth = depth if block else 7 + (len(line) - len(line.lstrip())) // 2 * 2 + bool(item)
            block.append(text[item.end() if item else 0:])


def _sentences(brief: str) -> Iterator[str]:
    return (part.text for part in _parts(brief))


def _own(brief: str) -> str:
    """What the operator says in `brief`: without what is commented out and the line `scaffold` heads it with."""
    return _COMMENT.sub(" ", "\n".join("" if heads(line) else line for line in brief.splitlines()))


def _phrase(text: str, brief: str) -> re.Match[str] | None:
    """Where `brief` holds `text` word for word, its line breaks and its case aside."""
    words = r"\s+".join(map(re.escape, text.split()))
    return re.search(rf"(?<![\w-])(?<!\w\.){words}(?![\w-]|\.\w)", brief, re.IGNORECASE)


_COUNTS = {"one": 1, "once": 1, "single": 1, "two": 2, "twice": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8,
           "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "fifteen": 15, "twenty": 20, "thirty": 30, "sixty": 60}
_NUMBER = re.compile(rf"\d{{1,5}}|\b(?:{'|'.join(_COUNTS)})\b", re.IGNORECASE)
_SPAN = re.compile(r"(?:(\d{1,5})[\s-]*|\b([a-z]+)[\s-]+)(m(?:in(?:ute)?s?)?|h(?:(?:ou)?rs?)?|d(?:ays?)?)\b", re.IGNORECASE)
_UNIT = {"m": 1, "h": 60, "d": 1440}
# what stands before a number that logins have to stay under
_UNDER = re.compile(r"\b(?:fewer|less|under|below|before|reach\w*|lock\w*)\W+(?:\w+\W+){0,3}$", re.IGNORECASE)


def _limits(sentence: str) -> set[tuple[int, int]]:
    """Each limit on logins that `sentence` may state: a number of them it writes, one fewer where they have to stay under it, in a
    span of time it writes, as minutes."""
    ones = dict.fromkeys(("a", "an", "any", "each", "every", "per", "the"), 1) | _COUNTS
    spans = {n * _UNIT[m[3][0].lower()] for m in _SPAN.finditer(sentence) if (n := int(m[1]) if m[1] else ones.get(m[2].lower(), 0))}
    rest = _SPAN.sub(" ", sentence)
    counts = {(_COUNTS.get(m[0].lower()) or int(m[0])) - bool(_UNDER.search(rest[:m.start()])) for m in _NUMBER.finditer(rest)}
    return {(n, minutes) for n in counts for minutes in spans}


class Laid:
    """The `parts` of a brief in their order, and where among them the sentences stand that are recorded of it."""

    def __init__(self, brief: str) -> None:
        self.parts = [*_parts(brief)]
        self.text = " ".join(p.text for p in self.parts)
        self._at = {n: i for i, n in enumerate(accumulate((len(p.text) + 1 for p in self.parts), initial=0))}     # by its start, the end too

    def holding(self, quote: str) -> str | None:
        """The sentences, whole and on one line, over which the words of `quote` run."""
        words = " ".join(_sentences(quote))
        if not words or (m := _phrase(words, self.text)) is None:
            return None
        return " ".join(p.text for p, n in zip(self.parts, self._at, strict=False) if n < m.end() and m.start() < n + len(p.text))

    def where(self, sentence: str, under: Collection[str] = ()) -> dict[range, list[str]]:
        """Each place where `sentence`, one or several on one line, stands whole with all the lines `under` over it, and what
        stands over it there."""
        out = {}
        for n, i in self._at.items():
            if self.text.startswith(sentence, n) and (end := self._at.get(n + len(sentence) + 1)):
                first, *more = self.parts[i:end]
                over = [line for line in first.over if all(line in p.over for p in more)]
                if all(line in over for line in under):
                    out[range(i, end)] = over
        return out


def laid_out(d: str | Path, eng: Engagement, brief: str) -> Laid:
    """`_own` in the words a reading records it in, each secret as its reference or redacted."""
    return Laid(redact_secret_text(_provided_as_refs(Path(d), eng, _own(brief)), REDACTED_SECRET))


def _words(text: str) -> frozenset[str]:
    return frozenset(m[0].lower() for m in _WORD.finditer(text))


def _alike(a: str, b: str) -> bool:
    """Whether `a` and `b` are one word or two forms of one (`change`, `changing`). A name, an address or a number has
    no other form."""
    n = 0 if _EXACT.search(a + b) else len(commonprefix((a, b)))
    return a == b or (n >= 4 and 4 * n > 3 * min(len(a), len(b)))


class _Written:
    """What a brief writes out. A value it holds only as a part of another (`10.0.0.1` of `10.0.0.12`, `acme.test` of
    `shop.acme.test`) is not written there."""

    def __init__(self, brief: str) -> None:
        self.brief = brief
        self.names = frozenset(map(_name, _names(brief))) - {""}
        self.instants: set[datetime | None] = set()
        for m in _INSTANT.finditer(brief):
            with contextlib.suppress(ValidationError):
                self.instants.add(Window.model_validate({"start": m[0].replace("UTC", "Z").replace(" Z", "Z")}).start)

    @cached_property
    def laid(self) -> Laid:
        return Laid(self.brief)

    @cached_property
    def _read(self) -> tuple[list[tuple[str, frozenset[str]]], frozenset[str]]:
        """The sentences of the brief, each with its words, and the words of all."""
        sentences = [(p.text, _words(p.text)) for p in self.laid.parts]
        return sentences, frozenset().union(*(words for _s, words in sentences))

    def name(self, *values: str) -> bool:
        """Whether the brief names each of `values`, a host, an address, a URL, a path or a commit."""
        return all(_name(v) in self.names for v in values)

    def phrase(self, text: str) -> bool:
        """Whether the brief holds `text` word for word, its line breaks, the marks of its lists and its case aside."""
        return bool(_phrase(text, self.brief) or _phrase(text, self.laid.text))

    def closest(self, rule: str) -> tuple[str | None, bool]:
        """The sentence of the brief that holds the most of `rule`'s words, `rule` itself before another of the same words,
        None when none holds one, and whether it holds TIED of them. A word weighs more the fewer sentences hold it."""
        sentences, known = self._read
        sought: list[tuple[float, set[int]]] = []
        for word in sorted(_words(rule)):
            forms = {w for w in known if _alike(word, w)}
            where = {i for i, (_s, words) in enumerate(sentences) if words & forms}
            sought.append((log(1 + len(sentences) / max(len(where), 1)), where))
        held = [sum(weight for weight, where in sought if i in where) for i in range(len(sentences))]
        best = max(range(len(sentences)), key=lambda i: (held[i], sentences[i][0] == rule, -len(sentences[i][1])), default=None)
        if best is None or not held[best]:
            return None, False
        return sentences[best][0], held[best] >= TIED * sum(weight for weight, _where in sought)

    def source(self, rule: str) -> str | None:
        """The sentence `rule` was read from (`closest`), else those over which its words run; None when neither."""
        sentence, tied = self.closest(rule)
        return sentence if tied else self.laid.holding(rule)

    @cached_property
    def _each(self) -> list[tuple[str, _Written]]:
        return [(s, _Written(s)) for s, _ in self._read[0]]

    def stating(self, rule: float | Window) -> list[str]:
        """The sentences that state a rate or a span: the first that does alone, else each that writes an end of the span."""
        if not isinstance(rule, Window):
            return [s for s, w in self._each if w.rate(rule)][:1]
        ends = {rule.start, rule.end} - {None}
        return [s for s, w in self._each if ends <= w.instants][:1] or [s for s, w in self._each if ends & w.instants]

    def writes(self, key: str, value: str, sentence: str) -> bool:
        """Whether the brief writes out `value` of setting `key`, read of `sentence`. A kind of step, a depth and a severity are
        read of what a sentence means, and it alone holds them; a word list is approved by the sentence that names it, and a limit on
        logins and a reserved account are its too."""
        match key:
            case "roe.scan.headers":
                return all(self.phrase(x) for x in value.split(":", 1) if x.strip())
            case "roe.scan.user_agent" | "roe.sources.github_orgs":
                return self.phrase(value)
            case "roe.crack_lists":
                return _phrase(value, sentence) is not None
            case "roe.reserved_accounts":                 # the `admin` of `admin@corp.example` is none by itself
                return re.search(rf"(?<![\w@\\-]){re.escape(value)}(?![\w@\\-]|\.\w)", sentence, re.IGNORECASE) is not None
            case "roe.logins":
                with contextlib.suppress(ValueError):
                    limit = LoginLimit.model_validate(parse_value(key, value))
                    return (limit.tries, limit.minutes) in _limits(sentence)
                return False
            case "scope.login_only":
                return self.name(value)
            case "roe.forbidden_paths":
                host, _, path = value.partition("/")
                return self.name(host) and all(x.strip("/") in self.brief for x in path.split("*"))
        return True

    def rate(self, rps: float) -> bool:
        """Whether the brief writes `rps` as a rate a second."""
        return re.search(rf"(?<![\w.-]){re.escape(f'{rps:g}')}{_A_SECOND}", self.brief, re.IGNORECASE) is not None

    def times(self, span: Window | list[Window]) -> bool:
        """Whether the brief writes each end of `span` as an ISO date or date-time."""
        ends = {t for w in (span if isinstance(span, list) else [span]) for t in (w.start, w.end)} - {None}
        return ends <= self.instants


class _Pairs:
    """The pairs of a setting, or a pipeline of `roe.scan.never`, and a sentence that readings applied: `held` by those
    before, `all` with this one's. `sentences`: by setting, those this one changed it by, each with what of a list it brought."""

    def __init__(self, held: Iterable[tuple[str, str]]) -> None:
        self.held = frozenset(held)
        self.all, self.sentences = {*self.held}, dict[str, dict[str, list[Any]]]()

    def new(self, name: str, sentence: str) -> bool:
        return (name, sentence) not in self.held

    def add(self, key: str, sentence: str, *items: Any, moved: bool = True) -> None:
        """The file holds what `sentence` says of setting `key`, `items` of a list; `moved`: since this reading."""
        self.all.add((key, sentence))
        if moved:
            self.brought(key, sentence, items)

    def brought(self, key: str, sentence: str, items: Iterable[Any]) -> None:
        said = self.sentences.setdefault(key, {}).setdefault(sentence, [])
        said.extend(x for x in items if x not in said)


HELD = "held"           # the name of the pair of a sentence that says nothing beyond what the engagement holds


def goals_of(store: EventStore) -> list[str]:
    """The texts of the goals the ledger holds, but those withdrawn."""
    return [g["text"] for g in GL.goals(store.state) if g["status"] != "withdrawn"]


def listed_endpoints(d: str | Path) -> list[str]:
    """The method and the address of each endpoint the brief lists, which every run start reads there."""
    text = next((doc.text for doc in documents(Path(d)) if doc.name == BRIEF_FILE), "")
    return [" ".join(line.split()[:2]) for line in text.splitlines() if line.strip().startswith(METHODS)]


def named(sentence: str, eng: Engagement, goals: Iterable[str], endpoints: Iterable[str]) -> Iterator[str]:
    """What of the engagement `sentence` names: a scope entry by its value, a provided account by its reference or its user, a
    goal by its words, an endpoint."""
    said = _Written(sentence)
    yield from (e.value for e in (*eng.scope.in_, *eng.scope.out) if said.name(e.value))
    yield from (c.label for c in eng.roe.provided_credentials if c.ref in sentence or c.username and said.phrase(c.username))
    yield from (x for x in goals if said.closest(x)[1])
    yield from (x for x in dict.fromkeys(endpoints) if x in sentence)


def _as_text(rule: float | Window | list[Window]) -> str:
    """A rate, a window or blackouts as `magi set` takes them."""
    if isinstance(rule, list):
        return ", ".join(map(_as_text, rule))
    if isinstance(rule, Window):
        return "/".join(t.isoformat() if t else "" for t in (rule.start, rule.end))
    return f"{rule:g}"


def _is_egress(value: str) -> bool:
    """`value` is an address or CIDR, what `roe.egress_allow` takes (`models.egress_net`)."""
    try:
        egress_net(value)
    except ValueError:
        return False
    return True


def _provided_as_refs(d: Path, eng: Engagement, text: str, unkept: Iterable[str] = (), new: Mapping[str, str] = MappingProxyType({})) -> str:
    """`text` with every provided secret, those of `new` files not written yet too, as its pod reference and each of
    `unkept`, which no file holds, redacted. A secret that is a name stays, and so does a reference in `text`."""
    marks, provided = dict[str, str](), set[str | None]()
    for c in eng.roe.provided_credentials:
        try:
            value = new[c.secret_file].strip() if c.secret_file in new else c.value(d)
        except SecretUnreadable:
            continue
        provided.add(value)
        if value and not is_name(value, c.username):
            marks.setdefault(value, REDACTED.format(ref=c.ref))      # a secret two credentials share: the first's
    marks |= dict.fromkeys(set(unkept) - provided, REDACTED_SECRET)
    words = [x for c in eng.roe.provided_credentials for x in (REDACTED.format(ref=c.ref), c.ref)]
    words += sorted(marks, key=len, reverse=True)
    return re.sub("|".join(map(re.escape, words)), lambda m: marks.get(m[0], m[0]), text) if marks else text


def apply_intake(d: str | Path, intake: BriefIntake, work: WorkProfile, owner: OwnerProfile, *, cfg: dict,
                 denied: frozenset[str] = frozenset(), store: EventStore | None = None, texts: Texts | None = None) -> IntakeResult:
    """Merge the planner's reading of `texts` (None: those that stand) into engagement.yaml, `creds/` and, when given, the
    ledger `store`. `denied`: the hosts of the operator's deny rules, which no inclusion passes."""
    d = Path(d)
    texts = texts or to_read(d, load_engagement(d))
    pairs = _Pairs((p, s) for p, s in texts.marked.get("applied") or ())
    with edit_engagement(d, store, cfg=cfg, source="intake") as ed:
        res = _merge_intake(d, ed, texts, intake, work, owner, denied, pairs, cfg, goals_of(store) if store else [])
        ed.sentences = pairs.sentences
    # that the brief and its bans were read is the caller's to record, once what is the operator's was put to him; a rule the
    # file now holds is in no later reading's `recorded`, so it is kept until then
    mark(d, applied=sorted(pairs.all) or None, unasked=res.recorded or None)
    return res


def _merge_intake(d: Path, ed: EngagementEdit, texts: Texts, read: BriefIntake, work: WorkProfile, owner: OwnerProfile,
                  denied: frozenset[str], pairs: _Pairs, cfg: dict, goals: list[str]) -> IntakeResult:
    """Merge `read` into the engagement `ed` edits, its secrets into the files written with it; of a brief merged before,
    its bans alone. `goals`: the texts of those the ledger holds."""
    doc, name = ed.doc, ed.work
    res, intake = IntakeResult(recorded=list(texts.marked.get("unasked", ()))), read if texts.fresh else BriefIntake()
    written = _Written(texts.brief)

    def scope_entries(items: list[IntakeScope], section: str) -> list[ScopeEntry]:
        out = []
        for s in items:
            if not written.name(s.value, s.commit or s.value):
                res.leave_out(f"scope.{section} {s.value} {f'at {s.commit} ' if s.commit else ''}(the brief does not name it)")
                continue
            if s.kind not in work.scope_kinds:
                res.leave_out(f"scope.{section} {s.kind}:{s.value} (kind not allowed for {name})")
                continue
            try:
                out.append(ScopeEntry(kind=s.kind, value=s.value.strip(), commit=s.commit, note="from brief.md"))
            except (ValidationError, ValueError):
                res.leave_out(f"scope.{section} {s.kind}:{s.value} (invalid)")
        return out

    outs = scope_entries(intake.scope_out, "out")
    excluded = ({e.value.lower() for e in outs} | {h.lower() for h in denied}
                | {str(e.get("value")).lower() for e in (doc.get("scope") or {}).get("out") or []})
    ins = []
    for e in scope_entries(intake.scope_in, "in"):
        if e.value.lower() in excluded:
            res.leave_out(f"scope.in {e.value} (excluded)")
        else:
            ins.append(e)
    def joined(entries: list[ScopeEntry], section: Literal["in", "out"]) -> list[str]:
        done = [(e.value, add_scope_entry(doc, e, section, work=name)) for e in entries]
        for value, how in done:
            if how not in ("added", "present"):
                res.leave_out(f"scope.{section} {value} ({how})")
        return [value for value, how in done if how == "added"]

    res.scope_out = joined(outs, "out")
    res.scope_in = joined(ins, "in")

    # a credential is offered on targets: tied to an entry that is none, no row would be told of it
    targets = {entry_value(str(e.get("value")), e.get("kind")) for e in (doc.get("scope") or {}).get("in") or []
               if e.get("kind") not in NO_TARGET}
    secrets: list[ProvidedSecret] = []
    for c in intake.credentials:
        label = (c.username or c.name or "").strip()
        if not label or not c.secret.strip():
            res.dropped.append(f"credential {label or '?'} (no label or secret)")
            continue
        if c.secret not in texts.brief or (c.username and not written.phrase(c.username)):
            res.dropped.append(f"credential {label} (not stated verbatim in the brief)")
            continue
        secrets.append(ProvidedSecret(c.type, label, c.secret, c.use,
                                      tuple(t for t in map(entry_value, c.targets) if t in targets) or None))
    if secrets:
        ed.secrets = provide(doc, secrets)
        known = {(p.label, p.type): p.ref for p in Engagement.model_validate(doc).roe.provided_credentials}
        res.creds = [known[(s.label, s.type)] for s in secrets]
    eng, kept = Engagement.model_validate(doc), {s.secret for s in secrets}
    unkept = [c.secret for c in read.credentials if c.secret not in kept and len(c.secret) >= MIN_LITERAL_SECRET]

    def shown(text: str) -> str:
        """`text` without its secrets: the provided ones as their references, every other apparent one redacted."""
        return redact_secret_text(_provided_as_refs(d, eng, text, unkept, ed.secrets), REDACTED_SECRET)

    # on the brief without its secrets: its sentences go into the file and to the operator's gate
    roe, said = doc.get("roe") or {}, _Written(shown(texts.brief))
    stood = len(roe.get("prohibited") or [])
    _merge_techniques(roe, intake.roe, said, shown, pairs, res)
    # a ban on a part of a kind of step refuses nothing, so the sessions are told it in its words
    partly = [said.source(shown(i.sentence.strip())) for i in intake.settings if i.key == "roe.refused" and not i.whole]
    if told := [s for s in dict.fromkeys(partly) if s and s not in (roe.get("prohibited") or ()) and ("roe.prohibited", s) not in pairs.all]:
        roe["prohibited"] = [*(roe.get("prohibited") or ()), *told]
        res.roe = [*dict.fromkeys([*res.roe, "prohibited"])]
        for s in told:
            pairs.add("roe.prohibited", s, s)
    _merge_roe(roe, intake.roe, name, work, written, said, pairs, res)
    _merge_order(doc, intake.order, intake.first, written, res)
    judged = replace(texts, bans=(*texts.bans, *(roe.get("prohibited") or [])[stood:]))
    _merge_bans(roe, read.bans, judged.bans, scan_in_force(Engagement.model_validate(doc), owner).never, said, shown, pairs, res)
    res.stamp = judged.stamp
    if roe or texts.fresh:
        doc["roe"] = roe
    live = _Written(_own(said.brief))
    words = [(f"roe.{kind}", text, sentence, False) for kind in WORDS for text, sentence, *_ in _in_its_words(kind, getattr(intake, kind), live, shown, res)]
    _merge_settings(d, ed, [*((i.key, i.value, i.sentence, i.whole) for i in intake.settings), *words], said, shown, pairs, cfg, res)
    roe = ed.doc.get("roe") or {}
    # what the sessions read whole in the rules of engagement is no order too
    held = {*(roe.get("allowed") or ()), *(roe.get("prohibited") or ()), *(r.get("sentence") for r in roe.get("refused") or ())}
    orders = [x for kind in ("conduct", "hints") for x in _in_its_words(kind, getattr(intake, kind), live, shown, res)]
    res.told, res.laid = [x for x in orders if x.sentence not in held], live.laid
    now = (Engagement.model_validate(ed.doc), [g.text for g in intake.goals] + goals, listed_endpoints(d))
    names = {(HELD, s) for s in map(said.source, map(shown, intake.held)) if s and [*named(s, *now)]}
    pairs.all |= names
    terms = (intake.credentials, intake.scope_in, intake.scope_out, intake.order, intake.first, intake.goals, intake.settings,
             intake.bans, *(v for _, v in intake.roe))
    if texts.fresh and any(not p.level for p in live.laid.parts) and not (words or orders or names or any(terms)):
        raise EngagementError("it brings no sentence of brief.md")
    if rest := texts.brief[len(texts.part):]:
        res.unread = shown(next(_sentences(rest), rest.strip()))[:UNREAD_MAX]
    return res


UNREAD_MAX = 200        # characters shown of the sentence or heading nothing was read from on


def _merge_bans(roe: dict, read: Sequence[IntakeBan], bans: Sequence[str], never: Sequence[str], brief: _Written,
                shown: Callable[[str], str], pairs: _Pairs, res: IntakeResult) -> None:
    """Merge the bans `read` against the pipelines into `roe`: one that forbids a pipeline whole adds it to the list in
    force (`never`), once for each pair of the two; any other is the operator's (`IntakeResult.unclear`)."""
    listed, words = _Written("\n\n".join(bans)), terms().runs
    forbids: dict[str, list[str]] = {}
    doubts: list[tuple[str, list[str]]] = []
    for ban in read:
        text = shown(ban.sentence.strip())
        # the sentence it was read from names the ban, however much of it a reading quotes
        source = brief.source(text) or listed.source(text)
        new = [p for p in dict.fromkeys(ban.pipelines) if source is None or pairs.new(p, source)]
        if source is not None and ban.whole:
            forbids[source] = [*dict.fromkeys([*forbids.get(source, []), *new])]
        else:
            doubts.append((f'"{source}"' if source else f'"{text}", which the model wrote and no text may hold,', new))
    joined = [p for p in dict.fromkeys(p for names in forbids.values() for p in names) if p not in never]
    if joined:
        roe["scan"] = {**(roe.get("scan") or {}), "never": [*never, *joined]}
        res.roe.append("scan.never")
    for sentence, names in forbids.items():
        if names:
            res.never.append(f'{", ".join(names)} by "{sentence}"')
            pairs.all.update((p, s) for p in names for s in (sentence, *filter(_Written(sentence).phrase, bans)))
            pairs.brought("roe.scan.never", sentence, names)
    for text, names in doubts:
        if left := [p for p in names if p not in (*never, *joined)]:
            res.unclear.append(f"{text} may forbid {', '.join(f'{p} ({words.get(p, p)})' for p in left)}")


WORDS = ("about", "rating", "delivery")         # the lists of `roe` that hold sentences of the brief


def _uses(sentence: str, over: Sequence[str], context: str, entries: Sequence[str]) -> tuple[str, list[str]]:
    """Which of `sentence` and the lines `over` it, the nearest first, holds `context` (`sentence` when none does), and which
    names each of `entries` ('' when none does)."""
    near = [_Written(x) for x in (sentence, *reversed(over))]
    return (next((w.brief for w in near if not context or w.phrase(context)), sentence),
            [next((w.brief for w in near if w.name(e)), "") for e in entries])


def _in_its_words(kind: str, words: Iterable[IntakeWords], brief: _Written, shown: Callable[[str], str], res: IntakeResult) -> list[Told]:
    """What is recorded of each item of `words`, read as `kind`: the sentence it was read from, with the line over it that
    holds the item's context before it. One that no sentence gives is dropped."""
    out = []
    for word in words:
        read, context = shown(word.sentence.strip()), shown(word.context.strip().strip("#*: "))
        if (sentence := brief.source(read)) is None:
            res.dropped.append(f'{kind} "{read}" (no sentence of the brief gives it)')
            continue
        entries = word.entries if isinstance(word, IntakeOrdered) else []
        # where it stands more than once, the place that names what it is about
        places = [_uses(sentence, over, context, entries) for over in brief.laid.where(sentence).values()]
        before, naming = max(places, key=lambda x: (all(x[1]), x[0] != sentence))
        if not all(naming):
            entries = naming = []
        parted = " " if before.rstrip("*_")[-1:] in (*".:!?",) else ": "
        out.append(Told(sentence if before == sentence else f"{before}{parted}{sentence}", sentence,
                        tuple(x for x in dict.fromkeys((before, *naming)) if x != sentence), tuple(entries)))
    return out


def _merge_settings(d: Path, ed: EngagementEdit, read: Iterable[tuple[str, str, str, bool]], brief: _Written,
                    shown: Callable[[str], str], pairs: _Pairs, cfg: dict, res: IntakeResult) -> None:
    """Set in the document of `ed` each setting of `read` (its key, value and sentence, and `IntakeSetting.whole`) that a sentence
    of the brief holds and the settings' own check takes. A list gains the value; another value the file holds stands."""
    def tried(key: str, value: str, sentence: str) -> tuple[dict, list[Any]]:
        """The document with the value, and what a list gained by it."""
        now, listed = effective_of(d, ed.doc, cfg, ed.pair, ed.secrets).get(key), SPECS[key].kind == "list"
        given = {"step": value, "sentence": sentence} if key == "roe.refused" else value if listed else parse_value(key, value)
        if listed:
            given = [*now.value, *([given] if given not in now.value else [])]
        elif now.origin == "engagement" and now.value != given:
            raise SettingError(f"engagement.yaml holds {now.value}, which stands")
        elif (key, value) == ("roe.depth", "testing") and now.value != given:          # S3: a model's reading starts no testing
            raise SettingError("only you turn the depth to testing: `magi set roe.depth testing`")
        doc = changed(ed.doc, {key: given}, cfg=cfg, eng_dir=d, pair=ed.pair)
        return doc, [x for x in value_at(doc, SPECS[key].path) if x not in now.value] if listed else []

    for key, value, quoted, whole in read:
        value, sentence, told = value.strip(), brief.source(shown(quoted.strip())), key.removeprefix("roe.") in WORDS
        what, leave = f"{key} {shown(value)}", res.dropped.append if told else res.leave_out       # what only tells asks nobody
        if sentence is None or shown(value) != value or not brief.writes(key, value, sentence):
            leave(f"{what} (the brief does not write it so)")
        elif key == "roe.refused" and not whole:
            res.dropped.append(f'{what} ("{sentence}" forbids a part of these steps, which the sessions are told in its words)')
        elif pairs.new(key, sentence):
            try:
                doc, gained = tried(key, value, sentence)
            except (SettingError, EngagementError) as e:
                leave(f'{what} by "{sentence}" ({e})')
                continue
            pairs.add(key, sentence, *gained, moved=(moved := doc != ed.doc))
            ed.doc = doc
            if moved and told:
                res.words.append(key)
            elif moved:
                res.settings.append(f'{what} by "{sentence}"')


def _merge_techniques(roe: dict, read: Any, written: _Written, shown: Callable[[str], str], pairs: _Pairs, res: IntakeResult) -> None:
    """Merge the techniques read as allowed and prohibited, each as the sentence of the brief it was read from. One tied
    to no sentence is kept when it prohibits, which only restricts, and left out when it allows."""
    for key in ("allowed", "prohibited"):
        was, name = list(roe.get(key) or []), f"roe.{key}"
        kept: dict[str, list[str]] = {}         # what is recorded, with the readings it is recorded otherwise than
        for rule, reading in {shown(x): x for x in (" ".join(_sentences(quoted)) for quoted in getattr(read, key))}.items():
            if not rule:
                continue
            if source := written.source(rule):
                if rule not in was and not pairs.new(name, source):
                    res.dropped.append(f'{name} "{rule}" (set by "{source}" before, and not again)')
                    continue
                pairs.add(name, source, rule if written.phrase(rule) else source, moved=rule not in was)
            if rule in was:
                continue
            if sentence := rule if written.phrase(rule) else source:
                kept.setdefault(sentence, []).extend([f'"{rule}"'] if sentence != reading else [])
                continue
            sentence, _ = written.closest(rule)
            why = (f'roe.{key} "{rule}" (the model wrote this rule and the brief may not hold it: '
                   + (f'its closest sentence is "{sentence}")' if sentence else "no sentence of it is close)"))
            if key == "allowed":
                res.leave_out(why)
            else:
                kept[rule] = []
                res.record(why)
        new = {rule: readings for rule, readings in kept.items() if rule not in was}
        for rule, readings in new.items():
            if readings:
                res.record(f'roe.{key} "{rule}" (the brief\'s own words, any secret in them taken out, which the model read '
                           f'as {", ".join(readings)})')
        if new:
            roe[key] = [*was, *new]
            res.roe.append(key)


def _merge_roe(roe: dict, read: Any, name: str, work: WorkProfile, written: _Written, said: _Written, pairs: _Pairs,
               res: IntakeResult) -> None:
    """Merge the other rules of engagement. A list gains what the brief writes. A rate, a window or blackouts are set
    where the file holds none; one it holds is never replaced. `said`: the brief without its secrets."""
    for key in ("ineligible", "contacts", "egress_allow"):
        cur = list(roe.get(key) or [])
        add = [v for v in dict.fromkeys(" ".join(x.split()) for x in getattr(read, key)) if v and v not in cur]
        if add and key in per_finding_fields(Roe) and work.per_finding is None:
            res.dropped.append(per_finding_only(f"roe.{key}", name))
            continue
        kept = []
        for v in add:
            source = said.source(v) or v
            if not (written.name(v) and _is_egress(v) if key == "egress_allow" else written.phrase(v)):
                res.leave_out(f"roe.{key} {v} (the brief does not write it so)")
            elif pairs.new(f"roe.{key}", source):
                pairs.add(f"roe.{key}", source, v)
                kept.append(v)
        if kept:
            roe[key] = cur + kept
            res.roe.append(key)
    held = Roe.model_validate({k: roe[k] for k in ("rate_limit_rps", "window", "blackout") if k in roe})
    states: dict[str, Callable[[_Written, Any], bool]] = {"rate_limit_rps": _Written.rate, "window": _Written.times, "blackout": _Written.times}
    for key, written_so in states.items():
        val, was = getattr(read, key), getattr(held, key)
        if not val:
            continue
        dumped = read.model_dump(mode="json", exclude_none=True)[key]
        stated: dict[str, list[Any]] = {}       # each sentence that states it, with the blackouts it does
        rules: list[tuple[Any, Any]] = [*zip(val, dumped, strict=True)] if isinstance(val, list) else [(val, None)]
        for rule, item in rules:
            for s in said.stating(rule):
                stated.setdefault(s, []).extend([item] if item else [])
        sources = stated or {_as_text(val): []}
        same = val == was or not any(pairs.new(f"roe.{key}", s) for s in sources)
        if not same and was:
            res.leave_out(f"roe.{key} {_as_text(val)} (engagement.yaml holds {_as_text(was)}, which stands)")
        elif not same and not written_so(written, val):
            res.leave_out(f"roe.{key} {_as_text(val)} (the brief does not write it so)")
        else:
            for s, items in sources.items():
                pairs.add(f"roe.{key}", s, *items, moved=bool(stated) and not same)
            if not same:
                roe[key] = dumped
                res.roe.append(key)


def _merge_order(doc: dict, order: list[IntakeOrder], first: list[str], written: _Written, res: IntakeResult) -> None:
    """Set the brief's order, source code and priority on `doc`'s scope.in entries. An item is left out when the brief
    or scope.in does not hold a value it names, or when the document cannot stand with it (`order_problems`)."""
    # a value that a target and an entry that is none both hold is the target's: the later entry wins
    entries = {entry_value(str(e.get("value")), e.get("kind")).lower(): e
               for e in sorted((doc.get("scope") or {}).get("in") or [], key=lambda e: e.get("kind") not in NO_TARGET)}

    def listed(value: str) -> str:
        """`value` as the scope.in entry it names is admitted; as the brief writes it when scope.in holds none."""
        e = entries.get(entry_value(value).lower())
        return entry_value(value) if e is None else entry_value(str(e.get("value")), e.get("kind"))

    def refused(e: dict, key: str, value: str | list[str] | bool) -> str:
        """`key` of entry `e` set to `value`; when the document cannot stand so, `e` as it was and why."""
        was = dict(e)
        e[key] = value
        why = "; ".join(order_problems(Engagement.model_validate(doc)))
        if why:
            e.clear()
            e.update(was)
        return why

    for o in order:
        v, after = listed(o.value), [listed(a) for a in o.after if a.strip()]
        e = entries.get(v.lower())
        if not written.name(o.value, *o.after, o.code or o.value):
            res.leave_out(f"order {v} after {', '.join(after) or '?'}{f', source code in {o.code}' if o.code else ''} "
                          "(the brief does not name each)")
            continue
        if e is not None and o.code and o.code.strip() and not e.get("code"):
            code = listed(o.code)
            if why := refused(e, "code", code):
                res.leave_out(f"source code of {v} in {code} ({why})")
            else:
                res.order.append(f"{v} source code in {code}")
        if not after and o.code and e is not None:
            continue
        if e is None or not after or any(a.lower() not in entries or a == v for a in after):
            res.leave_out(f"order {v} after {', '.join(after) or '?'} (not scope.in values)")
            continue
        before = [entry_value(a) for a in e.get("after") or []]
        add = [a for a in after if a not in before]
        if not add:
            continue
        if why := refused(e, "after", before + add):
            res.leave_out(f"order {v} after {', '.join(add)} ({why})")
        else:
            res.order.append(f"{v} after {', '.join(add)}")
    for said in dict.fromkeys(x.strip() for x in first if x.strip()):
        v = listed(said)
        e = entries.get(v.lower())
        if e is None or not written.name(said):
            res.leave_out(f'priority "{said}" (the brief names no scope.in value for it: mark the hosts it means with '
                          "`magi scope add in <host> --first` or `magi scope import --first FILE`)")
        elif not e.get("first"):
            if why := refused(e, "first", True):
                res.leave_out(f"priority {v} ({why})")
            else:
                res.first.append(v)
