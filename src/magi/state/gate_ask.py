"""How a gate is asked for, what it asks about, and what stands decided of that.

What a decision can stand on is a row of SUBJECTS. Those that a worker's own step touches are facts of its gate, each
in one written form (`subject_form`): values are compared as text, and a value covers itself alone.

Whether two asks are the same, so that no second opening is needed, is `_same`. It is no identity: a gate is named by
its row and its step (`gates.identity`).

What stands of a value is the operator's latest decision, else the gate policy's latest (`last_word`). He changes a
decision by a new one (`overruling`), and the gate decided before stays as it is. A credential's decision is read from
its account row. A decision is worded for a session by `telling`, as it stands at the head that tells it."""
from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from functools import partial
from typing import TYPE_CHECKING, Any, Literal, NamedTuple, Protocol, cast
from urllib.parse import urlsplit

from magi.clock import parse_stamp

from . import gate_table as TB
from . import gates as GT
from . import leases as LS
from .cve import CVE_ID_RE
from .models import HOST_GATES, GateFact, GateKind, gate_host, is_hostname
from .modes import ASKED_GATES, Refusals, refusal
from .rows import find
from .secret_gate import shown_cred
from .text import one_line
from .tracks import hostkey

if TYPE_CHECKING:
    from datetime import datetime

    from .store import EventStore

Decision = Literal["approved", "denied"]


@dataclass(frozen=True, slots=True)
class Subject:
    """One thing a decision of a gate can stand on, the rows it stands for and how it is worded."""
    name: str                                       # the fact of the gate that holds its values, unless `read` is given
    reach: Literal["host", "row", "every"]          # the rows a decision speaks for: its host's, itself alone, all
    # what a decision of gate `g` lets run, or bars, of the values given, in lines of text
    says: Callable[[Collection[str], Mapping[str, Any]], list[str]]
    # `turned`: the last word on it counts, and `--opening` turns it round. `row`: once the operator denied it, each
    # later gate of the row that names it waits for him. "": no later gate is held to it.
    denial: Literal["turned", "row", ""] = ""
    step: bool = False                              # a worker's own step names it, in a written form (`subject_form`)
    policy: GateKind | None = None                  # a kind the gate policy rules its gate under, beside the gate's own
    his: bool = False                               # the operator's word alone stands: the policy's is that one gate's
    shared: bool = False                            # another row within its reach waits for the gate that asks about it
    terms: tuple[str, str] | None = None            # an approval's uses and its lapse, None for its gate's own
    until: str | None = ""                          # how its line on the operator's card ends, None for no line
    answers: TB.Options = ()                        # what approve and deny do on a gate that names it, () for its gate's own
    read: Callable[[Mapping[str, Any]], frozenset[str]] | None = None      # its values, of a gate row or an opening
    shown: Callable[[str], str] = str               # a value as a surface shows it

    def of(self, g: Mapping[str, Any]) -> frozenset[str]:
        """The values of it that gate `g`, a gate row or its opening, names."""
        return self.read(g) if self.read else _values(g, self.name)


def _values(g: Mapping[str, Any], fact: str) -> frozenset[str]:
    v = (g.get("facts") or {}).get(fact)
    return frozenset((v,)) if isinstance(v, str) and v else frozenset(map(str, v)) if isinstance(v, list) else frozenset()


def _each(words: Callable[[str, str], str]) -> Callable[[Collection[str], Mapping[str, Any]], list[str]]:
    """A `Subject.says` that gives a line for each value, worded by `words` from the value and the gate's row."""
    return lambda values, g: [words(v, _row(g)) for v in sorted(values)]


BURST, BUILD, ENDPOINT, OBJECT = "burst", "build", "endpoint", "object"      # those of a worker's own step
FIXTURE = "fixture"           # the fixtures a state change on fixtures of the row names (`state.fixtures`)
STAYS = "stays"               # the types of the objects such a gate creates that their author cannot remove
CLEANUP = "cleanup"           # the cleanup item a removal is of
CRED = "cred"                 # the credential whose account row holds the decision (`gate_table.Row.account`)
LOCKOUT = "lockout"           # the accounts past their limit on logins, each `<realm>\t<account>\t<until>`
_GOOD, _TURNED = ", for good", ", until you decide otherwise"
SUBJECTS: Mapping[str, Subject] = {s.name: s for s in (
    Subject(LOCKOUT, "every", lambda _, g: [f"every login as {account} of {realm} until {until}" for realm, account, until, _ in _lockouts(g)],
            shared=True, terms=("every login as the accounts and realm it names", "it ends at the time each names and does not extend"),
            read=lambda g: frozenset(_lockout_ends(g))),
    Subject(BURST, "host", _each(lambda v, si: burst_reach(hostkey(si), v)), "turned", step=True, policy="noise", shared=True,
            terms=GT.STANDING_FOR_GOOD, until=_GOOD),
    Subject(BUILD, "host", _each(lambda v, si: f"the build of {v} on {hostkey(si)}"), "turned", step=True, shared=True,
            terms=GT.STANDING_FOR_GOOD, until=_GOOD),
    Subject(STAYS, "host", _each(lambda v, si: stays_reach(hostkey(si), v)), "turned", policy="state-change", his=True,
            terms=GT.STANDING_FOR_GOOD, until=_TURNED),
    Subject(GT.CHECK, "every", lambda values, _: check_reach(values), "turned", terms=GT.STANDING_FOR_GOOD, until=_TURNED),
    Subject(GT.CRACK, "row", _each(lambda v, si: f"cracking {v} on {si}"), "turned", until=None,
            read=lambda g: frozenset((subject(g),)) if g.get("ask") == GT.CRACK else frozenset()),
    Subject(CRED, "every", _each(lambda v, _: f"the use of {shown_cred({'cred': v})[0]}"), "turned", until=None,
            read=lambda g: _values(g, CRED) if TB.of(g).account else frozenset(), shown=lambda v: shown_cred({"cred": v})[0]),
    Subject(ENDPOINT, "row", _each(lambda v, _: f"changes to {v}"), "row", step=True),
    Subject(OBJECT, "row", _each(lambda v, _: f"changes to {v}"), "row", step=True),
    Subject(FIXTURE, "row", _each(lambda v, _: f"the state change on fixture {v}"), "row", policy="state-change-own"),
    Subject(CLEANUP, "row", _each(lambda v, _: f"the removal of {v}"), policy="destructive",
            terms=("one removal", "it lapses once the item is resolved"), answers=TB.two(
                ("approve", "Allow", "the worker is told it may remove this one item as the card spells it, and nothing beside it"),
                ("deny", "Deny", "the item stays on the target as it is, and its removal is not asked again"))),
)}
STEP_SUBJECTS = tuple(s.name for s in SUBJECTS.values() if s.step)
# The kinds of a worker's own step, the only gates that may name STEP_SUBJECTS, and those a build runs behind.
STEP_KINDS: frozenset[str] = frozenset(TB.kinds(lambda r: r.subjects))
BUILD_KINDS: frozenset[str] = frozenset(TB.kinds(lambda r: r.subjects == "build"))
# The forms of a burst, none of which covers another: a path, not what is under or above it; the runs of one tool; and
# ANY_PATH, the request loops that name no path.
ANY_PATH = "*"
TOOL = "tool:"
_PATH = re.compile(r"/[^\s?#]*[^\s?#/]")
_TOOL_NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,31}")
_OBJECT = re.compile(r"([a-z][a-z0-9_-]{0,31})/(\S{1,128})")
_SCHEME = re.compile(r"[a-z][a-z0-9+.-]{0,15}")
ENDPOINT_MAX = 300
TOLD_CHARS = 2000             # the characters a telling keeps of a step, of an outcome and of the operator's note


class KindSpec(Protocol):
    """The asking face of a coordinator gate kind; its decision stays in `coordinator.gate_kinds`."""
    @property
    def name(self) -> str: ...
    @property
    def policy(self) -> GateKind: ...


def gate(kind: str | KindSpec, si: str, step: str, *, ask: str | None = None, host: str | None = None,
         address: str | None = None, **facts: GateFact) -> dict[str, Any]:
    """The `gate.open` of `kind` on row `si` that asks for `step`. A `KindSpec` brings its own ask name, so `ask` is
    given with a plain gate kind."""
    if not isinstance(kind, str):
        named = kind.name if kind.name != kind.policy else None
        if ask is not None and ask != named:
            raise TypeError(f"gate: ask={ask!r} conflicts with the kind spec's ask {named!r}")
        ask, kind = named, kind.policy
    return {"kind": "gate.open", "scope_item": si, "gate_kind": kind, "next_step": step,
            **({"ask": ask} if ask is not None else {}), **({"host": host} if host is not None else {}),
            **({"address": address} if address is not None else {}), **({"facts": facts} if facts else {})}


def _kind(g: Mapping[str, Any]) -> str:
    """The gate kind of an opening event or a gate row."""
    return str(g.get("gate_kind") or g["kind"])


def _row(g: Mapping[str, Any]) -> str:
    """The row of an opening event or a gate row."""
    return str(g.get("handler") or g["scope_item"])


def identity(g: Mapping[str, Any]) -> tuple[str, str]:
    """`gates.identity` of an opening event or a gate row."""
    return _row(g), str(g["next_step"])


def subject(g: Mapping[str, Any]) -> str:
    """What `g` asks about for dedupe: a crack's target, a host gate's host, an ask's `subject` fact, else its step."""
    facts = g.get("facts") or {}
    if g.get("ask") == GT.CRACK:
        return str(facts.get("target") or "")
    if _kind(g) in HOST_GATES and g.get("host"):
        return str(g["host"])
    return str(facts.get("subject") or g["next_step"])


def _named(g: Mapping[str, Any], which: Callable[[Subject], object]) -> dict[str, frozenset[str]]:
    """The values that gate `g` names of the subjects `which` holds of, by subject name."""
    return {s.name: values for s in SUBJECTS.values() if which(s) and (values := s.of(g))}


def subjects(g: Mapping[str, Any]) -> dict[str, frozenset[str]]:
    """The subjects of a worker's own step that gate `g` names."""
    return _named(g, lambda s: s.step)


def items(g: Mapping[str, Any]) -> frozenset[str]:
    """The cleanup item, or the fixtures, that gate `g` names. Once all are resolved its decision is not needed."""
    return SUBJECTS[CLEANUP].of(g) or SUBJECTS[FIXTURE].of(g)


def kinds(g: Mapping[str, Any]) -> tuple[GateKind, ...]:
    """The gate kinds that the gate policy rules gate `g` under, its own and those of its subjects. The most restrictive
    ruling holds."""
    return tuple(dict.fromkeys((cast("GateKind", _kind(g)), *(s.policy for s in SUBJECTS.values() if s.policy and s.of(g)))))


def refused(by: Refusals, g: Mapping[str, Any]) -> str:
    """`modes.refusal` of gate `g`, under any of its kinds."""
    return next(filter(None, (refusal(by, kind, g.get("ask")) for kind in kinds(g))), "")


def burst_form(path: str | None, tool: str | None = None) -> str:
    """The form of the burst a call sends: that of its guessing tool, else of the literal path it repeats, else
    ANY_PATH, as for a loop over a variable path."""
    if tool:
        return f"{TOOL}{tool.lower()}"
    return subject_form(BURST, path) if path else ANY_PATH


def burst_reach(host: str, form: str) -> str:
    """What an approval of burst form `form` on `host` lets run, and a denial bars, in words built from the form."""
    if form == ANY_PATH:
        return f"every request loop on {host} that names no path"
    if form.startswith(TOOL):
        return f"every run of {form.removeprefix(TOOL)} on {host}"
    return f"every request burst on {host} at {form}, and nothing under or above it"


def stays_reach(host: str, type_: str) -> str:
    """What the operator's decision on objects of `type_` that stay lets a row of `host` do, or bars."""
    return f"creating {type_} objects on {host} that stay there"


def check_value(digest: str, origin: str) -> str:
    """What a decision of a check stands on: the sha256 of its text, a template's or a list of requests', and one
    origin. The digest is labelled, since the secret gate refuses a bare one."""
    return f"sha256:{digest} {origin}"


def check_reach(values: Iterable[str]) -> list[str]:
    """What a decision of the checks `values` (`check_value`) lets run or bars, a line for each text."""
    on: dict[str, list[str]] = {}
    for text, _, origin in (v.partition(" ") for v in sorted(values)):
        on.setdefault(text, []).append(origin)
    return [f"the check of text {text[:19]} on {', '.join(origins)}, a template's with other values in its variables too"
            for text, origins in on.items()]


def subject_form(name: str, raw: str) -> str:
    """`raw` in the one form in which the values of subject `name` are compared, ValueError when it has none. Letter
    case counts only in a path and a query."""
    value = raw.strip() if isinstance(raw, str) else ""
    if name == BURST:
        if value == ANY_PATH or _PATH.fullmatch(value):
            return value
        low = value.lower()
        if low.startswith(TOOL) and _TOOL_NAME.fullmatch(low[len(TOOL):]):
            return low
        raise ValueError(f"burst {raw!r} is no form a request burst is gated by: a path (absolute, no query, no "
                         f"trailing slash: /login), {TOOL}<tool> for a run of a guessing tool, or {ANY_PATH} for a "
                         "request loop that names no path")
    if name == BUILD:
        if CVE_ID_RE.fullmatch(value.upper()):
            return value.upper()
        raise ValueError(f"build {raw!r} is no CVE id: CVE-YYYY-NNNN, the id of the build's directory builds/<CVE-id>/")
    if name == OBJECT:
        if (m := _OBJECT.fullmatch(value.lower())) is not None:
            return f"{m[1]}/{m[2]}"
        raise ValueError(f"object {raw!r} is no <type>/<name> of the target: a type of letters, digits, _ and - "
                         "(user, service, table, file), then its name, with no space (user/admin)")
    if name == ENDPOINT:
        return _endpoint(value, raw)
    raise ValueError(f"{name!r} is no subject: one of {', '.join(STEP_SUBJECTS)}")


def _endpoint(value: str, raw: str) -> str:
    """`subject_form` of an `endpoint`: a URL without its fragment, or `host:port`."""
    why = (f"endpoint {raw!r} is no service the step changes: a URL (https://host:port/path) or host:port, at most "
           f"{ENDPOINT_MAX} characters")
    if not value or len(value) > ENDPOINT_MAX or any(c.isspace() for c in value):
        raise ValueError(why)
    if "://" in value:
        try:
            u = urlsplit(value)
            port = u.port
        except ValueError:
            raise ValueError(why) from None
        if not _SCHEME.fullmatch(u.scheme.lower()) or not u.hostname or u.username or u.password:
            raise ValueError(why)
        host = _endpoint_host(u.hostname, why)
        netloc = f"[{host}]" if ":" in host else host
        query = f"?{u.query}" if u.query else ""
        return f"{u.scheme.lower()}://{netloc}{f':{port}' if port is not None else ''}{u.path}{query}"
    host, colon, port_text = value.rpartition(":")
    if not colon or not port_text.isdigit() or not 0 < int(port_text) < 65536:
        raise ValueError(why)
    host = _endpoint_host(host.removeprefix("[").removesuffix("]"), why)
    return f"{f'[{host}]' if ':' in host else host}:{int(port_text)}"


def _endpoint_host(raw: str, why: str) -> str:
    """The host of an endpoint in canonical form (`models.gate_host`), never a network."""
    try:
        host = gate_host(raw, dotted=False)
    except ValueError:
        raise ValueError(why) from None
    if not host or "/" in host:
        raise ValueError(why)
    return host


def endpoint_host(form: str) -> str:
    """The host an endpoint form (`subject_form`) names, as the scope check reads a bare host."""
    if "://" in form:
        return urlsplit(form).hostname or ""
    return form.rpartition(":")[0].removeprefix("[").removesuffix("]")


def _kept(text: str) -> str:
    """`text` cut to TOLD_CHARS characters, with a word on how many it has."""
    return text if len(text) <= TOLD_CHARS else f"{text[:TOLD_CHARS]}… (cut: {TOLD_CHARS} of its {len(text)} characters)"


def told(g: Mapping[str, Any], form: GT.Standing, *, who: str, used_at: int | None = None,
         outcome: str | None = None) -> str:
    """Decided gate `g` as a session is told it, on one line: `form` its standing then, `who` decided so. The gate
    policy's decision is told without what the operator's word alone stands on (`Subject.his`)."""
    if who == GT.POLICY:
        g = {**g, "facts": {k: v for k, v in (g.get("facts") or {}).items() if k not in SUBJECTS or not SUBJECTS[k].his}}
    status = "APPROVED" if form == "stands" else form.upper()
    head = f"Gate decision for your request ({g['kind']}): {status}. Step: {_kept(g['next_step'])}."
    named = sorted(items(g))
    words = "" if form == "stands" and not _permits(g) else GT.worded(
        form, "session", covers=_covers(g), at=f" at #{used_at}" if used_at else "",
        items=f"{', '.join(named)} {'is' if len(named) == 1 else 'are'}",
        who=who, barred="" if outcome else _barred(g))
    note = f" Operator note: {_kept(g['note'])}" if g.get("note") else ""
    return one_line(" ".join(x for x in (head, words, _kept(outcome or "")) if x) + note)


def _permits(g: Mapping[str, Any]) -> bool:
    """Whether a decision of gate `g` permits or bars a step. That of an operator, budget or access ask does not, and is
    told by its outcome."""
    return _kind(g) not in ASKED_GATES and _kind(g) != GT.ACCESS


def _reached(g: Mapping[str, Any]) -> list[tuple[str, str]]:
    """The lines that say what the subjects of gate `g` reach, each with how it ends on the operator's card."""
    return [(words, s.until) for s in SUBJECTS.values() if s.until is not None and (values := s.of(g)) for words in s.says(values, g)]


def _covers(g: Mapping[str, Any]) -> str:
    """What an approval of gate `g` covers, its uses and its lapse (`gates.terms`)."""
    uses, lapse = GT.terms(g)
    good, own = ("; ".join(words for words, until in _reached(g) if bool(until) is stays) for stays in (True, False))
    if GT.lapses_with_stage(g) and good:     # each subject keeps its own terms
        uses_good, lapse_good = GT.STANDING_FOR_GOOD
        return f"{good}: {uses_good}; {lapse_good}; and {own or 'the step above'}: {uses}; {lapse}"
    return f"{'; '.join(x for x in (good, own) if x) or 'the step above'}: {uses}; {lapse}"


# The facts of a gate that a session opens on a destination in a self-scoping mode (`exec/takein.py`): why the mode
# takes it in by itself, on which the gate policy approves it, or why it does not.
TAKEN = "taken"
OUTSIDE = "outside"
# The fact of a `noise` gate that lists what the refused logins of the realms its step reaches came to as it was asked.
LOCKOUT_SEEN = "lockout_seen"
# How `shown` names a gate's facts to the operator; one it does not list goes by its own name.
_LABELS: Mapping[str, str] = {
    "tool": "Tool", "packages": "Packages", "amount": "Grant", "cred": "Credential", "finding": "Finding",
    GT.ACCOUNTS: "Accounts", "cause": "Cause", "families": "Families", "shapes": "Shape", "statements": "Command",
    "machine": "Runs on", "via": "Where", "reason": "Why", GT.ENDS_WORK: "Its jobs and shells", "template": "Template", "requests": "Sends",
    "to": "Goes to", "rule": "Judges by", "given": "Its own values", "variables": "Variables", "kept": "Whole text", "lead": "Lead",
    "hosts": "Hosts", "left": "Left by the recon", "asks": "Yours to decide", "picked": "Hosts you picked", "leads": "Leads nobody settled",
    "reasons": "Why nothing starts", "facets": "Facets owed", "held": "Rows on hold", TAKEN: "Led to", OUTSIDE: "Yours because",
    "pipeline": "Pipeline", "seed": "On", "count": "Endpoints", "endpoints": "Asked for", "logins_each": "Logins at most, an endpoint",
    "logins_account": "Logins at most, an account name at one service", LOCKOUT_SEEN: "Account lockout",
    "untried": "Endpoints with no default login left to try, not asked"}
_APART = frozenset({"requests", "to", "rule", "given"})        # facts whose texts are shown one by one, lines kept
ACCOUNTS_SHOWN = 20           # the hosts the question for accounts shows, of those it names
# the lists an ask of the run rests on
_LISTS = frozenset({GT.ACCOUNTS, "hosts", "left", "asks", "picked", "leads", "reasons", "facets", "held"})
# the goals an approval of "Recon complete" declares met, each with the names of the records it is shown with
ANSWERED = "answered"
# the leads "Recon complete" shows as worth a look, each as `lead settle` takes it, then why
WORTH = "worth"
# the facts `shown` does not list by name; the step of a blocked session's ask is what it is `blocked_on`
_WORDED = frozenset({*(s.name for s in SUBJECTS.values() if s.until is not None), GT.DRIVEN, GT.GIVEN, GT.SESSION, "subject", "blocked_on", ANSWERED, WORTH})


def accounts_words(h: Mapping[str, Any]) -> str:
    """What a host holds of accounts (`models.AccountsHeld`), its login first."""
    return (f"{h['login']}; held: " + (", ".join(f"{role or 'no role'} {n}" for role, n in h["held"].items()) or "none")
            + (f"; not logged in: {', '.join(h['out'])}" if h["out"] else "") + ("; nothing short" if h["enough"] else ""))


def _fact(name: str, v: Any) -> str:
    if name == GT.ENDS_WORK:
        return "the run ends them once its session is closed; its log says when"
    if name == "amount" and isinstance(v, int | float):
        return f"${v:.2f}"
    if name == GT.ACCOUNTS:
        said = [f"{si}: {accounts_words(held)}" for si, held in v.items()]
        v = [*said[:ACCOUNTS_SHOWN], *([f"and {len(said) - ACCOUNTS_SHOWN} more"] if len(said) > ACCOUNTS_SHOWN else [])]
    return "\n".join(map(one_line, v)) if isinstance(v, list) else " ".join(str(v).split())


def shown(g: Mapping[str, Any]) -> list[dict[str, str]]:
    """What a decision of gate `g`, a gate row or its opening, covers and rests on, as the operator reads it. It is
    worded from what the gate records: the step is the asker's own words, which nothing holds to that."""
    out = [("Destination", g.get("host")), ("Address", g.get("address")),
           *(("Covers", words + until) for words, until in _reached(g)),
           *((_LABELS.get(k, k), x) for k, v in (g.get("facts") or {}).items() if k not in _WORDED and v is not None
             for x in (v if k in _APART and isinstance(v, list) else (_fact(k, v),)))]
    return [{"label": label, "value": str(value)} for label, value in out if value]


def shown_line(g: Mapping[str, Any]) -> str:
    """`shown` of gate `g` as one line of text, without the lists that an ask of the run rests on (`_LISTS`)."""
    reached = {k: v for k, v in (g.get("facts") or {}).items() if k not in _LISTS}
    return "; ".join(f"{c['label']}: {' ⏎ '.join(c['value'].split('\n'))}" for c in shown({**g, "facts": reached}))


def _barred(g: Mapping[str, Any]) -> str:
    """What stays barred by a denial of gate `g`; nothing for an ask that permits no step."""
    return f"; it stays barred: {'; '.join(words for words, until in _reached(g) if until) or 'the step above'}" if _permits(g) else ""


def telling(st: Mapping[str, Any], history: GT.History, g: Mapping[str, Any], *,
            outcome: str | None = None) -> tuple[GT.Standing, str]:
    """The standing of decided gate `g` at the head that `st` and `history` share, and its words for a session. Once
    another decision turned it round, they name nobody and leave out its note and its `outcome`."""
    form = GT.standing(st, history, g)
    if form == "pending":
        raise ValueError(f"gate on {g['handler']} {g['next_step']!r} is pending: there is no decision to tell")
    if (form == "denied") != (g["status"] == "denied"):
        return form, told({**g, "note": None}, form, who="another decision")
    used_at = history.used_at(*GT.identity(g)) if form == "used" else None
    who = GT.POLICY if history.decided_by_policy(g) else GT.OPERATOR
    return form, told(g, form, who=who, used_at=used_at, outcome=outcome)


PARKED = "parked: gate recorded"


def parked(waits: str, also: str = "") -> str:
    """The answer to a call whose gate was not decided within its wait. `also` is what the request left out, `waits`
    what the session does until the decision."""
    return f"{PARKED}.{also} {waits}"


def asked_first(g: Mapping[str, Any]) -> str:
    """What the session of a row does until gate `g`, another row's that asks about what it needs, is decided."""
    return (f"{_row(g)} asked first: the {_kind(g)} gate there is the one decided, for every row, and your request adds "
            "nothing to it. Go on with what does not need the decision, then hand back with waiting_for=\"decision\" and neither "
            "`blocked_on` nor a coverage verdict: your stage (`next_objective`, omitted: this one again) starts once it "
            "is decided, whatever the answer.")


def answered(form: GT.Standing, words: str) -> str:
    """The answer to a call whose gate was decided within its wait: the standing of the decision, then its words
    (`telling`)."""
    return f"{'approved' if form == 'stands' else form}: {words}"


def decisions(words: Iterable[str]) -> str:
    """A decisions block: each decision's words, one paragraph each."""
    return "\n\n".join(words)


def same_ask(a: Mapping[str, Any], b: Mapping[str, Any]) -> bool:
    """Whether `a` and `b` make the same `ask` about the same `subject`. Their gates may still be two."""
    return (a.get("ask"), subject(a)) == (b.get("ask"), subject(b))


def _same(a: Mapping[str, Any], b: Mapping[str, Any]) -> bool:
    if a.get("ask") or b.get("ask"):
        return same_ask(a, b)
    if _kind(a) in HOST_GATES or _kind(b) in HOST_GATES:
        return (_kind(a), a.get("host")) == (_kind(b), b.get("host"))
    if (mine := subjects(a)) or subjects(b):
        return (_kind(a), hostkey(_row(a)), mine) == (_kind(b), hostkey(_row(b)), subjects(b))
    return (_kind(a), a["next_step"]) == (_kind(b), b["next_step"])


def opened(st: Mapping[str, Any], ev: Mapping[str, Any], *, anywhere: bool = False,
           status: str | None = None) -> dict | None:
    """The open gate that asks the same as `ev` (`_same`), on its row or `anywhere`, with `status` when given."""
    si = None if anywhere else str(ev["scope_item"])
    return next((g for g in GT.of(st, si, status=status) if _same(g, ev)), None)


def asked(store: EventStore, ev: Mapping[str, Any]) -> bool:
    """Whether operator ask `ev`, however worded, is open on its row or was closed there, decided or not."""
    si, same = str(ev["scope_item"]), partial(_same, ev)
    with store.pinned():
        return opened(store.state, ev) is not None or store.projected(GT.HISTORY).decided(si, same)


def recurring(st: Mapping[str, Any], ev: dict[str, Any]) -> list[dict[str, Any]]:
    """The events of one write that put a recurring ask `ev`: none beside the same ask pending. The same ask decided and
    not yet told is closed first, as no opening sets a decided gate pending."""
    was = opened(st, ev)
    if was is None:
        return [ev]
    return [] if GT.is_pending(was) else [
        {"kind": "gate.close", "scope_item": was["handler"], "next_step": was["next_step"]}, ev]


def blocked_ask(si: str, blocked_on: str, choices: Iterable[Mapping[str, Any]] | None = None) -> dict[str, Any]:
    """What row `si`'s hand-back blocked on `blocked_on` asks: for the access it lacks or, with `choices`, for one of
    them. The step holds `blocked_on` on one line, the fact as given."""
    line = " ".join(blocked_on.split())
    if not choices:
        return gate(GT.ACCESS, si, f"access for {si}: {line}", blocked_on=blocked_on)
    return gate("operator", si, GT.choice_mark(si) + line, ask=GT.CHOICE, blocked_on=blocked_on) | {
        "options": choice_options(choices)}


def not_provided(store: EventStore, si: str, blocked_on: str) -> bool:
    """Whether the operator's last answer to what row `si`'s hand-back blocked on the access `blocked_on` asks was no."""
    step = blocked_ask(si, blocked_on)["next_step"]
    said = [r for r in GT.recorded(store, lambda h: h.rulings(handler=si)) if r.gate["next_step"] == step]
    return bool(said) and said[-1].status == "denied" and not said[-1].by_policy


def accounts_ask(held: Mapping[str, Mapping[str, Any]], given: int) -> dict[str, Any]:
    """The run's question for accounts: `held` is each host's row with what it holds, `given` how many provided
    accounts the ledger holds. Its step is fixed, so asking again with another host is the same gate."""
    return gate(GT.ACCESS, "coordinator", ACCOUNTS_STEP) | {
        "facts": {GT.ACCOUNTS: dict(held), GT.GIVEN: given},
        "options": [dict(o) for o in _ACCOUNTS]}


def cred_gates(st: Mapping[str, Any], cred: str) -> list[dict]:
    """The open `cred-use` gates that ask about credential `cred`, on any row; a denied one asks nothing. The step is
    not read: two withheld references render alike, and a corrected type changes it."""
    return [g for g in GT.of(st, kind="cred-use", status=("pending", "approved"))
            if (g.get("facts") or {}).get("cred") == cred]


HOST = "host"                 # the name `shared` holds a host gate's destination under


def shared(g: Mapping[str, Any]) -> dict[str, list[str]]:
    """What gate `g`, a gate row or its opening, asks about that its decision settles for other rows too, by subject
    name or, for a host gate's destination, under HOST."""
    return {**{name: sorted(values) for name, values in _named(g, lambda s: s.shared or s.name == CRED and _kind(g) == "cred-use").items()},
            **({HOST: [str(g["host"])]} if _kind(g) in HOST_GATES and g.get("host") else {})}


def others(st: Mapping[str, Any], si: str,
           what: Mapping[str, Collection[str]]) -> list[tuple[dict, dict[str, list[str]]]]:
    """The pending gates of other rows that ask about something of `what` (`shared`) for row `si`, each with that part
    of it. A decided one asks nothing: what its decision wrote answers every row, told to its own or not."""
    host, out = hostkey(si), []
    for g in GT.pending(st) if what else ():
        if g["handler"] == si:
            continue
        part = {name: both for name, values in shared(g).items()
                if (name == HOST or SUBJECTS[name].reach != "host" or hostkey(g["handler"]) == host)
                and (both := [v for v in values if v in what.get(name, ())])}
        if part:
            out.append((g, part))
    return out


def merged(parts: Iterable[Mapping[str, Collection[str]]]) -> dict[str, list[str]]:
    """What `parts` (`shared`) name together, by name, each value once."""
    out: dict[str, set[str]] = {}
    for part in parts:
        for name, values in part.items():
            out.setdefault(name, set()).update(values)
    return {name: sorted(values) for name, values in out.items()}


def asking(st: Mapping[str, Any], si: str, name: str, value: str) -> dict | None:
    """The open gate that asks about `value` as subject `name` for row `si`: its own, or, where a decision speaks for a
    host, a pending one of another row of that host."""
    host, s = hostkey(si), SUBJECTS[name]
    return next((g for g in GT.of(st) if value in s.of(g) and (
        g["handler"] == si or s.reach == "host" and GT.is_pending(g) and hostkey(g["handler"]) == host)), None)


def lasting(g: Mapping[str, Any]) -> dict[str, frozenset[str]]:
    """What gate `g`, a gate row or its opening, names that `--opening` turns round, by name. A credential is left out:
    its decision is read from its account row."""
    return _named(g, lambda s: s.denial == "turned" and s.name != CRED)


def rulings(history: GT.History, g: Mapping[str, Any]) -> list[GT.Ruling]:
    """The decisions that may speak of what gate `g` lasts on (`lasting`), read once for the widest reach among them:
    those of its host's gates, or of every row's."""
    reaches = {SUBJECTS[name].reach for name in lasting(g)}
    return [] if not reaches else history.rulings(host=None if "every" in reaches else hostkey(_row(g)))


class Word(NamedTuple):
    """The decision in force of a value. `by_policy`: it is the gate policy's, which the policy may decide again. `kind`: the
    kind of the gate that asked."""
    status: Decision
    by_policy: bool
    kind: str = ""

    @property
    def by(self) -> str:
        """Whose it is, in every audience's words."""
        return GT.POLICY if self.by_policy else GT.OPERATOR


def last_word(rulings: Iterable[GT.Ruling], name: str, value: str, row: str, now: str = "") -> Word | None:
    """What stands of `value` as subject `name` for row `row` among `rulings`, given in order: the operator's latest
    decision, else the gate policy's latest where that counts (`Subject.his`)."""
    s, word = SUBJECTS[name], None
    for r in rulings:
        if value not in s.of(r.gate) or s.reach == "row" and r.gate["handler"] != row or (
                r.by_policy and (s.his or word is not None and not word.by_policy)):
            continue
        # only a gate of BUILD_KINDS that is no removal's and carries no ask approves a build
        if name == BUILD and r.status == "approved" and (
                r.gate["kind"] not in BUILD_KINDS or r.gate["ask"] or CLEANUP in r.gate["facts"]):
            continue
        # a lockout's decision speaks until the end it names
        if name == LOCKOUT and ((at := parse_stamp(now)) is None or _lockout_ends(r.gate)[value] <= at):
            continue
        word = Word(r.status, r.by_policy, r.gate["kind"])
    return word


def stands(history: GT.History, name: str, value: str, row: str, now: str = "") -> Word | None:
    """The last word on `value` as subject `name` for row `row`, within the subject's reach. `now` is a lockout's."""
    reach = SUBJECTS[name].reach
    return last_word(history.rulings(handler=row if reach == "row" else None, host=hostkey(row) if reach == "host" else None),
                     name, value, row, now)


# ---------------------------------------------------------------- a bounded lockout decision

def lockout_values(pairs: Iterable[tuple[str, str, str]]) -> list[str]:
    """The `LOCKOUT` fact of the (realm, account, until) `pairs`."""
    return sorted(f"{realm}\t{account}\t{until}" for realm, account, until in pairs)


def lockout_key(realm: str, account: str) -> str:
    """The value of subject LOCKOUT for `account` of `realm`, whose letter case does not count."""
    return f"{realm}/{account}".casefold()


def _lockouts(g: Mapping[str, Any]) -> Iterator[tuple[str, str, str, datetime]]:
    """Each (realm, account, until, `until` as a time) the `LOCKOUT` fact of gate `g` names, as recorded."""
    for x in sorted(_values(g, LOCKOUT)):
        parts = x.split("\t")
        if len(parts) == 3 and all(parts) and (at := parse_stamp(parts[2])) is not None:
            yield parts[0], parts[1], parts[2], at


def _lockout_ends(g: Mapping[str, Any]) -> dict[str, datetime]:
    """When what gate `g` says of each account it names (`lockout_key`) ends."""
    return {lockout_key(realm, account): at for realm, account, _, at in _lockouts(g)}


def lockout_pending(st: Mapping[str, Any], accounts: Iterable[tuple[str, str]], now: str) -> dict | None:
    """The pending noise gate of any row that asks about each (realm, account) of `accounts` until some time after `now`."""
    if (current := parse_stamp(now)) is None:
        return None
    want = {lockout_key(realm, account) for realm, account in accounts}
    return next((g for g in GT.of(st, kind="noise", status="pending")
                 if want <= {key for key, at in _lockout_ends(g).items() if at > current}), None)


def words(g: Mapping[str, Any], rulings: Sequence[GT.Ruling]) -> dict[tuple[str, str], Word | None]:
    """The `last_word` on each thing gate `g` lasts on (`lasting`), by name and value."""
    return {(name, v): last_word(rulings, name, v, _row(g)) for name, values in lasting(g).items() for v in sorted(values)}


def denials(stands: Mapping[tuple[str, str], Word | None], host: str) -> str:
    """Who denied which of the things of `stands` (`words`) on `host`; "" when none is denied."""
    by: dict[str, list[str]] = {}
    for (name, v), word in stands.items():
        if word is not None and word.status == "denied":
            by.setdefault(word.by, []).append(f"{name} {v}")
    return "; ".join(f"{who} denied the {', '.join(what)} on {host}" for who, what in by.items())


def cred_set(kind: str, cred: str, status: Decision) -> dict[str, Any]:
    """The `account.set` that a decision `status` on a gate of `kind` writes on credential `cred`."""
    return {"kind": "account.set", "cred": cred, **dict.fromkeys(TB.TABLE[kind].account[status], status)}


def _on_row(st: Mapping[str, Any], cred: str) -> Word | None:
    """What stands of credential `cred` on its account row. The policy does not decide it again, so the word counts as
    the operator's whoever decided it."""
    row = find(st["cred_approvals"], "cred", cred) or {"cred": cred}
    status: Decision | None = ("denied" if LS.denied(st, row) else
                               "approved" if LS.status(st, row) == "approved" else None)
    return None if status is None else Word(status, by_policy=False)


def turnable(g: Mapping[str, Any]) -> dict[str, frozenset[str]]:
    """What gate `g` names that `--opening` turns round, by name: what it lasts on (`lasting`), and a credential."""
    return _named(g, lambda s: s.denial == "turned")


def _in_force(st: Mapping[str, Any], g: Mapping[str, Any],
              rulings: Sequence[GT.Ruling]) -> dict[tuple[str, str], Word | None]:
    """The decision in force of each thing gate `g` names that `--opening` turns round, by name and value. `rulings` are
    those that `rulings` gives for `g` at the head of `st`."""
    return {**words(g, rulings), **{(CRED, v): _on_row(st, v) for v in SUBJECTS[CRED].of(g)}}


def turns(st: Mapping[str, Any], g: Mapping[str, Any],
          rulings: Sequence[GT.Ruling]) -> dict[tuple[str, str], Decision | None]:
    """The status of each decision `_in_force` finds."""
    return {key: word and word.status for key, word in _in_force(st, g, rulings).items()}


def lifted(st: Mapping[str, Any], g: Mapping[str, Any], rulings: Sequence[GT.Ruling]) -> bool:
    """Whether denied gate `g` bars nothing any more: every subject it names is one that `--opening` turns round, and an
    approval stands of each."""
    turned = turns(st, g, rulings)
    return bool(turned) and not _named(g, lambda s: s.denial != "turned") and all(status == "approved" for status in turned.values())


def deniable(g: Mapping[str, Any]) -> dict[str, frozenset[str]]:
    """What an operator's denial of gate `g` stands on, by name."""
    return _named(g, lambda s: s.denial)


def denial_stands(st: Mapping[str, Any], history: GT.History, g: Mapping[str, Any]) -> bool:
    """Whether an operator's denial stands on something gate `g` names: the decision in force where `--opening` turns it
    round, else any denial of it on that row, however old. The gate policy decides no such gate."""
    if any(word is not None and word.status == "denied" and not word.by_policy
           for word in _in_force(st, g, rulings(history, g)).values()):
        return True
    own = _named(g, lambda s: s.denial == "row")
    return bool(own) and any(r.status == "denied" and not r.by_policy
                             and any(values & SUBJECTS[name].of(r.gate) for name, values in own.items())
                             for r in history.rulings(handler=_row(g)))


# What the step of the gate `overruling` opens says of the decision it changes, by the status it records.
_OVERRULES: Mapping[Decision, str] = {"denied": "the operator ends the standing approval opened at",
                                      "approved": "the operator allows again what was denied at the opening"}


def settled(ask: Mapping[str, Any], status: Decision, note: str | None,
            beside: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """The events of a decision made without asking, for one write: the opening `ask`, its decision, what that writes
    `beside` it, and the gate's close."""
    at = {"scope_item": ask["scope_item"], "next_step": ask["next_step"]}
    return [dict(ask), {"kind": "gate.decide", **at, "status": status, "note": note}, *beside, {"kind": "gate.close", **at}]


def overruling(g: Mapping[str, Any], opening: int, status: Decision, turned: Mapping[str, Collection[str]],
               note: str | None) -> list[dict[str, Any]]:
    """The events, for one write, by which the operator's `status` replaces the decision of gate `g` on what `turned`
    names. Its step names `opening`, the position of `g`'s, so it is a gate of its own and `g` stays as it is."""
    si, crack = str(g["handler"]), g.get("ask") == GT.CRACK
    step = f"{_OVERRULES[status]} #{opening}: {g['next_step']}"
    facts: dict[str, GateFact] = {k: [x for x in v if x in turned[k]] if k in turned and isinstance(v, list) else v
                                  for k, v in g["facts"].items() if crack or k in turned}
    return settled(gate(str(g["kind"]), si, step, ask=GT.CRACK if crack else None) | {"facts": facts}, status, note,
                   (cred_set(str(g["kind"]), v, status) for v in sorted(turned.get(CRED, ()))))


def crack_pending(st: Mapping[str, Any], row: str, targets: Collection[str]) -> bool:
    """Whether a pending crack gate on `row` names any of `targets` exactly."""
    return any(g.get("ask") == GT.CRACK and subject(g) in targets
               for g in GT.of(st, row, kind="operator", status="pending"))


# ---------------------------------------------------------------- an ask's options

# What picking a blocked hand-back's choice does to its row (`HandbackChoice.effect`).
GO_ON, SET_ASIDE = "go on", "set aside"
CHOICE_STATUS: Mapping[str, Decision] = {GO_ON: "approved", SET_ASIDE: "denied"}
_CHOICE_EFFECT = {GO_ON: "the row's next session is told this choice",
                  SET_ASIDE: "the row is set aside, as /defer does"}
# The question for accounts (`accounts_ask`): its step and its two options
ACCOUNTS_STEP = ("Two accounts of each role are needed on a host with a login to test access control between them, and "
                 "the hosts named hold fewer")
_ACCOUNTS = TB.two(
    ("provided", "provided", ("each host the accounts in engagement.yaml reach goes on with them; the hosts still short "
                              "may be asked about once more, together")),
    ("not-provided", "not provided", ("access control between accounts stays untested on these hosts and on any found "
                                      "later: nothing asks again, and the report names each")))


def name_of(g: Mapping[str, Any]) -> str:
    """The ask name of an opening event or a gate row: its `ask`, else its gate kind."""
    return str(g.get("ask") or _kind(g))


def options(g: Mapping[str, Any]) -> list[dict[str, Any]] | None:
    """The options the store writes on opening `g` when it records none of its own. A new host's `vhost` is offered for
    a name alone, and a worker's checkpoint offers none."""
    row = TB.of(g)
    if row.name == "checkpoint" and _row(g) != "coordinator":
        return None
    named = row.name != "new-host" or is_hostname(g.get("host"))
    return [dict(o) for o in row.options if named or o["id"] != "vhost"] or None


def answers(g: Mapping[str, Any]) -> list[dict[str, Any]]:
    """What the operator may answer gate `g` with: the options it offers, else `approve` and `deny`, each with what it
    does on a gate of its kind and whether its word says that (`plain`)."""
    named = next((s.answers for s in SUBJECTS.values() if s.answers and s.of(g)), ())
    return [{**a, "plain": a["id"] in TB.PLAIN} for a in g.get("options") or named or TB.of(g).answers]


def choice_options(choices: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """A blocked hand-back's `choices` as options, numbered from 1 in order."""
    return [TB.option_row(str(n), str(c["label"]), f"{c['effect']}: {_CHOICE_EFFECT[c['effect']]}",
                          CHOICE_STATUS[c["effect"]]) for n, c in enumerate(choices, 1)]


def option_key(oid: str) -> str:
    """An option as the operator names it (its id or its label), in the one form `option` compares."""
    return " ".join(oid.split()).lower()


def option(g: Mapping[str, Any], oid: str | None) -> dict[str, Any] | None:
    """Gate `g`'s option whose id is `oid`, else the only one whose label it is: a label that several share names
    none."""
    if oid is None:
        return None
    key = option_key(oid)
    offered = list(g.get("options") or ())
    if (by_id := next((o for o in offered if o["id"] == key), None)) is not None:
        return by_id
    labelled = [o for o in offered if o["label"].lower() == key]
    return labelled[0] if len(labelled) == 1 else None


def of_status(g: Mapping[str, Any], status: str) -> list[dict[str, Any]]:
    """Gate `g`'s options that record `status`."""
    return [o for o in g.get("options") or () if o["status"] == status]


def chosen(g: Mapping[str, Any]) -> dict[str, Any] | None:
    """The option decided gate `g`'s decision picked (its `choice`), None when it names none."""
    return option(g, g.get("choice"))


def options_line(g: Mapping[str, Any]) -> str:
    """Gate `g`'s options as a refusal or a card lists them: `<id> (<label>): <effect>` each."""
    return "; ".join(f"{o['id']}" + (f" ({o['label']})" if o["label"] != o["id"] else "") + f": {o['effect']}"
                     + (" — needs your text" if o.get("note") else "") for o in g.get("options") or ())
