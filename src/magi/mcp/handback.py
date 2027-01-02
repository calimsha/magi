"""The hand-back: the tool that ends a worker's assignment, with the fields `SHAPES` gives its role.

docs/architecture/worker-tools.md (The hand-back) tells who hands back what and what is refused. A refused hand-back
records nothing and does not end the turn: the worker calls again.

A text over its limit is clipped where it carries no decision (`Slot.clips`) and refused otherwise; in a wrap-up turn
every text is clipped. The secret gate reads a text whole before its clip and again after it. A refusal for length tells
the lengths of a text's paragraphs and never quotes them, since the secret gate has not read the text by then."""
from __future__ import annotations

import inspect
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Annotated, Any, Literal

from pydantic import Field

from magi.addresses import host_of
from magi.state import access as AC
from magi.state import facets as FC
from magi.state import fixtures as FX
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import leases as LS
from magi.state import obligations as OB
from magi.state import picks as PK
from magi.state import rows as RW
from magi.state.fold import handlers as HD
from magi.state.fold.findings import own_draft
from magi.state.models import FACET_IDS_MAX, NOTES_MAX, OUTCOMES_MAX, SAID_MAX, HandbackChoice, HandedWait
from magi.state.secret_gate import secret_gate, shown_cred

from . import registry
from .refusal import FormatRefused, ToolRefused

if TYPE_CHECKING:
    from magi.state import EventStore

    from .worker import WorkerContext

# Character limits: a helper's summary is its whole report to the handler; a handler's has `notes` beside it; a
# reviewer's and a reporter's point at their verdicts and documents.
HELPER_SUMMARY_MAX = 3000   # screen, scout, generator, cve
HANDLER_SUMMARY_MAX = 3000
REVIEW_SUMMARY_MAX = 2500   # reviewer, reporter
STAGE_MAX = 1000            # of `next_objective` and of `next_stop_condition`, whole in each prompt of that stage
CHOICES_MIN, CHOICES_MAX, CHOICE_MAX = 2, 6, 200    # a choice's options, and the characters of each one's words, a button
TARGET_RATIO = 0.9          # a text over its limit is asked back at this share of it: a trim of the overshoot refuses again
CLIPPED = "\n[clipped by the harness]"    # the end of a text clipped at a line break
HARD_CUT = "\n[hard cut by the harness]"  # the end of a text no line break could clip
CUT_MARK = "✂"                            # the end of a text clipped at a limit with no room for `HARD_CUT` and text
_REQUIRED = inspect.Parameter.empty
_OUTCOMES = ("your session owes what came of these logins: answer them in one record_outcome call, an entry a line. `unseen` is a full "
             "answer: it says that nobody could tell or that the login never got there, takes no right away and is not asked again. "
             "Where a right is in doubt, `refused` ends it and `opened`, `runs` or `admin` says that it holds. With no cred, a tool "
             "showed the accounts logging in: record the credential and name it in the entry, or say `unseen`")
CoverageVerdict = Literal["clean", "exhausted_budget", "exhausted_transient", "n/a"]


@dataclass(frozen=True)
class Slot:
    """One hand-back field: its parameter and, for free text, its limit in characters. Over it the harness clips a text
    that carries no decision (`clips`) and refuses any other: a cut could lose a condition at a decision's end."""
    name: str
    ann: Any
    default: Any
    doc: str
    limit: int | None = None
    clips: bool = False


def _summary(limit: int) -> Slot:
    return Slot("summary", str, _REQUIRED,
                f"What your role prompt's Hand-back section asks for, in at most {limit} characters.", limit, clips=True)


_HANDLER_NOTES = Slot("notes", str | None, None, (
    f"Memory for the next session of this target, read whole in its brief (at most {NOTES_MAX} characters; omit it to "
    "keep your last notes, give it to replace them)."), NOTES_MAX, clips=True)
_SCREEN_NOTES = Slot("notes", str | None, None, (
    f"For the next screen helper on your surface host, shown first in its assignment (at most {NOTES_MAX} characters, "
    "replacing the last helper's): the window state you left, what is open or logged in, what you tried, what to "
    "avoid."), NOTES_MAX, clips=True)

_HANDLER_SLOTS = (
    _summary(HANDLER_SUMMARY_MAX),
    _HANDLER_NOTES,
    Slot("coverage_verdict", CoverageVerdict, "n/a", (
        "clean: nothing more to find on the surface you did not confirm; exhausted_budget: a cap stopped you with "
        "hypotheses left; exhausted_transient: timeouts or resets stopped you, or a block of the target the operator "
        "left standing (a block is asked first, rules/core.md §1); n/a: none of these. It holds only for a target the "
        "ledger shows you worked (a recorded attempt, or a command, job or session line the harness ran): a verdict on "
        "a target with neither is not kept. While a declared facet, a lead or a facet an answer or a record closes is "
        "open or waiting on your target the verdict is recorded and not carried: the reply names those facets, and the "
        "verdict is carried once each is closed or ruled out. While the tunnel to your target is down, "
        "exhausted_transient is recorded and not carried either, and your stage runs again once it is up.")),
    Slot("blocked_on", str | None, None, (
        f"The access to the target you lack, in at most {SAID_MAX} characters (rules/core.md §7), or, with "
        "`choices`, the question. It replaces coverage_verdict (never both). An access is refused where the answer is "
        "already no: the gate policy denies it, or the operator answered this one `not provided`."), SAID_MAX),
    Slot("choices", list[HandbackChoice] | None, None, (
        f"With blocked_on as the question, its {CHOICES_MIN} to {CHOICES_MAX} options (rules/core.md §7), each its "
        f"words (at most {CHOICE_MAX} characters) and its effect: `go on`, the stage that starts next is told the "
        "choice, or `set aside`, the row is set aside. Omit it when blocked_on names an access.")),
    Slot("waiting_for", HandedWait | None, None, (
        "`account`, `session`, `port` or `decision`, as the reply that tells you to wait names it: next_objective "
        "(omitted: this stage again) runs once the account, leased to you, the port, booked for you, or the login turn "
        "is free, or once the gate another row opened is decided, whatever the answer; a stage that "
        "waited for a session starts with nothing leased and reads the recorded session in its brief. Each replaces "
        "coverage_verdict and blocked_on (never beside either) and nobody is asked; refused when nothing of your host "
        "will come free by itself, when it is free now, when no other row holds a port you were refused, or when no "
        "other row's gate asks about what you were refused.")),
    Slot("drafts_pending", list[str] | None, None, (
        "Your own target's unreviewed finding drafts (findings/<scope-item>-…, or one you recorded for it with "
        "record_finding): the review batch. Any other file, another target's draft included, is refused.")),
    Slot("next_objective", str | None, None, (
        f"The next stage's objective, one stage in at most {STAGE_MAX} characters (rules/core.md §7: when it is "
        "omitted)."), STAGE_MAX),
    Slot("next_stop_condition", str | None, None, (
        f"When the next stage stops, in at most {STAGE_MAX} characters. Omit it with no next_objective."), STAGE_MAX),
    Slot("next_facets", list[str] | None, None, (
        f"The ids of your row's facets the next stage works, as your brief lists them, at most {FACET_IDS_MAX}. More, "
        "or an id that is no facet of your row, is refused; a facet closed or ruled out by then is dropped, and the "
        "reply names it. Omit it with no next_objective.")),
    Slot("next_skill", str | None, None, "The next stage's skill, when it is another's (rules/core.md §7)."),
    Slot("next_refs", list[str] | None, None, ("What the next stage is given: references of next_skill, and any "
                                               "other skill whose spine it also needs, by name; another skill's reference as "
                                               "`<skill>/<name>`.")),
    Slot("next_cleanup", list[str] | None, None, (
        "The ids of the fixtures and loose ends a stage that only removes them takes (rules/core.md §7). An id not "
        "recorded on your target is refused.")),
    Slot("guardrail_blocked", bool, False, "True when a content or safety refusal stopped in-scope work."),
    Slot("next_needs_gui", bool, False, "True when the next stage needs a screen."),
    Slot("next_live", bool, False, ("True when the next stage needs the live target of the code you audit, not the "
                                    "repository in the pod (rules/core.md §7).")),
)
_HELPER_SUMMARY = (_summary(HELPER_SUMMARY_MAX),)
_SCOUT_SLOTS = (
    *_HELPER_SUMMARY,
    Slot("blocked_on", str | None, None, (
        f"What blocks you that only the operator can lift, in at most {SAID_MAX} characters (rules/core.md §1); "
        "omit it otherwise."), SAID_MAX),
    Slot("blocked_host", str | None, None, (
        "With blocked_on, the one host that began to refuse you, as the inventory or the map lists it. The harness closes "
        "it to every worker and scan, with every host that shares its CDN or an address with it; what is stored of them "
        "stays readable, and only the operator opens them again. Name none for a host that never answered.")))
_SCREEN_SLOTS = (*_HELPER_SUMMARY, _SCREEN_NOTES)
_CVE_SLOTS = (*_HELPER_SUMMARY, Slot("researched", list[str] | None, None, (
    "The label (P1) of the product your assignment lists, once you looked it up, whatever you found; left out, the "
    "product stays open for another helper. A label your list does not hold answers nothing.")))
_REVIEW_SUMMARY = (_summary(REVIEW_SUMMARY_MAX),)

# Read-only: the shapes never change while the process runs.
SHAPES: Mapping[str, tuple[Slot, ...]] = MappingProxyType({
    "handler": _HANDLER_SLOTS,
    "screen": _SCREEN_SLOTS,
    "scout": _SCOUT_SLOTS,
    "generator": _HELPER_SUMMARY,
    "cve": _CVE_SLOTS,
    **{role: _REVIEW_SUMMARY for role in ("reviewer", "reporter")},
})

if set(SHAPES) != registry.TOOLS["handback"].roles:
    raise ValueError("mcp/handback.py SHAPES and the roles mcp/registry.py declares for handback differ")

# A sentinel for "nothing": alone or followed by punctuation (`None — all done`, `N/A.`, `-:`), never a real text that
# merely starts with the word (`None of the scans finished; rerun nmap`) or a run of dashes (`-----BEGIN …`).
_NO_TEXT = re.compile(r"\s*(?:(?:none|n/a)\s*(?:$|[-–—:;.,!(])|[-–—]+\s*(?:$|[:;.,!(])).*", re.IGNORECASE | re.DOTALL)


def _stage_text(v: str | None) -> str | None:
    """A next-stage or prerequisite text as given, or None when it is empty or names nothing (a sentinel)."""
    return None if v is None or not v.strip() or _NO_TEXT.fullmatch(v) else v


def _choice(c: HandbackChoice | Mapping[str, Any]) -> dict[str, Any]:
    """One option of `choices` as its hand-back records it: its label on one line."""
    given = c if isinstance(c, HandbackChoice) else HandbackChoice(**c)
    return {**given.model_dump(), "label": " ".join(given.label.split())}


_NORMAL: dict[str, Callable[[Any], Any]] = {
    "next_objective": _stage_text,
    "next_stop_condition": _stage_text,
    "blocked_on": _stage_text,
    "blocked_host": _stage_text,
    "choices": lambda v: [_choice(c) for c in v] if v else None,
    "waiting_for": lambda v: v or None,
    "coverage_verdict": lambda v: None if v == "n/a" else v,
    "drafts_pending": lambda v: list(v or []),
    "next_refs": lambda v: list(v or []),
    "next_cleanup": lambda v: list(dict.fromkeys(v or [])),
    "next_facets": lambda v: list(dict.fromkeys(v or [])),
    "researched": lambda v: list(dict.fromkeys(x.strip().upper() for x in v or [])),
    "next_skill": lambda v: v or None,
    "guardrail_blocked": bool,
    "next_needs_gui": bool,
    "next_live": bool,
}
_INTRO = {
    "handler": "What each field is for: rules/core.md §7.",
    "screen": ("Your hand-back goes to the handler that spawned you; `notes` go to the next screen helper on your "
               "surface host."),
    "scout": "Your `summary` is your report.",
}


def summary_limit(role: str) -> int:
    """The characters `role`'s summary may hold (`SHAPES`), a handler's for a role that hands nothing back."""
    return next((s.limit for s in SHAPES.get(role, ()) if s.name == "summary" and s.limit), HANDLER_SUMMARY_MAX)


def takes(role: str, field: str) -> bool:
    """Whether `role`'s hand-back has the field `field` (False for a role with no hand-back)."""
    return any(s.name == field for s in SHAPES.get(role, ()))


def _parts(text: str) -> tuple[str, list[str]]:
    """The paragraphs of `text` (blocks between blank lines), else its lines, with the word that names them."""
    paras = re.split(r"\n[ \t]*\n", text)
    return ("paragraph", paras) if len(paras) > 1 else ("line", text.splitlines())


def _longest(text: str, n: int = 3) -> str:
    """The `n` longest paragraphs (else lines) of `text` by number and length, never their text (module docstring).
    Empty for a single line."""
    word, parts = _parts(text)
    if len(parts) < 2:
        return ""
    top = sorted(range(len(parts)), key=lambda i: -len(parts[i]))[:n]
    shown = ", ".join(f"{i + 1} ({len(parts[i])} characters)" for i in top)
    return f"; its longest {word}s: {shown}"


def _over_line(name: str, text: str, limit: int) -> str:
    target = int(limit * TARGET_RATIO)
    return (f"{name} is {len(text)} characters; the limit is {limit} — cut at least {len(text) - target} characters, "
            f"to about {target}{_longest(text)}")


def clip(text: str, limit: int) -> tuple[str, int, bool]:
    """`text`, which is over `limit`, cut to fit it with a marker at its end: at a line break where one leaves room for
    the marker, else hard. With the number of characters cut and whether the cut was hard."""
    room = limit - len(CLIPPED)
    if room > 0 and (nl := text.rfind("\n", 0, room + 1)) > 0:
        return text[:nl] + CLIPPED, len(text) - nl, False
    mark = HARD_CUT if limit > len(HARD_CUT) else CUT_MARK
    kept = text[:limit - len(mark)]
    return kept + mark, len(text) - len(kept), True


def _gate(store: EventStore, texts: Iterable[tuple[str, str]]) -> None:
    """On a ledger whose owner gates secrets, the store's secret gate on each `(field, text)` (`secret_gate`), past the
    targets' names (`EventStore.past_names`)."""
    if store.secret_gated():
        owner = store.state["engagement"]["owner"]
        for name, text in texts:
            secret_gate(owner, f"handback.{name}", text, store.past_names(text))


def _cleanup_refusal(store: EventStore, scope_item: str | None, named: list[str]) -> str | None:
    """Why the cleanup ids `named` are no `next_cleanup` of a hand-back on target `scope_item`: one is not recorded on
    it, or the ledger does not take its removal from a worker (`fixtures.removal_refusal`). None when they are."""
    mine = {x["id"]: x for x in store.state.get("cleanup", []) if scope_item and x.get("scope_item") == scope_item}
    if stray := [i for i in named if i not in mine]:
        return ("next_cleanup names only cleanup items recorded on your target (the id record_fixture or record_cleanup "
                f"replied with), not {', '.join(map(repr, stray))} — nothing was handed back: name those or leave "
                "next_cleanup out, and call handback again")
    if held := [why for i in named if (why := FX.removal_refusal(mine[i])) is not None]:
        return (f"next_cleanup names only what its stage may remove: {'; '.join(held)} — nothing was handed back: leave "
                "that out (an undecided removal is asked with gate_request(kind=\"destructive\", cleanup=<its id>) "
                "before a stage removes it) and call handback again")
    return None


def _facets_refusal(store: EventStore, scope_item: str | None, named: list[str]) -> str | None:
    """Why the facet ids `named` are no `next_facets` of a hand-back on target `scope_item`: more than its
    `handler.return` takes, or one that is no facet of the row. None when they are."""
    if len(named) > FACET_IDS_MAX:
        return (f"next_facets names at most {FACET_IDS_MAX} facets, not {len(named)} — nothing was handed back: name "
                "the ones the next stage works first and call handback again")
    held = {f.get("id") for f in FC.subjects(store.state, scope_item or "")}
    if stray := [i for i in named if i not in held]:
        return (f"next_facets names only facets of your row by the ids your brief lists, not {', '.join(stray)} — "
                "nothing was handed back: name those or leave them out, and call handback again")
    return None


def _refusing_host(store: EventStore, scope_item: str | None, named: str) -> str:
    """The host `named` as the list of hosts keys it, or the row's own host. Refused for any other text."""
    host = host_of(named)
    if host and (listed := store.ranking().get(host)) is not None:
        return listed.host
    if host and scope_item and host == RW.own_host(store.state, scope_item):
        return host
    raise ToolRefused(f"blocked_host names one host as the inventory or the map lists it, not {named[:200]!r} — nothing was "
                      "handed back: name that host, or leave blocked_host out, and call handback again")


# what comes of a verdict not carried, by why it is not
_THEN = {"held": " — it is carried once each is closed or ruled out", "support": " — this stage runs again once it is up"}


def _held(store: EventStore, scope_item: str | None, rec: Mapping[str, Any], work_calls: int) -> str:
    """Why the coverage verdict of hand-back `rec` will not be carried, for the reply; "" when it is, or none is stated.
    The return is written once the session ends, so its admission is asked here (`fold/handlers.py::uncarried`)."""
    if not (verdict := rec.get("coverage_verdict")) or not scope_item:
        return ""
    with store.borrowed() as (st, mp):
        no = HD.uncarried(st, mp, scope_item, verdict, refused=bool(rec.get("guardrail_blocked")), work_calls=work_calls)
    if no is None:
        return ""
    return f"; coverage_verdict={verdict} is recorded and not carried: {HD.uncarried_words(no)}{_THEN.get(no.why, '')}"


def _dropped(store: EventStore, scope_item: str | None, rec: Mapping[str, Any]) -> str:
    """The `next_facets` of hand-back `rec` that its next stage does not take, since nothing is owed on them, for the
    reply; "" when there are none or no next stage is named."""
    if not rec.get("next_objective") or not (named := rec.get("next_facets")):
        return ""
    with store.borrowed() as (st, mp):
        fs = FC.subjects(st, scope_item or "")
        gone = [i for i in named if FC.standing(st, scope_item or "", FC.named(fs, i) or {}, mp) not in FC.OWES]
    return f"; next_facets: {', '.join(gone)} no longer open, dropped" if gone else ""


def _wait_refusal(store: EventStore, scope_item: str | None, wait: str,
                  waits_on: Mapping[str, list[str]]) -> str | None:
    """Why a hand-back on target `scope_item` cannot wait for what `wait` names; None when it can. It may wait only for
    what comes by itself: another row gives it back, or another row's gate decides it. `waits_on`: what the session was
    refused that a wait for a decision or for a port is for, as it stands now."""
    if wait == "decision":
        return None if waits_on else (
            "waiting_for=decision waits for what another row's gate asks about, and none asks about anything you were "
            "refused — nothing was handed back: send the refused call again, it is decided as the ledger now stands; for "
            "a gate of your own row, end your turn without a hand-back")
    if wait == "port":
        return None if waits_on else (
            "waiting_for=port waits for a port that listener_request refused you because another row holds it, and no "
            "other row holds one you were refused — nothing was handed back: ask for the port you need with "
            "listener_request(port=<its number>), which books it when it is free, and go on")
    if wait == "session":
        return _session_wait_refusal(store.state, scope_item)
    st = store.state
    if scope_item is None or not LS.others(st, scope_item):
        return ("waiting_for=account waits for an account another row holds, and no test account of your host is "
                "leased to another row: none will come free — nothing was handed back: name the account you need in "
                "`blocked_on` instead and call handback again")
    if (mine := len(LS.held(st, scope_item))) >= LS.PER_ROW:
        return (f"you hold {mine} test account(s), the limit for a row: no further one is leased to it — nothing was "
                "handed back: work with those, or name what you need in `blocked_on` and call handback again")
    if free := LS.free(st, scope_item):
        return (f"a test account of your host is free now ({', '.join(shown_cred(c)[0] for c in free)}): nothing to "
                "wait for — nothing was handed back: take it with lease_account and go on")
    return None


def _session_wait_refusal(st: Mapping[str, Any], scope_item: str | None) -> str | None:
    """`_wait_refusal` for the recorded session of a single-session account: the host has none, or a login turn is free
    or the row's own (`leases.open_turn`), so the row logs in itself."""
    if not LS.single(st, scope_item):
        return ("waiting_for=session waits for the recorded session of a single-session account of your host, and it "
                "has none — nothing was handed back: name what you need in `blocked_on` and call handback again")
    if (instead := LS.open_turn(st, scope_item)) is not None:
        return f"{instead} — nothing was handed back"
    return None


def _access_refusal(store: EventStore, scope_item: str | None, blocked_on: str, no_access: bool) -> str | None:
    """Why a hand-back on target `scope_item` cannot ask for the access `blocked_on`: the gate policy denies every such
    ask (`no_access`), or the operator said no to this one. None when somebody is still to answer."""
    if no_access:
        said = "the gate policy of this engagement denies it"
    elif scope_item and GA.not_provided(store, scope_item, blocked_on):
        said = "the operator answered that it is not provided"
    else:
        return None
    return (f"blocked_on asks for an access, and {said} — nothing was handed back: record what needs the access with "
            "record_deadend, its `unless` saying what would bring it (a `judgement` `of: client` when he alone can give it), and "
            "its `facets` or `facet` what you worked (rules/core.md §9), then call handback again without blocked_on: with the work that does without the "
            "access as next_objective, or with your coverage_verdict when none is left")


def _owing(role: str, store: EventStore, scope_item: str | None, session: str) -> list[str]:
    """What a hand-back of `session` waits for, each kind under a heading of its own: the records a handler's row owes, and
    what came of the session's logins. One with no recorded credential is owed where the role can record the credential."""
    out = []
    if role == "handler" and scope_item and (left := OB.owed_by(store, scope_item)):
        out.append("your row owes these records:\n" + OB.words(left))
    if role in registry.TOOLS["record_outcome"].roles:
        with store.borrowed() as (st, mp):
            uses = AC.unanswered(st, mp, worker=session)
        records = role in registry.TOOLS["record_cred"].roles
        if lines := AC.use_lines(u for u in uses if u.cred or records and AC.nameable(u.account, AC.account_text(u._asdict()))):
            more = len(lines) - OUTCOMES_MAX
            out.append("\n".join((_OUTCOMES, *lines[:OUTCOMES_MAX], *([f"- … and {more} more"] if more > 0 else []))))
    return out


def record(role: str, given: Mapping[str, Any], store: EventStore, scope_item: str | None, session: str, *,
           obligations: bool = True, waits_on: Mapping[str, list[str]] = MappingProxyType({}),
           no_access: bool = False) -> dict[str, Any]:
    """The hand-back that `given` makes for `role`: every field of its shape, normalised (`_NORMAL`), or a refusal.
    With `obligations` False (a wrap-up turn) what is owed (`_owing`) does not refuse it: the next brief has it.
    `no_access`: the gate policy denies a handler's ask for an access."""
    shape = SHAPES[role]
    rec: dict[str, Any] = {}
    for s in shape:
        value = given[s.name] if s.default is _REQUIRED else given.get(s.name, s.default)
        rec[s.name] = _NORMAL[s.name](value) if s.name in _NORMAL else value
    texts = [(s.name, rec[s.name], s.limit) for s in shape if s.limit and isinstance(rec[s.name], str)]
    if over := [(name, text, limit) for name, text, limit in texts if len(text) > limit]:
        raise FormatRefused("texts over their limits — nothing was handed back: cut each (what the ledger holds stays "
                            "out) and call handback again\n" + "\n".join(_over_line(*o) for o in over))
    if (choices := rec.get("choices")) is not None:
        if not rec.get("blocked_on"):
            raise ToolRefused("choices are the options of the question blocked_on puts — nothing was handed back: put "
                              "the question in blocked_on, or leave choices out, and call handback again")
        if not CHOICES_MIN <= len(choices) <= CHOICES_MAX or not all(1 <= len(c["label"]) <= CHOICE_MAX for c in choices):
            raise ToolRefused(f"choices holds {CHOICES_MIN} to {CHOICES_MAX} options, each a label of 1 to {CHOICE_MAX} "
                              "characters that is not blank — nothing was handed back: correct it and call handback again")
    if (named := rec.get("blocked_host")) is not None:
        if not rec["blocked_on"]:
            raise ToolRefused("blocked_host is the host whose block blocked_on tells — nothing was handed back: say the sign "
                              "you saw in blocked_on, or leave blocked_host out, and call handback again")
        rec["blocked_host"] = _refusing_host(store, scope_item, named)
    if rec.get("blocked_on") and rec.get("coverage_verdict"):
        raise ToolRefused(f"blocked_on and coverage_verdict={rec['coverage_verdict']} exclude each other: a hand-back "
                          "blocked on an access states no verdict (the target stays open) — nothing was handed back: "
                          "keep the one that holds and call handback again")
    if (role == "handler" and rec["blocked_on"] and not choices
            and (why := _access_refusal(store, scope_item, rec["blocked_on"], no_access)) is not None):
        raise ToolRefused(why)
    if rec.get("waiting_for"):
        if beside := [k for k in ("blocked_on", "coverage_verdict") if rec.get(k)]:
            raise ToolRefused(f"waiting_for and {' and '.join(beside)} exclude each other: a hand-back that waits for a "
                              "test account, its session, a port or a decision states no verdict and asks the operator for nothing — "
                              "nothing was handed back: keep the one that holds and call handback again")
        if (why := _wait_refusal(store, scope_item, rec["waiting_for"], waits_on)) is not None:
            raise ToolRefused(why)
        if rec["waiting_for"] in ("decision", "port"):
            rec["waiting_on"] = dict(waits_on)
    drafts = rec.get("drafts_pending") or ()
    if foreign := [d for d in drafts
                   if scope_item is None or own_draft(store.state, scope_item, d, store.instances) is None]:
        raise ToolRefused(f"drafts_pending names only your own target's finding drafts (findings/<scope-item>-<what>.md, "
                          f"or one you recorded for it with record_finding), not {', '.join(map(repr, foreign))} — "
                          "nothing was handed back: leave them out (another target's draft goes in your summary) and "
                          "call handback again")
    if (named := rec.get("next_cleanup")) and (why := _cleanup_refusal(store, scope_item, named)) is not None:
        raise ToolRefused(why)
    if (named := rec.get("next_facets")) and (why := _facets_refusal(store, scope_item, named)) is not None:
        raise ToolRefused(why)
    _gate(store, [*((name, text) for name, text, _ in texts), *(("choices", c["label"]) for c in choices or ())])
    if obligations and not (rec.get("blocked_on") or rec.get("waiting_for") or rec.get("guardrail_blocked")) and (
            owing := _owing(role, store, scope_item, session)):
        # `FormatRefused`: it does not count in the session's row of refusals
        raise FormatRefused("\n".join(("nothing was handed back: answer what is listed, then call handback again", *owing)))
    return rec


def _signature(shape: tuple[Slot, ...]) -> inspect.Signature:
    return inspect.Signature([inspect.Parameter(s.name, inspect.Parameter.KEYWORD_ONLY, default=s.default,
                                                annotation=Annotated[s.ann, Field(description=s.doc)]) for s in shape],
                             return_annotation=str)


def _doc(role: str, shape: tuple[Slot, ...]) -> str:
    clipped = " or ".join(f"`{s.name}`" for s in shape if s.clips)
    return (f"Finish the assignment and END YOUR TURN. {_INTRO.get(role, 'Your `summary` is your whole hand-back.')} "
            f"Over its limit, {clipped} is recorded with its end cut off; any other text over its limit is refused: "
            "nothing is handed back until you call again corrected.")


def _clip_given(shape: tuple[Slot, ...], given: dict[str, Any], store: EventStore, *,
                every: bool) -> dict[str, tuple[int, int, bool]]:
    """Clip in `given` each text over its limit that `Slot.clips` allows, or `every` one. The clipped fields, each with
    its limit, the number of characters cut and whether the cut was hard."""
    cut: dict[str, tuple[int, int, bool]] = {}
    for s in shape:
        if s.limit and (s.clips or every) and isinstance(v := given.get(s.name), str) and len(v) > s.limit:
            # the whole text first: a clip could leave a secret's prefix, which the gate does not recognise
            _gate(store, ((s.name, v),))
            given[s.name], n, hard = clip(v, s.limit)
            cut[s.name] = (s.limit, n, hard)
    return cut


def _cut_words(cut: Mapping[str, tuple[int, int, bool]]) -> str:
    return "; ".join(f"{f} was over its limit of {limit} characters and the harness "
                     f"{'cut it hard' if hard else 'clipped it at a line break'}: {n} characters cut from its end"
                     for f, (limit, n, hard) in cut.items())


def _lapses(ctx: WorkerContext) -> str:
    """The gates, pending or decided, that lapse with the stage a handler's hand-back ends (`state.gates.lapsing`), for
    the reply; "" when there are none."""
    if ctx.role != "handler" or not ctx.scope_item:
        return ""
    st = ctx.store.state
    gone = GT.lapsing(st, ctx.scope_item, GT.stage_in_course(st, ctx.scope_item))
    return (" These gates of your stage lapse with it, unused: "
            + "; ".join(f"{g['kind']} ({g['status']}): {g['next_step']}" for g in gone) + ".") if gone else ""


def handback_tool(ctx: WorkerContext) -> Callable[..., str] | None:
    """The `handback` tool body of `ctx.role`, with that role's schema; None for a role that has no hand-back."""
    if ctx.role not in SHAPES:
        return None
    shape = SHAPES[ctx.role]

    def handback(**given: Any) -> str:
        cut = _clip_given(shape, given, ctx.store, every=ctx.wrapping_up)
        rec = record(ctx.role, given, ctx.store, ctx.scope_item, ctx.worker_id,
                     obligations=not ctx.wrapping_up, no_access=ctx.no_access,
                     waits_on=ctx.waits_on_ports() if given.get("waiting_for") == "port" else ctx.waits_on())
        if ctx.settles and not (ctx.leads_asked or ctx.wrapping_up or rec.get("blocked_on")) and (
                left := PK.unended(ctx.store.state, ctx.scope_item or "")):
            ctx.leads_asked = True
            raise FormatRefused("these leads of your host have no end yet — nothing was handed back: end each you can (a finding, a "
                                "dead end, or a dead end whose `awaits` says what it waits for), then call handback again. You are "
                                "asked once: say in the summary what is missing of one you leave open\n"
                                + "\n".join(f"- {PK.asked(f)}" for f in left))
        if ctx.wrapping_up:
            ctx.wrapup_cut.update(cut)
        ctx.handbacks.append(rec)
        if ctx.on_handback:
            ctx.on_handback(ctx.worker_id, rec)
        if cut and ctx.on_notice is not None:
            ctx.on_notice(f"hand-back of {ctx.worker_id}: {_cut_words(cut)}")
        held = _held(ctx.store, ctx.scope_item, rec, ctx.budget.work_calls)
        return (f"hand-back recorded{'; ' + _cut_words(cut) if cut else ''}{held}"
                f"{_dropped(ctx.store, ctx.scope_item, rec)}.{_lapses(ctx)} End your turn now.")
    handback.__signature__ = _signature(shape)      # type: ignore[attr-defined]  # the schema the client sees
    handback.__doc__ = _doc(ctx.role, shape)
    return handback
