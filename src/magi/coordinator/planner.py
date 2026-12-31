"""The planner as a run and `magi turns` call it: the brief intake and the turns of the planner's session.

`intake` is one call with no tools, whose answer is JSON held to a schema. It moves down the planner's chain when a
binding gives no answer.

`turn` runs one turn of the session (`turns.turn`) with what whoever runs it wired in. The run's coordinator runs the
turns while it answers, and `Outside` those that the operator's messages open otherwise. This module decides how long a
binding that refused is passed over (`RefusedBindings`). docs/architecture/sessions.md ("The planner's session") tells
the rest."""
from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any, Protocol

import yaml
from pydantic import BaseModel, ValidationError

from magi.config.schema import planner_session
from magi.engagement import threads as TH
from magi.engagement.intake import BriefIntake
from magi.engagement.layout import live_run
from magi.engagement.loader import catalogue
from magi.engagement.models import Engagement
from magi.engagement.profile import OwnerProfile, WorkProfile
from magi.runtime import health
from magi.runtime.base import DriverError, SessionEvent, TurnRefused
from magi.runtime.ending import Ending
from magi.state import EventStore

from . import policy as P
from . import thread as PT
from . import turns as TU
from .capacity import Capacity
from .chain import ChainWalk, Failed
from .commands import admit_held
from .lock import CoordinatorLock, CoordinatorLocked


class Planner(Protocol):
    async def intake(self, eng: Engagement, work: WorkProfile, owner: OwnerProfile, brief: str) -> BriefIntake | None: ...
    async def turn(self, cause: TU.Wake | TU.Said) -> TU.Turned: ...


def extract_json(text: str) -> Any:
    """The first fenced JSON object of a model's answer, else the first one in its prose."""
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    cand = m.group(1) if m else None
    if cand is None:
        start = text.find("{")
        if start < 0:
            raise ValueError("no JSON object in the answer")
        depth, in_str, esc = 0, False, False
        for i, ch in enumerate(text[start:], start):
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    cand = text[start:i + 1]
                    break
        if cand is None:
            raise ValueError("unterminated JSON object")
    return json.loads(cand)


def _schema_hint(model: type[BaseModel]) -> str:
    return json.dumps(model.model_json_schema(), separators=(",", ":"))


def _cut_over_length(data: Any, e: ValidationError) -> list[str] | None:
    """Cuts each string of `data` that is over its field's `max_length` and names the fields. None, with `data` left as
    it is, when `e` has any other error."""
    errors = e.errors()
    if any(err["type"] != "string_too_long" for err in errors):
        return None
    cut: list[str] = []
    for err in errors:
        *path, last = err["loc"]
        node = data
        for k in path:
            node = node[k]
        node[last] = node[last][: int((err.get("ctx") or {})["max_length"]) - 1] + "…"
        cut.append(".".join(str(k) for k in err["loc"]))
    return cut


HOLD_TURNS = 5       # the turn after its refusal that asks a binding again
REFUSALS_MAX = 2     # the refused turns after which a binding is passed over for the rest of the run


class RefusedBindings:
    """The bindings passed over after a safeguard refused a turn, with those of their model family: by the next
    `HOLD_TURNS` - 1 turns, and after `REFUSALS_MAX` refused turns by every later one of the run."""

    def __init__(self) -> None:
        self._at: dict[str, int] = {}              # binding -> the turn whose refusal holds it
        self._refused: dict[str, int] = {}         # binding -> how many turns of this run its family refused
        self._passed: set[str] = set()             # the bindings the turn in course passed over
        self._n = 0                                # turns begun this run
        self._on: str | None = None                # the binding the last turn answered on (None: none did)
        self._failed: dict[str, str] = {}          # binding -> how it failed the last turn

    def _stuck(self, b: str) -> bool:
        return self._refused.get(b, 0) >= REFUSALS_MAX

    def begin(self) -> tuple[int, dict[str, int]]:
        """Counts a turn. Returns its number and the bindings it passes over."""
        self._n += 1
        self._at = {b: n for b, n in self._at.items() if self._stuck(b) or self._n - n < HOLD_TURNS}
        self._passed = set(self._at)
        return self._n, {b: n + HOLD_TURNS for b, n in self._at.items()}

    def end(self, number: int, refused: Iterable[str], answered: str | None = None,
            failed: Mapping[str, str] | None = None) -> None:
        """Turn `number` ended. Of `refused`, those it began by passing over keep their count, and the others start a
        hold. `failed` says how each binding that gave no answer failed."""
        for b in refused:
            if b not in self._passed:
                self._refused[b] = self._refused.get(b, 0) + 1
            self._at.setdefault(b, number)
        self._on, self._failed = answered, dict(failed or {})

    def notice(self, primary: str) -> str | None:
        """The heartbeat notice while binding `primary` is held after a refusal, or when it failed the last turn and
        another binding answered."""
        on = self._on or "the next binding of its chain"
        if primary in self._at:
            if self._stuck(primary):
                until = "for the rest of the run"
            else:
                left = self._at[primary] + HOLD_TURNS - 1 - self._n
                until = f"{left} more turn(s), then {primary} is asked again" if left > 0 else f"the next turn asks {primary} again"
            return f"planner: {primary} refused its turns; they answer on {on} — {until}"
        if self._on and self._on != primary and (why := self._failed.get(primary)):
            return f"planner: {primary} gave no answer ({why}); the last turn answered on {self._on}"
        return None


class LlmPlanner:
    """The planner that asks a model."""

    def __init__(self, runtime, eng_dir, *, log=print, retries: int = 1):
        self.rt, self.eng_dir, self.log, self.retries = runtime, eng_dir, log, retries
        # what the walks pick from, and what takes a hop of the intake's (a turn returns its own): the coordinator sets
        # both to the run's
        self.capacity = Capacity(runtime.cfg, log)
        self.say: Callable[[dict[str, Any]], object] = lambda _hop: None
        self.turn_refusals = RefusedBindings()   # what a refused turn of the session makes the next turns pass over
        # where the session's events go, and the registry's check of a card its session proposes
        self.on_event: Callable[[SessionEvent], None] | None = None
        self.check: TU.Check | None = None
        # the guard of whoever runs its turns: the harness.yaml a turn runs under, None for no turn
        self.admit: TU.Admit | None = None
        # the run's stop; none outside a run
        self.stopping: Callable[[], bool] | None = None

    def _validated[M: BaseModel](self, model: type[M], data: Any) -> M:
        """`data` as `model`. A string over its field's length is cut to fit and logged, any other error raises."""
        try:
            return model.model_validate(data)
        except ValidationError as e:
            cut = _cut_over_length(data, e)
            if cut is None:
                raise
        answer = model.model_validate(data)
        self.log(f"  planner answer: over-length {', '.join(cut)} truncated to fit")
        return answer

    async def _ask[M: BaseModel](self, eng: Engagement, work: WorkProfile, owner: OwnerProfile, task: str, payload: str,
                                 model: type[M]) -> M | None:
        """One call with no tools, answered as `model`, None without a valid answer."""
        from magi.runtime.prompt import CALL, build_system_prompt
        system = build_system_prompt(self.rt.content_dir, "planner", eng, work, owner, self.rt.skills, planner=CALL)
        question = (f"{task}\n\n{payload}\n\nAnswer with ONE JSON object only, matching this JSON schema exactly:\n"
                    f"{_schema_hint(model)}")
        return await self._walk(ChainWalk(self.capacity, "planner", self.say), system, question, model)

    async def _walk[M: BaseModel](self, walk: ChainWalk, system: str, question: str, model: type[M]) -> M | None:
        """`question` asked down `walk`'s chain until a binding answers. An invalid answer is asked for again on the
        same binding, `retries` times, and moves the walk to no other."""
        async def session(b: str, _held: bool) -> M | Failed[M | None] | None:
            text = question
            for attempt in range(self.retries + 1):
                try:
                    r = await self.rt.run_planner(self.eng_dir, binding_name=b, system_prompt=system, text=text)
                except DriverError as e:
                    self.log(f"  planner: {e}")
                    status = Ending.REFUSAL if isinstance(e, TurnRefused) else Ending.ERROR
                    walk.capacity.provider_failed(b, status, str(e))
                    return Failed(status, None, why=str(e))
                try:
                    return self._validated(model, extract_json(r))
                except (ValueError, ValidationError) as e:
                    err = str(e)[:400]
                    self.log(f"  planner answer invalid (attempt {attempt + 1}): {err}")
                    text = f"{question}\n\nYour previous answer was invalid: {err}\nAnswer again with one valid JSON object only."
            return None                                    # answered, never validly

        return (await walk.run(session, label="planner", log=self.log)).result

    async def intake(self, eng: Engagement, work: WorkProfile, owner: OwnerProfile, brief: str) -> BriefIntake | None:
        known = yaml.safe_dump({"scope": eng.model_dump(by_alias=True, mode="json")["scope"],
                                "roe": eng.roe.model_dump(mode="json", exclude={"provided_credentials"}),
                                "provided_credentials": [{"label": c.label, "type": c.type} for c in eng.roe.provided_credentials]},
                               sort_keys=False)
        payload = (f"-- brief.md --\n{brief.strip() or '(nothing written)'}\n\n"
                   f"-- already in engagement.yaml (do not repeat) --\n{known}\n\n"
                   f"-- the harness's scans (for `bans`) --\n{catalogue()}")
        return await self._ask(eng, work, owner, (
            "Brief intake: extract what the brief STATES and engagement.yaml does not hold yet. "
            "credentials: every secret the client supplies (account password, bearer/API token, API key, hash, Kerberos "
            "ticket); `secret` and `username` copied verbatim; `name` is a short label when there is no account; `use` "
            "says how to present it (header, host) and never contains the secret; `targets` the scope "
            "values the brief says it is for (an account of that application, \"only on\"), because it is refused everywhere "
            "else: none when the brief merely says where it was seen or gives it as a start into a network, and none for a "
            "lab's login unless the brief says otherwise. scope_in / scope_out: destinations the brief puts in or out of scope (kind "
            "host|cidr|domain|ad_domain|url|repo|local_instance|asn; value verbatim; an Active Directory or Windows "
            "domain or forest, by its DNS name, is ad_domain, and its controllers' addresses, when the brief gives them, "
            "are entries of their own (one the brief only mentions is no entry: it is recognised from its machines); a "
            "website's domain, or one the brief does not tell apart, is domain; a source tree the brief places in the pod "
            "is a repo whose value is its /workspace path; an exclusion goes in scope_out even when a wider range is in "
            "scope). order: `after` only when the brief forbids any test of an entry before the work on another is "
            "finished (\"no live test before the source audit is done\", \"internal hosts only after the DMZ\"), "
            "one item per entry that must wait: `value` that entry, `after` the entries whose "
            "work must finish first (values verbatim, each in scope_in or already in engagement.yaml); the harness starts "
            "nothing at all on `value` until they are covered, so how one part of the work is to go (\"white-box, then "
            "live\" on a supplied diff) is no `after`: a target and its source code are worked side by side. `code` the "
            "repo entry holding `value`'s source code when the brief says the repo is that target's code (its audit's "
            "findings are then reproduced on it). first: what the brief asks to be tested before the rest, one item each: "
            "the scope value, verbatim, when the brief itself names it for this (\"start with pay.example\"; in scope_in or "
            "already in engagement.yaml), else the brief's own words (\"our payment systems first\"): which hosts such "
            "words mean is the operator's to say, never yours. It holds nothing back, so it is no `after`, and an order "
            "that is one is no `first`. roe: technique classes explicitly allowed or prohibited and finding "
            "classes a bug bounty programme lists as ineligible (not paid), each in the brief's own words, contacts "
            "(verbatim), rate limit in requests per second, testing window and blackout periods (ISO 8601, with the "
            "brief's zone), egress_allow (the source IP addresses or CIDRs the brief says the testing comes from or the client has allowed, "
            "verbatim; never a target). Never invent: an empty list is the "
            "right answer for anything the brief does not say. goals: what the brief says the engagement is for, one "
            "item each, in one sentence of 10 to 300 characters: kind `result` for a thing a record shows (a flag read, "
            "an access gained, an impact demonstrated; `rows` the scope.in values it is about, verbatim, when not the "
            "whole engagement), kind `coverage` for every target tested (at most one, no rows); none when the brief "
            "names none. settings: what the brief says of these settings, one item a value, `sentence` the brief's own, verbatim. "
            "roe.refused, a kind of step the brief forbids altogether: `noise` (load, bursts, mass requests), `state-change` (a "
            "change of data or settings, a stop of a machine or a service), `destructive` (deleting, overwriting, breaking), "
            "`cred-use` (using credentials the "
            "testing finds), `crack` (cracking hashes offline), `disclosure` (telling a vendor or a third party), "
            "`active-interaction` (contact with the subject or its people; on a source audit it is running the code, which a ban "
            "on contacting people does not forbid). `whole` is true only where the sentence forbids every step of the kind, beyond "
            "doubt (\"no destructive action\", \"no load\", \"do not use credentials you find\"); one that forbids less (\"no "
            "password guessing\") is no item and stays in `prohibited` and `bans`; one that forbids any change is two items, "
            "`state-change` and `destructive`. roe.scan.headers: a header each request has to carry to name the tester, `Name: "
            "value`, or `Name` alone where the brief leaves the value open; never one that signs in. roe.scan.user_agent: the "
            "User-Agent the brief asks for. roe.forbidden_paths: pages no request may ask for, `host/pattern` with `*` as the only "
            "wildcard (`shop.example/checkout/*`). roe.depth: `recon` where the brief allows looking and no testing, `testing` "
            "where it says the found is to be tested too. scope.login_only: a host that is only signed in at and never tested. "
            "roe.sources.github_orgs: a GitHub organization of the client's whose repositories may be searched. roe.crack_lists: a "
            "word list by whose name the brief says what hashes may be cracked with, or where a password that has to be cracked is "
            "(\"a password that has to be cracked is in rockyou.txt\"): its file name as the sentence writes it, one item a list. It "
            "approves each such crack, so a sentence that allows cracking and names no list is no item, nor one that names a list for "
            "another use or forbids one. "
            "roe.logins: how often the brief lets one account be logged in to, `{tries: N, minutes: M}`: N the most logins in any M "
            "minutes (\"fewer than five attempts per account every 15 minutes\" is `{tries: 4, minutes: 15}`), only where the sentence "
            "writes both numbers. roe.reserved_accounts: an account that nobody may log in to or touch (\"do not touch "
            "admin@corp.example\"): its name alone as the sentence writes it, one item an account. "
            "deliverable.min_severity: the lowest severity a report is wanted for (critical, high, medium, low or info). bans: the harness starts the scans listed below by itself, and reads "
            "no ban in words. Hold every ban of the brief, and every entry of `prohibited` in engagement.yaml, repeated here all "
            "the same, against what each scan does and whom it contacts. One item for each ban that forbids a scan: `sentence` "
            "the ban verbatim, `pipelines` the names of the scans it forbids, `whole` true only where it forbids each of them "
            "on every host and at every hour, beyond doubt. A ban that forbids a scan in part (some hosts, some paths, some "
            "hours), and one whose effect on a scan is uncertain, is an item with `whole` false and the scans it may "
            "concern; a ban that is clear for some scans and uncertain for others is two items. A ban on telling third "
            "parties forbids the scans that contact one. One that concerns no scan (social engineering, disclosure) is no "
            "item, nor is an exclusion, a rate or a window that scope_out or roe holds. You decide nothing else, and never "
            "that a scan may run. conduct, hints, rating, delivery, about: what a session has to know of the brief and no field above "
            "holds. Each item is one sentence of the brief, `sentence`, verbatim, in one of the five lists; `context` is the heading "
            "over it or the line that opens its list or its paragraph, verbatim, where it does not say by itself what it is about. conduct: how the "
            "sessions have to behave, which only a model can keep to (\"do not read personal data beyond the proof\", an address "
            "nobody may call); `entries` the scope.in values it is about, verbatim, each one that the sentence or such a line over it "
            "names, none when it holds everywhere, as a general rule does under one host's heading too. hints: what helps on a part "
            "of the scope (\"the admin page is on port 8443\", a version, a branch, a name to search for, the system that matters most), "
            "`entries` as before. rating: how the client rates findings, and what he knows of or accepts already, each advisory and "
            "issue he lists an item. delivery: the language, form and date of the report, what it has to cover and whom it addresses. about: whose system it "
            "is and what the test is for, two sentences at most. A sentence that `prohibited`, `allowed`, `ineligible`, `contacts`, a "
            "goal, a setting, the scope or its order holds whole is no item here. Leave out what is none of the five: it stays in "
            "brief.md, which you can read whole later. held: each sentence, verbatim, that says nothing beyond a target, a login, a "
            "goal or an endpoint which engagement.yaml holds already or gets by this reading; one that also asks, forbids or explains "
            "something is not one of them. An answer that brings nothing of a brief that has sentences counts as no reading."), payload, BriefIntake)

    async def turn(self, cause: TU.Wake | TU.Said) -> TU.Turned:
        """One turn of the planner's session, as what the holder of the coordinator's lock records of it."""
        return await TU.turn(self.rt, self.eng_dir, cause, capacity=self.capacity, refusals=self.turn_refusals,
                             log=self.log, on_event=self.on_event, check=self.check, admit=self.admit,
                             stopping=self.stopping)

    def notices(self, cfg: dict) -> list[str]:
        """The heartbeat notice while the turns do not answer on the first binding of `cfg`'s planner chain."""
        chain = P.pick_order(cfg, "planner")
        return [n] if chain and (n := self.turn_refusals.notice(chain[0])) else []


RETRY_S = 2.0        # a turn outside a run that found a lock held is tried again this long after


class Outside(LlmPlanner):
    """The planner of the turns that the operator's messages open while no run answers them (`magi turns`). Its capacity
    is its own: it reads the runners' records before a turn and saves the cool-downs it started after it."""

    def __init__(self, runtime, eng_dir: Path, *, log=print):
        super().__init__(runtime, eng_dir, log=log)
        client = getattr(runtime, "client", None)
        self.capacity = Capacity(runtime.cfg, self.log,
                                 read_conform=lambda: health.read_for_selection(client, runtime.cfg),
                                 save_cooling=None if client is None
                                 else (lambda items: health.record_cooling(client, runtime.cfg, items)))
        self.admit = self.due

    def on(self) -> bool:
        """Whether harness.yaml, read again when it changed, has the planner's session on."""
        self.rt.reload_if_changed()
        return planner_session(self.rt.cfg) != "off"

    def due(self) -> dict[str, Any] | None:
        """The harness.yaml a turn goes on under now, while the session is on, a message waits and no live run answers;
        else None."""
        run = live_run(self.eng_dir)
        if (run is not None and run.answers) or not PT.owed(TH.records(self.eng_dir, TH.PLANNER)) or not self.on():
            return None
        return self.rt.cfg

    async def answer_all(self) -> None:
        """One turn after another while one is `due`. A turn that held its locks and ran nothing though one is still due
        could not write its record: RuntimeError."""
        while self.due() is not None:
            ran: list[dict[str, Any]] = []
            if not await self.answer(ran.append):
                await asyncio.sleep(RETRY_S)
            elif not ran and self.due() is not None:
                raise RuntimeError("the turn's record could not be written to the planner's thread")

    async def answer(self, on_record: TU.OnRecord) -> bool:
        """One turn under the coordinator's lock, False when that lock or the turn lock was held. What the operator
        asked meanwhile is admitted before the lock is let go, however the turn ended."""
        lock = CoordinatorLock(self.eng_dir, runs=False, doing="the planner is answering your message")
        try:
            lock.acquire()
        except CoordinatorLocked:
            return False
        self.capacity.refresh_cfg(TU.effective(self.rt, self.eng_dir))
        try:
            with EventStore(self.eng_dir) as store:
                grant = store.grant()
                await self.capacity.refresh_conform()
                try:
                    came = await TU.turn(self.rt, self.eng_dir, TU.Said(), capacity=self.capacity,
                                         refusals=self.turn_refusals, log=self.log, on_record=on_record, live=False,
                                         check=self.check, admit=self.admit, on=self.on, off_loop=True)
                    for delta in store.apply_many(came.events, grant=grant).deltas if came.events else ():
                        self.log("  ledger: " + delta)
                    return came.free
                finally:
                    try:
                        await self.capacity.flush()
                        admit_held(self.eng_dir, store, lock.run, grant)
                    finally:
                        store.revoke()
        finally:
            lock.release()


class NoPlanner:
    async def intake(self, eng: Engagement, work: WorkProfile, owner: OwnerProfile, brief: str) -> BriefIntake | None:
        return None

    async def turn(self, cause: TU.Wake | TU.Said) -> TU.Turned:
        return TU.Turned()
