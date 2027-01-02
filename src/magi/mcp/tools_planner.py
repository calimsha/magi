"""The planner session's own tools: a repository's source file read by its path, the directives, the picture and
`propose`. Nothing here runs a worker's command, writes to the pod or contacts a target.

A body checks a directive's arguments and most names in them, then hands it to the session's
`WorkerContext.on_directive`. That hook alone builds the event, has the store admit it, and records it, makes it a card
or journals it, as the operator's settings say (`coordinator/directives.py`). No body here builds or applies an event.
`propose` hands its line to `WorkerContext.on_propose` the same way.

`read_source_file` returns a file as it stands, a hard-coded key it holds included. What it refuses is told by
`source_text` and `codecheck.read_files`."""
from __future__ import annotations

from collections.abc import Sequence
from pathlib import PurePosixPath
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field

from magi.exec.service import ExecError, ExecService, FileSlice
from magi.skills import topics
from magi.skills.service import SkillError
from magi.state import EventStore
from magi.state import gates as GT
from magi.state import inventory as IV
from magi.state import models as M
from magi.state import standing as SD
from magi.state import tracks as TR
from magi.state.findings import is_lead
from magi.state.fold.coverage import shut_to_leads
from magi.state.listeners import ListenerPurpose

from . import codecheck as CC
from . import leadcheck
from .refusal import ToolRefused
from .registry import Bodies

VCS_DIRS = frozenset({".git", ".hg", ".svn"})      # a checkout's version-control data: no source, and it may hold a token
_UNREAD = {CC.OUTSIDE: "{path} resolves outside the repository", CC.LINKED: "{path} is reached through a symbolic link",
           CC.LARGE: f"{{path}} is larger than {CC.FILE_MAX >> 20} MiB",
           CC.PROVIDED: "{path} is among the credentials the operator provided, which no model reads"}

Row = Annotated[str, Field(min_length=1, description="a coverage row, as ledger_view lists it")]
Reason = Annotated[str, Field(min_length=3, max_length=M.SAID_MAX, description="why, naming the records it rests on")]
Refs = Annotated[Sequence[str], Field(max_length=M.MEMORY_LIST_MAX, description=(
    "reference names of the skill its handler is given, or `<skill>/<name>` for another skill's"))]
SteerText = Annotated[str, Field(min_length=1, max_length=M.MEMORY_TEXT_MAX, description=(
    "what the row's session should do or know, naming the records it rests on: never a payload"))]
Limits = Annotated[Sequence[M.Limit], Field(max_length=M.LIMITS_MAX, description=(
    "the restrictions it carries, each a sentence under its source: an active standing order (O-n), a section "
    "of the rules (§7), a key the rules of engagement set (roe.scan.default_credentials), the scope (scope), or a "
    "denial that stands on the row (gate:<step>). A restriction with no source is a suggestion the session weighs: "
    "what must outlast the stage is an order"))]


def _promotion_keys(assets: Sequence[str]) -> list[str]:
    """`assets`, each an asset or a cluster, by the keys a promotion names them with (`inventory.promotion_key`)."""
    keys: list[str] = []
    for raw in assets:
        if (key := IV.promotion_key(raw)) is None:
            raise ToolRefused(f"{raw}: no hostname, address, URL or cluster key: name each as the planner-chain lens "
                              "lists it")
        keys.append(key)
    return keys


def _limits(limits: Sequence[M.Limit | dict]) -> list[dict]:
    """A directive's limits as its event records them."""
    return _dumped(limits)


def _dumped(items: Sequence[BaseModel | dict]) -> list[dict]:
    """A directive's typed entries (a limit, a ruling's facet) as its event records them."""
    return [x.model_dump() if isinstance(x, BaseModel) else dict(x) for x in items]


def _resolves(store: EventStore, source: str) -> bool:
    """Whether a planner's order's `source` names a record the ledger holds: a denial of a row's gate
    (`gate:<row>:<step>`, in the gate history), a dead end, a facet of a row, or a lead."""
    state = store.state
    if source.startswith("gate:"):
        row, _, step = source[5:].partition(":")
        return bool(GT.recorded(store, lambda h: h.denied(handler=row, step=step)))
    if source.startswith("DE-"):
        return any(d.get("id") == source for d in state.get("dead_ends") or ())
    return (any(f.get("id") == source for r in state.get("coverage") or () for f in r.get("facets") or ())
            or any(f["id"] == source and is_lead(f) for f in state.get("findings") or ()))


def source_text(ex: ExecService, store: EventStore, repo: str, path: str, offset: int = 1, limit: int = 200) -> FileSlice:
    """Lines [offset, offset+limit) of file `path` of the repository of row `repo`, from the first checkout in the pod
    that holds it. Refused before the pod is asked: a path that is absolute, has a `..` or lies under `VCS_DIRS`."""
    state = store.state
    own = TR.repository(state, repo) if TR.coverage_row(state, repo) is not None else None
    if own is None:
        raise ToolRefused(f"{repo} is no row with a repository: name a repo row, one of its audit surfaces or a target "
                          "whose source code is a repository in scope")
    raw = str(path or "").strip().replace("\\", "/")
    parts = [x for x in PurePosixPath(raw).parts if x != "."]
    if PurePosixPath(raw).is_absolute() or ".." in parts or not parts:
        raise ToolRefused(f"{path}: name a file by its path relative to the repository's root (src/app/auth.py); `..` "
                          "leaves the repository")
    if held := VCS_DIRS.intersection(parts):
        raise ToolRefused(f"{path}: {min(held)} holds the checkout's version-control data, not source: not read")
    rel = "/".join(parts)
    for root in CC.checkouts(ex, own):
        held = (CC.read_files(ex, root, [rel], plain=True) or {}).get(rel)
        if held is None or held.state == CC.ABSENT:
            continue
        if held.state != CC.HELD:
            raise ToolRefused(_UNREAD[held.state].format(path=rel) + ": not read")
        if "\0" in held.text[:8192]:
            raise ExecError(f"{rel}: a binary file")
        lines = held.text.splitlines(keepends=True)
        first = max(1, int(offset))
        return FileSlice("".join(lines[first - 1:first - 1 + max(1, int(limit))]), len(lines))
    raise ExecError(f"{rel}: no such file in a checkout of {own} in the pod")


class PlannerTools(Bodies):
    def _directed(self, name: str, /, **args: Any) -> str:
        """Directive `name` with `args`, once its body's checks passed: the session's hook is told."""
        if self.ctx.on_directive is None:
            raise ToolRefused("this session directs nothing")
        given = {k: list(v) if isinstance(v, list | tuple) else v for k, v in args.items()}
        return self.ctx.on_directive(name, {k: v for k, v in given.items() if v not in (None, [], "")})

    def _rows(self, *rows: str) -> dict[str, Any]:
        state = self.st.state
        if unknown := [r for r in rows if TR.coverage_row(state, r) is None]:
            raise ToolRefused(f"no coverage row {', '.join(unknown)}: name each row as ledger_view lists it")
        return state

    def _refs(self, skill: str | None, refs: Sequence[str]) -> None:
        try:
            self.sk.select(skill, refs)
        except SkillError as e:
            raise ToolRefused(str(e)) from None

    def read_source_file(self, repo: Row, path: str, offset: int = 1, limit: int = 200,
                         max_chars: int | None = None) -> str:
        """Read lines [offset, offset+limit) of a source file of a repository in scope, to check a join against the
        code: `repo` is a row that has a repository (a repo row, one of its audit surfaces, a target whose source code
        it is), `path` the file's path relative to the repository's root (src/app/auth.py). Paged by whole lines to
        the budget; a result with lines past the slice ends with a marker naming the next offset (`max_chars`: raise
        the budget, capped). Refused: an absolute path, a `..`, a file reached through a symbolic link, one outside
        the repository or over 2 MiB."""
        return source_text(self.ex, self.st, repo, path, offset, limit)

    def queue(self, rows: Annotated[list[Row], Field(min_length=1, max_length=M.QUEUE_MAX)], reason: Reason) -> str:
        """The rows that take the next free handler slots, each named once, in the order they should start. The order
        holds inside the classes allocation gives and never across them: only rows of one class change places. It
        never outweighs a row's tier (what its next stage is, first a first stage or a step the kind of work puts before
        leads, then a lead, then other steps; then a credential, a resume, a revisit; a guardrail block)
        or the operator's priority, never puts a host's second row before another host's first, and leaves a precondition surface last
        of its tier, an untouched track before its host's resumes and a row owing an answer to a handed lead first
        among the untouched rows; a row you do not name follows the named rows of its class. A row that is no
        candidate when a slot frees (it is held, it awaits its scout, the scope order holds it back, a gate of it is
        open, a test account keeps it waiting) is passed over and keeps its place; the coordinator still decides whether
        a row may run. The queue stands until the first of: a newer queue, your next turn's record (answered or not), the
        spawns its result names (stages begun, in a fresh session or a resumed one), every row it names having started
        (a row that starts leaves it). Refused: a row that is no coverage row, a repository with surfaces (queue them),
        a decomposed or closed row, and, as a whole, a queue naming a row whose host gained a finding, a dead end, a
        credential or an achieved attempt since the row's saved stage was written or last answered: the refusal names
        each such row with the record to answer; answer them with `stage` and send the queue again in the same turn. To
        take a row ahead of every other that no guardrail refusal blocks, propose `/prioritise` in a turn that holds a message of the
        operator's."""
        if len(set(rows)) != len(rows):
            raise ToolRefused("a row is queued once: name each row one time, in the order they should start")
        self._rows(*rows)
        return self._directed("queue", rows=rows, reason=reason)

    def stage(self, row: Row,
              how: Annotated[Literal["keep", "amend", "replace"], Field(description=(
                  "keep: let the row's default run as it is; amend: change some of it (stop, skill, refs, facets, limits) "
                  "and append a note to its objective; replace: a whole stage of your own, naming one open facet of "
                  "the row at least"))],
              of: Annotated[int, Field(ge=1, description=(
                  "the ledger position of the record whose default you answer, as your reading shows it: the "
                  "hand-back that ended the row's stage, the review that rejected its verdict, the record that "
                  "created it; the line of a saved stage names it"))],
              objective: Annotated[str | None, Field(min_length=5, max_length=M.MEMORY_TEXT_MAX, description=(
                  "a replace's: what the stage proves or settles and where, never the bytes that prove it; what it "
                  "must not do is one of its `limits`"))] = None,
              stop: Annotated[str | None, Field(min_length=3, max_length=M.MEMORY_TEXT_MAX, description=(
                  "a replace's, or an amend's new one: when the stage is done"))] = None,
              skill: Annotated[str | None, Field(description=(
                  "the one skill its handler loads: an exact name of the Skills catalogue, never a family prefix "
                  "such as `web`. None: the skill and references of the row's first stage"))] = None,
              refs: Refs = (),
              facets: Annotated[Sequence[str], Field(max_length=M.FACET_IDS_MAX, description=(
                  "the facets of the row the stage works, by id (FT-n)"))] = (),
              limits: Limits = (),
              note: Annotated[str | None, Field(min_length=3, max_length=M.STAGE_NOTE_MAX, description=(
                  "an amend's: what the handler should know, appended to the objective under your name"))] = None,
              needs_port: Annotated[ListenerPurpose | None, Field(description=(
                  "the callback listener the stage needs, which the harness books: shell (a reverse shell), http "
                  "(payload or file delivery, an HTTP callback), c2 (a C2 agent)"))] = None,
              needs_gui: Annotated[bool, Field(description=(
                  "the stage drives a screen (RDP, VNC, kiosk, thick client): its handler delegates it to a screen "
                  "helper"))] = False) -> str:
        """Answer a row's default stage: the one its hand-back named, which outside supervised mode starts without
        waiting for you, else the one that runs once you have read what left the row with nothing in course, or once
        the wait for your reading runs out. One stage, never the whole chain. `keep` lets it run; `amend` changes some of
        it (stop condition, skill, references, facets, limits) and appends `note` to its objective, the stage staying
        its author's; `replace` puts a whole stage of yours in its place (objective, stop, the one skill its handler
        loads and at most a few references, that skill's or another's), which names an open facet of the row at least.
        Its session reads the `limits` apart from the objective, each under its source. Each
        answer names the record whose default it answers (`of`). The stage stands until a session of the row
        starts it; it starts no session, reopens no row and releases no hold. On a held row it is recorded and starts
        once the operator lets the row go on. In supervised mode an amend and a replace are cards the operator
        approves; a keep never is. Refused: an `of` that is not the record whose default the row answers to now, a keep
        that carries any of the stage, an amend that carries an objective, a keep or an amend of a default a session has
        started (answered already), an amend with no stage to amend, a replace with no open facet of the row, a row
        whose next stage is the operator's, a row that is no coverage row, a repository with surfaces (stage one of them),
        a decomposed or closed row, a row whose session runs (steer it, and answer at its hand-back), a surface or a
        lead's row no session has worked (its first stage is its own), an unknown skill or reference,
        and a limit whose source does not resolve."""
        self._rows(row)
        self._refs(skill, refs)
        return self._directed("stage", row=row, how=how, of=of, objective=objective, stop=stop, skill=skill,
                              refs=refs, facets=facets, limits=_limits(limits), note=note, needs_port=needs_port,
                              needs_gui=needs_gui)

    def open_surface(self, row: Row,
                     slug: Annotated[str, Field(max_length=TR.SLUG_MAX, pattern=f"^{TR.SLUG_RE.pattern}$", description=(
                         "a catalogue surface, `module-<slug>`, `precondition-<slug>` or a hypothesis slug of your "
                         "own, lower-case words joined by dashes"))],
                     reason: Reason, refs: Refs = ()) -> str:
        """Open one audit surface on a repository row, worked by a handler of its own: `reason` opens its first stage's
        objective, `refs` are the references that stage opens first, the code-audit skill's or another's, and a business
        module's surface opens with the facets its repository's landing gives it; untouched surfaces start in the order
        they were opened. Refused: a host, which takes no track by name (work of another class on it is a `stage` of its
        row), a surface, a repository a handler of its own audits whole or whose handler runs, a slug it holds or does
        not take, a `precondition-` slug its open preconditions do not name or before every other surface of it has had
        its first handler, no room left (48 surfaces), and a card naming the same row and slug that waits for
        the operator."""
        self._rows(row)
        self._refs(TR.AUDIT_SKILLS[0], refs)
        return self._directed("open_surface", row=row, slug=slug, reason=reason, refs=refs)

    def lead(self, row: Row,
            claim: Annotated[str, Field(min_length=10, max_length=M.SAID_MAX,
                                        description=M.LeadAdd.model_fields["claim"].description)],
             basis: Annotated[list[Annotated[str, Field(min_length=1, max_length=200)]], Field(
                 min_length=1, max_length=M.BASIS_MAX, description=(
                     "the ledger records it rests on: a finding, whose topic's pages the lead's session is given beside "
                     "its own, or a lead (F-NNN), a facet (FT-n), a dead end (DE-n), a "
                     "credential by its reference, a row whose records hold it, or the operator's message by the id "
                     "its block gives ([message <id>])"))],
             name: M.ShortName = None,
             topic: Annotated[str | None, Field(max_length=TR.SLUG_MAX,
                                                description=M.LeadAdd.model_fields["topic"].description)] = None,
             site: Annotated[str | None, Field(min_length=3, max_length=M.FIX_SITE_MAX, pattern=M.FIX_SITE_RE,
                                               description=(
                 "only for a flaw at a place, one token: path:function, or a route, or `host:port` of a service"))] = None,
             apart: Annotated[list[str] | None, Field(description=(
                 "the open leads on the same subject that the reply to this call listed, by id (F-NNN), once you read "
                 "them and yours asks another question"))] = None) -> str:
        """Open a lead on your claim, from the records `basis` names: on a host it is the host's, whichever of its rows
        you name, and the run opens a row of its own for it; on a repository it is a facet of the row you name. It owes
        an answer: the sessions of the row that owes it read it in their brief, a verdict is not carried and that row
        does not close covered until it is answered or ruled out, and a lead with a `site` is answered by a finding at
        that site. Under the operator's settings it is recorded, or is journaled and applied to nothing: the result
        says which; the operator rules it out. While the target has open leads on the same subject (on a host the
        `topic`, `other` apart; on a repository the file of the `site`), nothing is recorded yet: the reply lists the
        newest, and the call sent again with those you read in `apart` is recorded. Refused: a row that is no coverage
        row, a row whose leads no session would work (a closed repository row, a host the operator set aside: the
        operator reopens it), a topic not in the list, missing on a host or given on a repository, a basis that names
        no record of the ledger, a site a row of the host records already as a lead or a finding, and a host you
        recorded 20 leads for. The sessions read your claim, never the operator's message: a lead that rests on one
        says in its claim what the message told.

        The topics, each with the question its lead asks:
        {topics}"""
        if shut_to_leads(self._rows(row), row):
            raise ToolRefused(f"{row} is closed, so no session would read the lead: it reopens when its dead end is "
                              "met, or by the operator")
        if why := topics.refusal(topic, TR.kind_of(self.st.state, row).leads_home):
            raise ToolRefused(why)
        if found := leadcheck.alike(self.st, row, {"topic": topic, "site": site, "apart": apart or []}):
            return leadcheck.asked_first(self.st.state, found, None, "what it lacks you tell its row with `steer`")
        return self._directed("lead", row=row, claim=claim, basis=list(dict.fromkeys(basis)), name=name, topic=topic,
                              site=site, apart=apart or None)

    def rule(self, row: Row,
             accept: Annotated[Sequence[str], Field(max_length=M.FACET_IDS_MAX, description=(
                 "waiting facets (FT-n) whose \"does not apply\" you accept: each is ruled out for good under its "
                 "handler's own reason"))] = (),
             refuse: Annotated[Sequence[M.FacetNote], Field(max_length=M.FACET_IDS_MAX, description=(
                 "waiting facets you send back, each with the note its row's next prompt carries"))] = (),
             rule_out: Annotated[Sequence[M.FacetRuleOut], Field(max_length=M.FACET_IDS_MAX, description=(
                 "open or waiting facets you rule out, each with its kind and reason"))] = (),
             reopen: Annotated[Sequence[M.FacetNote], Field(max_length=M.FACET_IDS_MAX, description=(
                 "facets you ruled out, or that the tries exhausted, opened again with your reason"))] = (),
             ) -> str:
        """Rule on facets of one row: a ruling is no gate and decides none. Accept or refuse a facet its handler said
        does not apply (it waits until someone rules), rule out an open or waiting one, or reopen one you ruled out or
        the tries exhausted. A closed facet and a recorded answer stand, and an answer or an achieving attempt recorded
        later closes a ruled-out facet. A row whose facets are all ruled out is closed by the operator alone, but for a
        lead's row, which the run closes as unfinished. A ruling
        out of the facet a product's lookup was booked for holds for the product on every row, and is reopened there. A
        host's lead is ruled on under its id (F-NNN), on the row opened for it, else on the host's. Once the operator
        reopened a product's lookup facet on any row, or refused its "does not apply", you accept, refuse and rule out
        no facet about that product. Your
        record in every mode; the operator reopens what you ruled out. Refused: a row that is no coverage row, a ruling
        that names no facet or one twice, a facet not in the state the ruling takes, one the operator opened or
        reopened or whose "does not apply" the operator refused, a census seed, a reopen of one the operator ruled out,
        of a declared one or of another's facet the tries did not exhaust."""
        self._rows(row)
        if not (accept or refuse or rule_out or reopen):
            raise ToolRefused("a ruling names the facets it rules on")
        return self._directed("rule", row=row, accept=list(accept), refuse=_dumped(refuse), rule_out=_dumped(rule_out),
                              reopen=_dumped(reopen))

    def rank(self, ids: Annotated[list[str], Field(min_length=1, max_length=M.FACET_IDS_MAX, description=(
                 "open facets (FT-n, F-NNN) of any rows, most pressing first"))],
             reason: Reason) -> str:
        """Order the open facets: what is shown of them and which the default stage takes first, ranked ones first in
        your order, then the others as they were recorded. It replaces your rank before it whole, starts nothing,
        removes nothing and changes no stage queued or in course; it is read only while a planner directs, and the
        operator clears it. Refused: an id no facet of the ledger has, an id named twice."""
        if len(set(ids)) != len(ids):
            raise ToolRefused("a rank names each facet once")
        return self._directed("rank", ids=ids, reason=reason)

    def condition(self, deadend: Annotated[str, Field(pattern=r"^DE-[0-9]+$", description="the dead end's id (DE-n)")],
                  unless: Annotated[str, Field(min_length=1, max_length=M.UNLESS_CHARS, description=(
                      "one condition under which the dead end's claim falls, a short sentence (\"the signing key "
                      "disclosed\")"))],
                  awaits: Annotated[M.Wait, Field(description="what the condition waits for")],
                  facet: Annotated[str | None, Field(min_length=1, description=(
                      "required on a dead end with no condition yet, refused on one with: the facet of the dead "
                      "end's target this dead end closes, by the name its attempts were recorded under"))] = None,
                  severity: Annotated[M.Severity | None, Field(description=(
                      "required on a dead end with no condition yet, refused on one with: the severity a finding of "
                      "its objective would have if a condition were met"))] = None) -> str:
        """Add one condition to a dead end, which is then closed only until a record meets it: an escape its `why`
        names in prose. While it waits, its facet takes no attempt and is not spent, and the condition is offered as
        a precondition surface of the repository. It removes no condition and confirms nothing. Refused: an open
        route (refuted, lifted or met), a dead end holding 4 conditions, a condition it holds already, one that waits for
        a right, an open port or a host in scope the run holds already, and on its first condition a missing `facet` or
        `severity`."""
        if not any(x.get("id") == deadend for x in self.st.state["dead_ends"]):
            raise ToolRefused(f"no dead end {deadend}")
        return self._directed("condition", deadend=deadend, unless=unless, awaits=awaits.model_dump(), facet=facet,
                              severity=severity)

    def meets(self, deadend: Annotated[str, Field(pattern=r"^DE-[0-9]+$", description="the dead end's id (DE-n)")],
              condition: Annotated[int, Field(ge=1, description="which of its conditions the record meets, by number")],
              reason: Reason,
              finding: Annotated[str | None, Field(description="the finding or lead (F-NNN) that meets it")] = None,
              fact: Annotated[str | None, Field(description="or the map fact that meets it, by its `what`")] = None,
              on: Annotated[str | None, Field(description="the map host or component `fact` is recorded on")] = None,
              cred: Annotated[str | None, Field(description="or the recorded credential that meets it, by its reference")] = None,
              ) -> str:
        """A record meets a condition of a conditional dead end of any host: name the one record, `finding`, `fact` with
        the host or component it is `on`, or `cred`, and why it meets the condition. The harness meets a right, an open
        port and a host in scope itself: this is for a judgement, or for a wait that says the wrong thing. The dead end
        becomes an open route, its facet takes attempts again and its row, closed with a verdict, reopens for a revisit,
        which allocation ranks above a cold row; a row the operator set aside or holds, or a repository with surfaces,
        stays as it is. Refused: a dead end with no condition (give it one with `condition`), one already met, refuted or
        lifted, a condition number it does not have, a record the ledger does not hold, a credential that is denied or did
        not log in."""
        return self._directed("meets", deadend=deadend, condition=condition, finding=finding, fact=fact, on=on,
                              cred=cred, reason=reason)

    def steer(self, row: Row, text: SteerText, skill: str | None = None, refs: Refs = (), limits: Limits = ()) -> str:
        """Guidance for the stage a row's session works, read at its next tool result or its stage's next start in a
        block of your own, never as the operator's (rules/core.md §10): it binds the session below every operator steer,
        and releases no hold, reopens no row and resumes no session. It lives for the stage it reaches: undelivered
        when that stage ends, or once no planner directs, it lapses, and what must outlast the stage is an `order`.
        `skill` and `refs` attach the actual material without another worker call: with refs, only those
        references/skill spines; without refs, the named skill's spine. Prefer the narrow reference for the problem its
        records show. `limits` carry restrictions under their sources. Refused: an unknown skill/ref, refs without a
        skill, `*` or a row that is no coverage row, a closed row, a row your last steer has not reached yet
        unless its session asked you a question since, and a limit whose source does not resolve."""
        self._rows(row)
        self._refs(skill, refs)
        return self._directed("steer", row=row, text=text, skill=skill, refs=refs, limits=_limits(limits))

    def order(self, text: Annotated[str, Field(min_length=1, max_length=M.ORDER_MAX, description=(
                  "the restriction, meant to last until the operator lifts it"))],
              rows: Annotated[list[Row] | None, Field(max_length=M.ORDER_ROWS_MAX, description=(
                  "the rows whose sessions it binds (none: the engagement)"))] = None,
              source: Annotated[str | None, Field(min_length=1, description=(
                  "the record it comes from: a denied gate (gate:<row>:<step>), a dead end (DE-n) or a facet "
                  "(FT-n, F-n)"))] = None) -> str:
        """Record a standing order of yours: a restriction that binds your directing and the worker sessions of the
        rows it names until the operator lifts it, shown as yours in every text, under the operator's orders and
        steers. It decides no gate, stands for no approval and is not in force while no planner directs; you lift
        none (propose `/order-withdraw`). Under the operator's settings it is recorded, is a card of the operator's
        `/order` in supervised mode, whose approval records it as the operator's, or is journaled and applied to
        nothing: the result says which. Refused: a row the scope does not name, a source the ledger does not hold,
        30 orders of yours active, and on an engagement that gates secrets a text that reads as one."""
        rows = list(dict.fromkeys(rows or ()))
        if source is not None and not _resolves(self.st, source):
            raise ToolRefused(f"{source} names no denied gate, dead end or facet of the ledger: an order comes from a "
                              "record you read")
        text, n = SD.redacted(text, self.st.secret_gated())
        if n:
            raise ToolRefused("the order reads as holding a secret: say it without the value")
        return self._directed("order", text=text, rows=rows, source=source)

    def interrupt(self, row: Row, text: SteerText, skill: str | None = None, refs: Refs = (),
                  limits: Limits = ()) -> str:
        """Stop the running turn of a row's handler session for a steer: at the coordinator's next beat its turn is
        cancelled, and the steer, with every steer the row has not read, is its next prompt, in a block of your own
        (rules/core.md §10). `skill`/`refs` attach material as on `steer`. For a session that makes no tool call (a long
        wait, a loop): a plain `steer` reaches a session at its next tool result. The coordinator acts only on the
        session that runs when it is recorded, and the interruption lapses, the steer staying a steer, once that
        session has ended, in its wrap-up turn or under an interrupt of the operator's. Under the operator's settings
        it is recorded, is a card of the operator's
        `/steer! <row> <text>` in supervised mode, its text followed by each limit under its source, whose approval
        runs it as the operator's, or is journaled and applied to nothing: the result says which. `limits` as on
        `steer`. Refused: a row that is no coverage row, a repository with surfaces (name the one whose session runs), a
        closed row, a row whose handler session does not run, a session you interrupted, retired or wrapped up
        already and the session after it, a second of `interrupt`, `retire` and `wrap_up` in one turn, a row with a
        card of these three waiting, a limit whose source does not resolve, and a card whose text with its limits is
        over a steer's bound."""
        self._rows(row)
        self._refs(skill, refs)
        return self._directed("interrupt", row=row, text=text, skill=skill, refs=refs, limits=_limits(limits))

    def retire(self, row: Row, reason: Reason) -> str:
        """End a row's running handler session at the coordinator's next beat, with no hand-back: what it had not
        written to the ledger or its notes is lost. Its stage is queued again and the row is a candidate as any row is
        (its hold, the leases, the per-host cap and the ceilings decide its next start); its end wakes you, and your
        `stage` names the row's next stage. `wrap_up` keeps what a hand-back holds. It lapses as an `interrupt` does.
        Under the operator's settings it is recorded, is a card of the operator's `/retire <row>` in supervised mode,
        your reason its why, whose approval runs it as the operator's, or is journaled and applied to nothing: the
        result says which. Refused as `interrupt` is for its row and its session, but a closed row only when no
        session of it runs."""
        self._rows(row)
        return self._directed("retire", row=row, reason=reason)

    def wrap_up(self, row: Row, reason: Reason) -> str:
        """Stop the running turn of a row's handler session at the coordinator's next beat and have it hand back now:
        its next prompt is the wrap-up prompt, which says you stopped its turn, with `reason` as your note. A session
        that hands back keeps what its hand-back holds, and the row's next stage is the one it names, which may start
        before you read it, else the one your `stage` writes; one that does not is retired. Its hand-back wakes you. It
        lapses as an `interrupt` does. Under the operator's settings it is recorded, is a card of the operator's
        `/handback <row> <reason>` in supervised mode, whose approval runs it as the operator's, or is journaled and
        applied to nothing: the result says which. Refused as `interrupt` is for its row and its session, but a closed
        row only when no session of it runs."""
        self._rows(row)
        return self._directed("wrap_up", row=row, reason=reason)

    def goal(self, text: Annotated[str | None, Field(min_length=M.GOAL_TEXT_MIN, max_length=M.GOAL_TEXT_MAX, description=(
                 "a new goal of the engagement in one sentence: a result a record will show (a flag read, an access "
                 "gained, an impact demonstrated)"))] = None,
             record: Annotated[str | None, Field(min_length=1, max_length=M.GOAL_RECORD_MAX, description=(
                 f"with `text`: the record of what the run found that the goal rests on, by its name in the ledger: {M.RECORD_NAMES}"))] = None,
             rows: Annotated[list[Row] | None, Field(description=(
                 "the rows a new result is about (none: the engagement)"))] = None,
             withdraw: Annotated[str | None, Field(pattern=M.GOAL_ID_RE, description=(
                 "the goal (G-n) to withdraw instead, yours or the kind of work's"))] = None,
             reason: Annotated[str | None, Field(min_length=3, max_length=M.SAID_MAX, description=(
                 "why you withdraw it"))] = None) -> str:
        """State a result goal from what the run found (`text` with its `record`), or withdraw one (`withdraw` with
        `reason`). In ctf mode a goal is in force as recorded; in every other mode it is a proposal that the
        operator is asked about in Needs you, with its record; it holds nothing and cannot be met until he confirms it, and
        you read his reason where he turns it down. The run's end waits only for one that he
        confirmed, reworded or reopened himself. You reword no goal: withdraw it and state another. A withdrawal is
        your request to the run's pass, which applies it or refuses it: a goal the operator stated or confirmed, or one
        whose withdrawal would leave none unmet that the run's end waits for. Refused: both or neither of `text` and
        `withdraw`, a `text` without a `record`, a record the ledger does not hold, a fourth goal from a record while three
        are neither met nor withdrawn, a withdrawal without a reason, a row the scope does not name, more than 12 goals
        standing."""
        if (text is None) == (withdraw is None):
            raise ToolRefused("name a new goal's `text`, or the goal to `withdraw`, not both")
        if text is not None and not record:
            raise ToolRefused("a new goal names the `record` it rests on")
        if withdraw is not None and not reason:
            raise ToolRefused("a withdrawal names its `reason`")
        return self._directed("goal", text=text, record=record, rows=list(rows or ()), withdraw=withdraw, reason=reason)

    def goal_met(self, goal: Annotated[str, Field(pattern=M.GOAL_ID_RE, description="the result goal (G-n)")],
                 results: Annotated[list[M.GoalResult], Field(min_length=1, max_length=M.FACET_IDS_MAX, description=(
                     "the achieved results that together show the goal met, of one row or of several: where a finding "
                     "documents one, name that one, since the way drawn for the operator and the client ends there"))]) -> str:
        """Declare a result goal met by the achieved results that together show it, whether or not a handler named the
        goal on one. That they show the whole goal is your judgement: the operator reads what you named and can reopen
        the goal. Refused: a goal unknown, withdrawn, not confirmed, met already or the coverage goal (it is read from
        the rows); a facet its row does not hold, one not achieved, and one achieved before the operator last reopened
        the goal, each named with its reason; and a goal whose evidence facet is open or waiting on a row you name."""
        return self._directed("goal_met", goal=goal, results=_dumped(results))

    def goal_records(self, answers: Annotated[list[M.GoalAnswer], Field(max_length=M.GOALS_MAX, description=(
            "each result goal in force that is unmet, once, with the records that answer it; empty when none is"))],
                     leads: Annotated[Sequence[M.LeadWorth], Field(max_length=M.GOAL_LEADS_MAX, description=(
            "the leads nobody settled that you would have a scout look at, the one that matters most first"))] = ()) -> str:
        """While `roe.depth` is `recon`, name for each goal the records that answer it, and the leads worth a look. It
        declares no goal met and sends no scout: "Recon complete" shows the operator each goal with its records, and his
        approval declares met those that have some; it shows each lead with your sentence and the command by which he
        alone sends a scout. A later call replaces this one whole until he answers: a goal left out reads as answered by
        no record, a lead left out as one of the rest. Refused: a record the ledger does not hold, a goal named twice,
        unknown, withdrawn, not confirmed, met already or the coverage goal, a lead `/lead settle`
        would not take for its host (settled there, picked, a target's; no host named, or one that is excluded, closed,
        login-only or not in the inventory), and any call while `roe.depth` is `testing`."""
        return self._directed("goal_records", answers=_dumped(answers), leads=_dumped(leads))

    def ask(self, question: Annotated[str, Field(min_length=5, max_length=M.SAID_MAX, description=(
            "a decision (say what approve and what deny mean) or a question for facts the ledger cannot answer"))]
            ) -> str:
        """Ask the operator one question the ledger cannot answer: a gate on the run, which the operator approves or
        denies with a note. It holds no row and no start, so the run goes on while it waits. Its decision wakes no turn:
        your next turn reads it with its note. Refused: a turn that holds a message of the operator's (put the question
        in your answer there), a question of yours still pending (one at a time), a question asked before, pending or
        decided."""
        return self._directed("ask", question=question)

    def promote(self, assets: Annotated[list[str], Field(min_length=1, description=(
                    "what the inventory section of the planner-chain lens lists, each by the key its line gives (a "
                    "cluster's is `ext:…` or `int:…`), or by its host where it gives none"))], reason: Reason) -> str:
        """Ask that assets of the inventory, or clusters of the map's hosts that look alike, become targets, each a
        coverage row worked like any other: an asset makes its host a target, a cluster its first host, which its
        handler proves a weakness on and confirms it on the cluster's other hosts. You promote nothing yourself. Under
        the operator's settings the ask is recorded as one gate on the run naming the assets and clusters, which the
        engagement's gate policy decides (the operator on a supervised run; an unattended run denies it unless the
        operator's `roe.auto_approve` names `promote`); is a card of the operator's `/inventory promote` in supervised
        mode, whose approval runs it as the operator's; or is journaled and applied to nothing: the result says which.
        An approval makes each a target on its own, and one the scope refuses by then is left out. Refused: more than
        30 named; more than the run's target budget leaves (`budgets.target_budget`, a cluster is one
        target; the lens shows what is left); one named twice, an asset that is no entry of the inventory, that a target
        goes by already or that an ask still open names; a cluster no map host goes by; a loopback, link-local or
        reserved address; a login-only host; one the scope excludes or does not cover (an asset of class owned,
        third-party or unknown joins the scope through its `new-host` or `scope` gate first: a promotion adds no
        scope)."""
        return self._directed("promote", assets=_promotion_keys(assets), reason=reason)

    def picture(self, text: Annotated[str, Field(min_length=1, description=(
            "your picture, whole: what of your reading of the engagement the ledger's records do not hold"))],
                status: Annotated[M.PlannerStatus | None, Field(description=(
            "where the run stands, for the operator, worded as your role file says under \"How you write to the "
            "operator\"; left out, the one before stands"))] = None) -> str:
        """Replace your picture whole. It is recorded at once, a later call replaces it, and a fresh session of yours
        reads it before the ledger's digest. On an engagement that
        gates secrets a value that reads as a secret is redacted, in the status too, and the result says how many were.
        Refused past 8,000 characters, the redacted text counted."""
        gated = self.st.secret_gated()
        text, n = SD.redacted(text, gated)
        if len(text) > M.PICTURE_MAX:
            raise ToolRefused(f"the picture is {len(text)} characters as it is recorded, past {M.PICTURE_MAX}: "
                              "shorten it")
        if status is not None:
            told = {k: SD.redacted(v, gated) for k, v in status if v}
            n += sum(hidden for _, hidden in told.values())
            try:
                status = M.PlannerStatus(**{k: v for k, (v, _) in told.items()})
            except ValueError:
                raise ToolRefused("a text of the status is past its bound once its secrets are redacted: shorten it") from None
        kept = self._directed("picture", text=text, status=status)
        return kept + (f"; {n} value(s) that read as a secret redacted" if n else "")

    def classify(self, message: Annotated[str, Field(min_length=1, max_length=64, description=(
                     "the operator's message, by the id its block gives ([message <id>])"))],
                 kind: Annotated[M.MessageKind, Field(description=(
                     "question: asks what is so; knowledge: gives a fact from outside the run; direction: says what "
                     "to work or how; restriction: forbids or bounds something; lift: removes a restriction; "
                     "correction: says the run did something wrong; control: asks for a stop, a finish, a hold or a "
                     "reopen; other"))]) -> str:
        """Name what one operator's message this turn answers is, once per message: the turn's record keeps the kind
        beside the message, and a message you name none of is recorded unclassified. It holds no reply back. A
        question is answered from the ledger, knowledge becomes a lead whose basis is the message's id, direction a stage
        or a steer, a restriction a card for the operator's `/order` (never a steer carrying the limit in your
        words), a lift a card for the lift of the order it names, a control a card for that command. Refused: an id
        that is no message this turn answers."""
        return self._directed("classify", message=message, kind=kind)

    def propose(self, command: str, why: Annotated[str, Field(max_length=M.SAID_MAX)]) -> str:
        """Propose one operator command as a card the operator approves, edits or dismisses; call it once per card.
        `command` is a console line (`/steer 10.0.0.5 enumerate the API first`, `/approve 10.0.0.5 <note>`); `why` is
        the one sentence the card shows. The line is checked now and refused unless the command is one you may
        propose, its arguments parse and it is available in the engagement's state. Nothing runs until the operator
        approves; you read the outcome with the operator's next message."""
        if self.ctx.on_propose is None:
            raise ToolRefused("this session proposes nothing")
        return self.ctx.on_propose(command, why)
