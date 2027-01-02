"""The tools that write to the ledger or ask the coordinator: the `record_*` tools, made for each session from
`RECORDS`, and the bodies of `LedgerTools` (ingest, requests, helpers, verdicts, documents and the skill lookups).
docs/architecture/worker-tools.md tells the design (Records, The gate's answer, Fixtures and removals and others).

- The records go through `recording`. A gate, tool, listener or lease request and a helper's booking are applied here.
- The store reads neither the pod nor the scope, so what a record needs of them is checked here.
- The docstrings of the public methods of `LedgerTools` and the `Record.doc` texts are what the model reads."""
from __future__ import annotations

import asyncio
import inspect
import posixpath
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from functools import partial
from types import NoneType, UnionType
from typing import Annotated, Any, Literal, Union, get_args, get_origin

from pydantic import BaseModel, ConfigDict, Field, create_model
from pydantic_core import to_jsonable_python

from magi.engagement.deliverables import EVIDENCE_MAX_BYTES, POD_ROOT, audited, credential_values, held, leak
from magi.engagement.render import Hit, said
from magi.exec import gateway as GW
from magi.exec.service import POD_FAILURES, ExecError, files_given
from magi.ingest import FORMATS, ingest
from magi.ingest import artifacts as AK
from magi.ingest.nxc import unread
from magi.pods import provisioning as PV
from magi.pods import requirements as RQ
from magi.skills import topics
from magi.skills.service import Open
from magi.state import access as AC
from magi.state import accounts
from magi.state import attempts as AT
from magi.state import capability as CP
from magi.state import chain_links as CL
from magi.state import facets as FC
from magi.state import fixtures as FX
from magi.state import footholds as FH
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import goals as GL
from magi.state import helpers as HS
from magi.state import internal_names as IN
from magi.state import inventory as IV
from magi.state import leases as LS
from magi.state import listeners as L
from magi.state import models as M
from magi.state import picks as PK
from magi.state import tracks as TR
from magi.state import waits as WT
from magi.state.findings import PATH_FACT, path_refusal, proof_grade
from magi.state.fold.coverage import is_row_key, row_key
from magi.state.fold.findings import (
    by_draft,
    claimed_lead,
    draft_record,
    finding_key,
    is_draft,
    proof_binding,
    proof_pointer,
    review_note,
    review_severity_refusal,
    reviewed,
    revise_capped,
    verdict_refusal,
)
from magi.state.fold.handlers import ASK_INSTEAD, NO_PLANNER
from magi.state.fold.leases import DERIVED, Derivations, unusable
from magi.state.models import HOST_GATES, OBSERVED_MIN, PROOF_SHOWS, SAID_MAX
from magi.state.refusal import GateDecided, UseAsked
from magi.state.rows import container_kind, find, pod_key, pod_path
from magi.state.secret_gate import secret_gate, shown_cred
from magi.state.views import spawn as SV

from . import artifacts as MA
from . import autoingest as AI
from . import bruteguard, credguard, leadcheck, noiseguard
from . import codecheck as CC
from . import proofcheck as PC
from . import skillhint as SH
from .linecheck import check_content
from .noiseguard import CRACKERS
from .recording import journal, recorded, recorded_each
from .refusal import ToolRefused
from .registry import Bodies

_SKIP = frozenset({"kind", "actor", "stamp"})
HELPER_LOOK_S = 0.25                    # how often `helper_wait` reads the ledger for its helper's return
GATEWAY_S = 10.0                        # how long a listener's booking waits for the pod's gateway to take it


def _non_null(ann: Any) -> Any:
    """`ann` without None: a field optional on the event that the tool requires."""
    if get_origin(ann) in (Union, UnionType) and NoneType in (args := get_args(ann)):
        rest = tuple(a for a in args if a is not NoneType)
        return rest[0] if len(rest) == 1 else Union[rest]  # noqa: UP007
    return ann


@dataclass(frozen=True)
class Record:
    """A typed record tool. Its parameters are the fields of the event models it records, less `omit`. With several
    models `keys` names, per model, the field that picks it (None: the model recorded when no other key is given)."""
    name: str
    models: tuple[type[BaseModel], ...]
    doc: str
    keys: tuple[str | None, ...] = ()
    omit: frozenset[str] = frozenset()          # fields a worker never sets: store-stamped ids, operator decisions
    require: frozenset[str] = frozenset()       # optional event fields a worker must name
    own: str | None = None                      # the field the worker's own target fills when omitted
    many: int | None = None                     # the list form: the entries one call takes
    lists: tuple[str, ...] = ("entries",)       # the list form's parameter per model, each optional with several
    fields: dict[type[BaseModel], frozenset[str]] = field(init=False, repr=False, compare=False)
    signature: inspect.Signature = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        names = {m: frozenset(f.alias or n for n, f in m.model_fields.items() if n not in _SKIP | self.omit)
                 for m in self.models}
        object.__setattr__(self, "fields", names)
        object.__setattr__(self, "signature", self._signature())

    def _entries(self) -> inspect.Signature:
        """The signature of the list form: a list of objects per model. A single model's list holds one object at least;
        with several models each may be left out."""
        one = len(self.models) == 1
        params = []
        for name, model in zip(self.lists, self.models, strict=True):
            fields: dict[str, Any] = {n: (f.annotation, f) for n, f in model.model_fields.items()
                                      if n not in _SKIP | self.omit}
            entry = create_model(f"{model.__name__}Entry", __config__=ConfigDict(extra="forbid"), **fields)
            info = Field(min_length=1 if one else 0, max_length=self.many, description=f"at most {self.many} a call")
            params.append(inspect.Parameter(name, inspect.Parameter.KEYWORD_ONLY, annotation=Annotated[list[entry], info],
                                            default=inspect.Parameter.empty if one else []))
        return inspect.Signature(params, return_annotation=str)

    def _signature(self) -> inspect.Signature:
        """A keyword-only parameter per field: the annotation of the first model that has it, the first description."""
        if self.many:
            return self._entries()
        params: dict[str, inspect.Parameter] = {}
        for model in self.models:
            for n, f in model.model_fields.items():
                if n in _SKIP | self.omit or n in params:
                    continue
                desc = next((g.description for m in self.models if (g := m.model_fields.get(n)) and g.description), "")
                if len(self.models) > 1:
                    only = [k or "a new item" for k, m in zip(self.keys, self.models, strict=True) if n in m.model_fields]
                    desc = f"({only[0]} only) {desc}".strip() if len(only) == 1 and n not in self.keys else desc
                if n == self.own:
                    desc = f"{desc} (default: your own target)".strip()
                required = (n in self.require or (len(self.models) == 1 and f.is_required())) and n != self.own
                ann = _non_null(f.annotation) if required else f.annotation
                base = Annotated[(ann, *f.metadata)] if f.metadata else ann
                info = Field(alias=f.alias or None, description=desc or None)
                params[n] = inspect.Parameter(n, inspect.Parameter.KEYWORD_ONLY,
                                              annotation=Annotated[base if required else base | None, info],
                                              default=inspect.Parameter.empty if required else None)
        return inspect.Signature(list(params.values()), return_annotation=str)

    def event(self, given: dict[str, Any], own: str | None) -> dict[str, Any]:
        """The event the call records: the model its key picks, the fields given, the worker's target for `own`."""
        given = to_jsonable_python({k: v for k, v in given.items() if v is not None}, exclude_none=True)
        model = self.models[0]
        if len(self.models) > 1:
            named = [m for k, m in zip(self.keys, self.models, strict=True) if k and k in given]
            if len(named) > 1:
                raise ToolRefused(f"{self.name} records one of {' or '.join(k for k in self.keys if k)} per call")
            fallback = [m for k, m in zip(self.keys, self.models, strict=True) if k is None]
            if not named and not fallback:
                raise ToolRefused(f"{self.name} needs one of {' or '.join(k for k in self.keys if k)}")
            model = (named or fallback)[0]
        if extra := sorted(given.keys() - self.fields[model]):
            key = self.keys[self.models.index(model)] if self.keys else None
            raise ToolRefused(f"{', '.join(extra)}: not a field of {key or 'this'} record — it takes "
                              f"{', '.join(sorted(self.fields[model]))}")
        if given.get("pointer") or any(isinstance(f, dict) and f.get("pointer") for f in given.get("facts") or ()):
            raise ToolRefused("a pointer into an artifact is the harness's, set by the selection rules over a file it "
                              "kept: record the fact without one")
        if self.own and self.own in self.fields[model] and self.own not in given and own:
            given[self.own] = own
        return {"kind": model.model_fields["kind"].default, **given}


class Outcome(BaseModel):
    """What came of the logins of one credential or account."""
    kind: Literal["login.seen"] = "login.seen"
    answers: dict[M.WordAnswer, list[str]] = Field(min_length=1, description=(
        "answer -> hosts: `admin` administers the place, `runs` ran a command on the host, `opened` logged in, `refused` is not "
        "or no longer accepted, `unseen` is not clear or never got there (it also takes the range a command named)"))
    place: M.LoginPlace = Field(description=(
        "what the right stands on: `host`, the system itself, or `service`, the application, API or store behind `service` alone"))
    service: str = Field(default="", description="what the login went over: `443/tcp`, `ssh`")
    cred: str = Field(default="", description="the credential used; left out for an account got without one, as by a shell")
    accounts: list[str] = Field(default=[], description=(
        "who got in, `REALM\\name` or the host's own `name`: with no `cred`, or where it is not the account `cred` is recorded for"))
    finding: str | None = Field(default=None, description="the F-id that documents how the right was gained")

    def events(self) -> list[dict[str, Any]]:
        """A `login.seen` for each realm the accounts name; the store refuses what no record holds."""
        by_realm: dict[str, list[str]] = {} if self.accounts else {"": []}
        for text in self.accounts:
            if (who := accounts.named(text)) is None:
                raise ToolRefused(f"{text!r} is no one account: write `REALM\\name`, `name@realm` or `name`")
            by_realm.setdefault(who.realm or "", []).append(who.name)
        return [{"kind": self.kind, "basis": "word", "cred": self.cred, "service": self.service, "place": self.place, "realm": realm,
                 "answers": {answer: dict.fromkeys(hosts, names) for answer, hosts in self.answers.items()},
                 **({"finding": self.finding} if self.finding else {})} for realm, names in by_realm.items()]


class Hop(BaseModel):
    """A link of the chain as a session tells it, or the number of one it takes back."""
    kind: Literal["chainlink"] = "chainlink"
    start: Literal["outside"] | M.End | None = Field(default=None, description=(
        "what you came from: `outside`, the pod with nothing held; an access as the run holds it, by its place and level; a secret, by "
        "`credential` alone; or the effect of a finding, by `finding` alone. Left out where you do not know"))
    end: M.End | None = Field(default=None, description="what you gained, in the same forms")
    via: str | None = Field(default=None, min_length=1, description="the technique, in a few words, with any caveat")
    credential: str | None = Field(default=None, description="the reference of the credential it used")
    finding: str | None = Field(default=None, description=M.ChainLink.model_fields["finding"].description)
    reaches: list[M.Filled] = Field(default=[], max_length=M.REACHES_MAX, description=M.ChainLink.model_fields["reaches"].description)
    failed: int | None = Field(default=None, ge=1, description="alone: the number of a link that was wrong, which takes it back")


RECORDS: tuple[Record, ...] = (
    Record("record_map", (M.MapUpsertHost, M.MapUpsertComponent), keys=("host", "component"),
           omit=frozenset({"drop_hostnames", "run", "guessed"}), lists=("hosts", "components"), many=M.MAP_ENTRIES_MAX, doc=(
        "Record surface facts of several hosts or source components: each object of `hosts` is a `host` with its ports, "
        "facts, hostnames, os and its other addresses; each of `components` a `component` with its entrypoints, each HTTP route named "
        "`METHOD /path` as the application serves it, and facts. Recording a host or component again merges into it. "
        "Each entry is admitted on its own: the reply names each refused one by its list and position, with the reason, "
        "and the others are recorded.")),
    Record("record_inventory", (M.InventoryUpsert,), omit=frozenset({"asset_kind", "scope_item", "pointer", "mx", "run"}),
           many=M.INVENTORY_ENTRIES_MAX, doc=(
        "Record assets of the inventory, one object of `entries` each: a hostname, an address or a service's URL, "
        "with what it resolves to, where it was seen, whose it is and what shows that, and once the census ran "
        "whether it is live, the classes of service seen on it and where it stands against the client's register. "
        "An entry is no target: recording it probes nothing, places no row and brings nothing into scope. An asset "
        "outside the scope joins it only through a gate (rules/core.md §2). Recording an asset again merges into its "
        "entry: `resolves_to`, `sources` and `services` are added to, and every other field you give replaces the "
        "entry's. Each entry is admitted on its own: the reply counts those recorded and names each refused one by its "
        "position in `entries`, with the reason. Refused, that entry left out: an asset that is no hostname, address "
        "or URL (a wildcard, a host:port, a network, a URL with a user, a query or a fragment); one on a login-only host "
        "(`scope.login_only`); a `read` of a host that is not of the part your assignment lists; a class other than "
        "`unknown` when the entry holds no `evidence` and you give none.")),
    Record("record_cred", (M.CredSet, M.AccountSet), keys=(None, "common"),
           omit=frozenset({"valid_on", "status", "account", "sharing", "owner", "session_of", "ends_turn", "drain",
                           "retires", "drained", "renewed"}), doc=(
        "Record a credential as a reference (never the value) and where it may work (`suspected_on`); where it logged in is "
        "record_outcome's. A new one needs type and found_on. It starts pending: using a recovered one waits for the cred-use gate (ctf: approved on "
        "record). A test account you created is recorded with test_account=true and `fixture`, its fx-N, on its "
        "first record: from the coordinator's next pass it is in use where that fixture's creation was approved and "
        "barred where it was denied, else in use once its `account` gate is approved. A session "
        "you obtain by logging in is recorded with derived_from=<the account>, under one reference you record again "
        "when it rotates; on a single-session account your login turn goes back once you recorded it. A session of "
        "an exclusive account is used only by the row that holds the account, and a single-session account's "
        "password only by the row holding its login turn: the account guard refuses any other row's use. A "
        "derived_from leading to another account than the session's is refused. On a password you cracked it names the hash. A session recorded before its "
        "account became exclusive is retired until the account's holder, after a fresh login, records it again. "
        "cred=<ref> with common=true alone gives a test account you created to the other rows "
        "of its host; another row's is refused. How rows share an account is the operator's (an exclusive one is "
        "asked with gate_request). A `username` in words needs `identity` beside it. Its fields: rules/core.md §7, "
        "Ledger tools.")),
    Record("record_outcome", (Outcome,), lists=("outcomes",), many=M.OUTCOMES_MAX, doc=(
        "Say what came of the credentials you used and which accounts you hold, an entry a credential and place with its hosts "
        "by answer: a web session, a token, a database login, a shell. Each credential you used on a host owes one before you "
        "hand back, unless the harness read the answer from a tool's output; `unseen` is a full answer. `refused` ends the right "
        "the credential gave there, so say it only of an answer you saw. Record a new credential first. Each entry stands alone: "
        "the reply names each refused one by its position, with the reason.")),
    Record("record_finding", (M.FindingAdd,), omit=frozenset({"id", "site", "withdraws"}),
           require=frozenset({"severity", "draft", "root_cause"}), own="scope_item", doc=(
        "Record one finding from its draft, its evidence, its severity and its root cause (rules/core.md §3: the draft "
        "and its fields; §7: the proof). The reply names the id the store gives it and whether the harness found the "
        "proof's marker (checked) or not (claimed); recording the same `draft` again refers to the same finding. "
        "Recording an accepted finding again with another proof, or with its proof's file changed since its check, "
        "withdraws its accept: the finding goes back to review. Refused, nothing recorded, beside what rules/core.md "
        "§3 and §7 say it refuses: a severity the engagement's proof floor covers without a checked proof (re-run the "
        "step with `exec` and cite that job); an `artifact` that is no non-empty file of your pod's evidence directory; a "
        "draft that takes a lead's id without a checked proof, at any severity. A scout that works a picked host records "
        "about that host alone, with a checked proof: `facet` is the one lead the finding answers, or left out for a flaw "
        "no lead names. "
        "On a target with source code (a repository, or a target whose source code is one) the harness reads the "
        "repository before it records: `fix_site` names the file by its path in the repository and a function that "
        "file defines (`inc/_db.inc:connectCompany`, never a line, a call or a pod path; none when the patch lands in "
        "no function), and a code block of the draft that quotes the repository opens with a comment holding only "
        "`path:lines` (`// src/app/auth.py:40-52`) and then quotes those lines as the file has them, spacing and blank "
        "lines aside. A fix site or a cited block the repository does not hold is refused, naming it.")),
    Record("record_attempt", (M.Attempt,), omit=frozenset({"access", "account"}), own="scope_item", doc=(
        "Record one try at a success condition (facet) on your target (rules/core.md §7: the outcomes, what counts, "
        "what the note holds). It is recorded whatever the facet's state, and the reply says when it closes nothing, "
        "as on a facet an answer or a ledger record closes. A try that names a CVE, in `cve` or as its facet, is also on "
        "the step your host holds about that CVE, whichever row of the host holds it: it closes the step as it closes its "
        "own facet, and the reply says when that step was settled already. An achieved facet owes a finding decision: `finding` (the "
        "F-NNN that documents it) or `not_a_finding` (why it is none), with the achieving record or later on the "
        "achieved facet again. `goal` goes with the achieving record or later, as the finding decision.")),
    Record("record_answer", (M.FacetAnswer, M.FacetWaive), omit=frozenset({"scope_item", "fact"}),
           lists=("answers", "does_not_apply"), many=M.FACETS_ANSWERED_MAX, doc=(
        "Settle facets of your own row that a fact or a ledger record closes: each of `answers` closes a facet a fact "
        "closes with its value, in the shape the facet was opened with, and the evidence/ file that shows it; each of "
        "`does_not_apply` says a facet a fact or a record closes cannot or should not be taken here, with its kind and "
        "reason, and the facet then waits for the planner's or the operator's ruling: leave it until then. A facet an "
        "attempt closes takes a handler's record_attempt instead. Each entry is recorded on its own: the reply names "
        "each facet answered or waiting and each refused entry, by its list and position, with the reason. An entry "
        "that settles nothing is recorded and the reply says why.")),
    Record("record_deadend", (M.DeadendAdd,), omit=frozenset({"id", "waits"}), own="target", doc=(
        "Record a dead end (rules/core.md §7: what it names; §9: when a structural one is a claim, what `why` then "
        "names, when `confirms` is given, when it takes `unless`); the reply names its id (DE-n). Refused, nothing "
        "recorded: `unless` without an entry of `awaits` for each condition, or with one that waits for a right, an open "
        "port or a host in scope the run holds already; `facets`, or `unless` with its `facet`, on a target that is not your "
        "own row (the host row of a lead's row included); `confirms` with `unless`, or naming a dead end recorded with "
        "`unless`; from a scout that works a picked host, more than one lead in `facets`, a lead of another host, "
        "`generalizes` or `confirms`. Where no lead names what it ends, `facets` is left out, and with `unless` `facet` names "
        "it in a few words.")),
    Record("record_met", (M.DeadendMeet,), omit=frozenset({"reason", "wait", "host", "login"}), doc=(
        "Record that a record meets a condition of a dead end your brief lists as closed unless it (rules/core.md §9: "
        "which ones the harness meets itself): `deadend`, the number of the `condition`, and the one record that meets it, "
        "`finding` (a finding's or a lead's id), `fact` with the map host or component it is `on`, or `cred` (a recorded "
        "credential's reference). The facet keeps the counts it had; a held row, or one set aside with no verdict, waits "
        "for the operator's reopen. Refused, nothing recorded: a dead end of another host, one that is not closed unless a "
        "condition, or a credential that is not recorded, is denied or did not log in.")),
    Record("record_chainlink", (Hop,), doc=(
        "Record how the run came from one thing it gained to the next, once it has happened: `end`, what was gained, `via` the technique and, "
        "where you know it, `start`. An end is an access (a host, the service on it where it is not the machine itself, and the level held "
        "there), a secret that was used (`credential`), or an effect a finding shows that gives no access, such as the data of other customers "
        "(`finding`). One of an account's levels is recorded as its right by the same call, so give the level you saw and make no second call "
        "for it; the link's `credential` or the end's `account` says whose it is. A `start` has to be `outside` or something the ledger holds: "
        "otherwise nothing is recorded, and the refusal lists what the run holds there. Left out, the reply says what the harness works out. "
        "Recording the same link again updates it. A wrong link is taken back by its number in `failed`, given alone: the right your word gave "
        "goes with it, and what a tool showed stays. A lead, a rejected finding or an unknown one is refused in `finding`. What is no link: a "
        "credential you found (record_cred has `found_on` and `derived_from`), a login with a recorded credential (record_outcome), a route or "
        "a tunnel (the harness sees it), a step you only plan (record_lead). The reply to a link that reaches an access nobody had names the "
        "unmet result goals of your target and of the engagement: look for them with it (rules/core.md §7).")),
    Record("record_lead", (M.LeadAdd,), omit=frozenset({"id", "scope_item", "by", "source", "origin", "basis", "asset", "on"}), doc=(
        "Record a lead: a claim that owes its proof, `claim` with what you `saw`, and its `site` when it is a flaw at "
        "a place (rules/core.md §7: when, and what a lead owes the row it lands on). On a host it is the host's, "
        "whichever of its rows records it, and the run opens a row of its own for it at its next pass, which works "
        "it in your place. On a repository it is addressed to your own row (a helper's "
        "to its handler's) and owes an answer there, or, with `for_class`, to the open audit surface that has that slug, "
        "else to the repository's row. While the target has open leads on the same subject (on a host the `topic`, `other` "
        "apart; on a repository the `for_class` or the file of the `site`), nothing is recorded yet: the reply lists the "
        "newest, and the call that names those you read in `apart` records yours. From a picked host it is about another host alone, which `host` names, and waits for "
        "the operator's pick. The reply names the lead's id and the row that owes it now. Refused, "
        "nothing recorded: a `for_class` on a host, from a helper, or of no surface a repository takes; on a target with "
        "source code a `saw` that names no path:lines, or a `site` the repository does not hold; on a list, a "
        "range or a picked host no `host`, a picked host's own name, and a `host` anywhere else; a `topic` not in the list, missing on a host or given on a repository; a `site` a lead or a finding of your host already "
        "records, which the refusal names; past the leads one session may record.\n\nThe topics, each with the "
        f"question its lead asks:\n{topics.SLOT}")),
    Record("record_cleanup", (M.CleanupSet, M.CleanupAdd), keys=("id", None),
           omit=frozenset({"scope_item", "created_by", "removal_decision"}),
           doc=("Record a loose end you left on your target, or a state others use before you change it (what, where, "
                "cleanup_kind, removal; the reply names its id), or update by its id one you recorded or a fixture you registered (status resolved once removed "
                "or reverted and checked gone; note for what you learned since). What is registered as a fixture first "
                "and which removal waits for its destructive gate: rules/core.md §2, Fixtures and clean-up.")),
    Record("record_fixture", (M.FixtureAdd,), omit=frozenset({"id", "scope_item", "created_by"}), doc=(
        "Register an object you are about to create on your target (an account, a record, an uploaded file), before "
        "you create it (rules/core.md §2, Fixtures and clean-up: what `removal` is, what the registration starts, "
        "when `capability` names a finding); the reply names its id (fx-N).")),
    Record("record_report", (M.FindingReport,), doc=(
        "Record the report text of one accepted finding, named by its id (F-NNN, as your digest lists it): its "
        "description, its business risk and its remediation as a manager assigns it and as an engineer applies it. "
        "These four fields are all of a finding that a rendered document prints as prose: its title, severity, proof, "
        "instances, entry points and reproduction steps are printed from the ledger, so repeat none of them and state "
        "no finding count, severity tally or overall rating. A text that holds a ledger id (F-NNN, FT-n, DE-n, fx-N), a job "
        "id, an evidence/ path or the engagement's name is refused: refer to another finding by its title or by what "
        "it is, and to a capture by what it shows. Each field is paragraphs, lists or fenced code; a heading, a table "
        "row or a rule is refused. Recording a finding again replaces its four fields.")),
    Record("record_summary", (M.ReportSummary,), doc=(
        "Record the engagement's executive summary: what the assessment showed about the organisation's exposure and "
        "what limits that reading, in business terms, with no technique detail. The rendered documents add the scope, "
        "the rules of engagement, the severity tally, the overall rating and the remediation priorities from the ledger, so state no count, "
        "tally or rating and repeat no finding's title, severity, proof or reproduction step. A "
        "summary that holds a ledger id, a job id, an evidence/ path or the engagement's name is refused: name a "
        "finding by what it is. It is paragraphs, lists or fenced code; a heading, a table row or a rule is refused. "
        "Recording it again replaces it.")),
)


def _typed(rec: Record, fn):
    """`fn` as the tool of `rec`: its name, its description and the schema the client sees."""
    fn.__name__ = fn.__qualname__ = rec.name
    fn.__doc__ = rec.doc
    fn.__signature__ = rec.signature
    return fn


def _record_tool(rec: Record, ctx, st):
    def fn(**given: Any) -> str:
        return recorded(ctx, st, [rec.event(given, ctx.scope_item)])[0]
    return _typed(rec, fn)


LOOK = "This link reaches a foothold nobody had: before anything else, look with it for each goal below (rules/core.md §7)."
ENDING_LOOK = ("This link reaches a foothold nobody had and your turn is ending: make the look for each goal below the next stage your "
               "hand-back names (rules/core.md §7).")


def _ended(st: dict, mp: Mapping, hop: Hop, end: M.End, derived: Derivations) -> tuple[M.End, list[dict[str, Any]]]:
    """(the end of `hop`, an access by its machine and with the account its credential is a way to where it names none; the outcomes that
    record the right there, none where a tool showed it already or the account holds more)."""
    if isinstance(end, M.SecretEnd):
        if end.credential == hop.credential:
            raise ToolRefused("`credential` is what the secret of `end` was got with, and not that secret: leave it out where nothing was used")
        return end, []
    if isinstance(end, M.EffectEnd):
        if hop.finding not in (None, end.finding):
            raise ToolRefused(f"a link that ends at the effect of {end.finding} is made by that finding: name no other in `finding`")
        return end, []
    at = _by_machine(st, mp, end)
    if end.level not in FH.RANK or FH.in_code(end.host):
        return at, []
    if end.level == "runs" and end.service:
        raise ToolRefused("commands run on a machine: leave `service` out of `end`")
    if not (end.account or hop.credential):
        raise ToolRefused(f"`{end.level}` is an account's: name it in the end's `account`, or the `credential` that got in")
    who, need = end.account, FH.RANK[end.level]
    if who is None:
        name, realm = AC.whose(st, hop.credential or "", derived)
        who = (f"{realm}\\{name}" if realm else name) or None
    at = at.model_copy(update={"account": who})
    mine = AC.key_named(st, AC.machines(st, mp, (at.host,))[at.host].called, who) if who else None
    for r in AC.held_at(st, mp, (at.host,))[at.host]:
        same = mine == f"{'' if r.realm == r.host else f'{r.realm}/'}{r.account.casefold()}" if mine else hop.credential in r.creds
        if same and (r.service if r.place == AC.SERVICE else "") == end.service and (r.strength > need or r.shown >= need):
            return at, []
    word = Outcome(answers={AC.RIGHTS[need]: [end.host]}, place="service" if end.service else "host", service=end.service,      # type: ignore[dict-item]
                   cred=hop.credential or "", accounts=[end.account] if end.account else [], finding=hop.finding)
    return at, word.events()


def _by_machine(st: dict, mp: Mapping, end: M.LinkEnd) -> M.LinkEnd:
    """`end` by the key of its machine, so that two sessions that name one place by two addresses write one foothold."""
    if FH.in_code(end.host):
        if not TR.is_repo(st, end.host):
            raise ToolRefused(f"{end.host} is no host: name the host alone and the service in `service`; in a code audit, the repository's row")
        return end
    if not (host := AC.host_key(end.host)):
        raise ToolRefused(f"{end.host!r} is no host: name one, and the service in `service`")
    return end.model_copy(update={"host": AC.machines(st, mp, (host,))[host].key})


_WORKED_OUT = {"credential": "worked out from where the credential was found", "support": "worked out from the tunnel"}


def _start_words(st: dict, mp: Mapping, end: M.End) -> str:
    """What code says of where `end` was gained from, for a link that left its start out."""
    step = FH.way(st, mp, FH.gain(st, mp, end))[-1]
    if step.start is None:
        return ("its start: from outside" if step.by else
                "its start is unknown: once you know it, record the link again with `start` and take this one back")
    return f"its start, {_WORKED_OUT.get(step.by, 'as the records join it')}: {FH.gain_text(step.start)}"


def _link_tool(rec: Record, ctx, st):
    """`record_chainlink`: the link, with the right it tells of in one write, or the one it takes back; what code works out of a start that
    was left out, and the unmet goals to look for when it reaches a foothold that nobody had."""
    def fn(**given: Any) -> str:
        hop, named = Hop.model_validate({k: v for k, v in given.items() if v is not None}), {k for k, v in given.items() if v}
        if hop.failed is not None:
            chain = st.state.get("attack_chain") or ()
            if named != {"failed"} or hop.failed > len(chain):
                raise ToolRefused(f"`failed` stands alone and names a link by its number, 1 to {len(chain)}: nothing recorded")
            return recorded(ctx, st, [{"kind": hop.kind, **dict(zip(("from", "to", "via"), CL.ends(chain[hop.failed - 1]), strict=True)),
                                       "status": "failed"}])[0]
        if hop.end is None or hop.via is None:
            raise ToolRefused("a link names its `end` and its `via`: nothing recorded")
        with st.borrowed() as (state, mp):
            end, word = _ended(state, mp, hop, hop.end, st.projected(DERIVED))
            start = _by_machine(state, mp, hop.start) if isinstance(hop.start, M.LinkEnd) else hop.start
            fresh = isinstance(end, M.LinkEnd) and not FH.in_code(end.host) and not any(
                FH.covers(h.at, FH.Foothold(end.host, end.service, end.level)) for h in FH.held(state, mp, (end.host,)))
        finding = hop.finding or (end.finding if isinstance(end, M.EffectEnd) else None)
        ev = {"kind": hop.kind, "from": FH.end_text(start), "to": FH.end_text(end), "via": hop.via, "status": "confirmed",
              "start": start if start is None or isinstance(start, str) else start.model_dump(exclude_none=True), "end": end.model_dump(exclude_none=True),
              **({"credential": hop.credential} if hop.credential else {}), **({"finding": finding} if finding else {}),
              **({"reaches": hop.reaches} if hop.reaches else {})}
        lines = recorded(ctx, st, [ev, *({**x, "link": CL.ends(ev)} for x in word)])      # first the link: its start was held before the right
        if start is None and not (isinstance(end, M.LinkEnd) and FH.in_code(end.host)):
            with st.borrowed() as (state, mp):
                lines.append(_start_words(state, mp, end))
        if fresh and (goals := GL.unmet_results(st.state, ctx.scope_item)):
            lines += [ENDING_LOOK if ctx.wrapping_up else LOOK, *(f"  {g['id']}: {g['text']}" for g in goals)]
        return "\n".join(lines)
    return _typed(rec, fn)


def _deadend_tool(rec: Record, ctx, st):
    """`record_deadend`, which takes no condition the run meets already (`waits.refusal`)."""
    def fn(**given: Any) -> str:
        ev = rec.event(given, ctx.scope_item)
        if no := WT.refusal(st, ev.get("awaits") or ()):
            raise ToolRefused(no)
        return recorded(ctx, st, [ev])[0]
    return _typed(rec, fn)


def _met_tool(rec: Record, ctx, st):
    """`record_met`, which takes no credential that no row may use (`leases.unusable`)."""
    def fn(**given: Any) -> str:
        if (cred := given.get("cred")) and (no := unusable(st, cred)):
            raise ToolRefused(no)
        return recorded(ctx, st, [rec.event(given, ctx.scope_item)])[0]
    return _typed(rec, fn)


def _admitted(ctx, st, events: Mapping[int, dict[str, Any]], refused: dict[int, str]) -> dict[int, str]:
    """Record the `events` of a list form, by position, but those in `refused`; each is admitted on its own. The deltas
    by position; the store's refusals are added to `refused`."""
    kept = {n: ev for n, ev in events.items() if n not in refused}
    said: dict[int, str] = {}
    for n, result in zip(kept, recorded_each(ctx, st, list(kept.values())), strict=True):
        (said if isinstance(result, str) else refused)[n] = str(result)
    return said


def _map_tool(rec: Record, ctx, st):
    """`record_map`: an event per entry, each admitted on its own. A call that records none is a refusal."""
    def fn(**given: list[BaseModel]) -> str:
        named = [(f"{name} {n}", e) for name in rec.lists for n, e in enumerate(given.get(name) or (), 1)]
        if not named:
            raise ToolRefused("name one entry at least, in hosts or components")
        events, refused = dict[int, dict[str, Any]](), dict[int, str]()
        for i, (_at, e) in enumerate(named):
            try:
                events[i] = rec.event(e.model_dump(exclude_unset=True), None)
            except ToolRefused as why:
                refused[i] = str(why)
        said = _admitted(ctx, st, events, refused)
        lines = [f"{named[i][0]}: refused: {why}" for i, why in sorted(refused.items())]
        if not said:
            raise ToolRefused("no entry was recorded\n" + "\n".join(lines))
        reply = "\n".join([f"recorded {len(said)} of {len(named)} entries", *lines, *said.values()])
        return SH.hinted(ctx, [events[i] for i in said], reply)
    return _typed(rec, fn)


def _cred_tool(rec: Record, ctx, st):
    """`record_cred`. Recording a retired session again after a new login revives it in the same write, by an
    `account.set` of its own: the credential's record writes no account rule."""
    def fn(**given: Any) -> str:
        ev = rec.event(given, ctx.scope_item)
        evs = [ev]
        if ev.get("derived_from") and LS.renews(st.state, ctx.scope_item, ev["cred"]):
            evs.append({"kind": M.AccountSet.model_fields["kind"].default, "cred": ev["cred"], "renewed": True})
        return SH.hinted(ctx, [ev], recorded(ctx, st, evs)[0])
    return _typed(rec, fn)


def _outcome_tool(rec: Record, ctx, st):
    """`record_outcome`: an event a realm of each entry, each admitted on its own."""
    def fn(**given: list[BaseModel]) -> str:
        entries, refused, said = given[rec.lists[0]], dict[int, str](), list[str]()
        events, of = list[dict[str, Any]](), list[int]()
        for n, e in enumerate(entries, 1):
            try:
                found = Outcome.model_validate(e.model_dump(exclude_unset=True)).events()
            except ToolRefused as why:
                refused[n] = str(why)
            else:
                events += found
                of += [n] * len(found)
        for n, got in zip(of, recorded_each(ctx, st, events), strict=True):
            if isinstance(got, str):
                said.append(got)
            else:
                refused[n] = str(got)
        lines = [f"entry {n}: refused: {why}" for n, why in sorted(refused.items())]
        if not said:
            raise ToolRefused("no entry was recorded\n" + "\n".join(lines))
        return "\n".join([*lines, *said])
    return _typed(rec, fn)


def _own_item(ctx, state: dict, item_id: str) -> dict | None:
    """Cleanup item `item_id` when it is recorded on the session's own target, else None."""
    item = find(state.get("cleanup", []), "id", item_id)
    return item if item is not None and ctx.scope_item and item.get("scope_item") == ctx.scope_item else None


def _waited(ctx, gate: Mapping[str, Any], cleared: Callable[[], bool]) -> str | None:
    """Wait for the answer to pending gate `gate`. None when it is an approval after which `cleared()` holds: the record
    goes on, its result ending with the answer. Otherwise the words the refusal ends with."""
    got = ctx.awaited(gate)
    if got is not None and got.approved and cleared():
        ctx.note(got)
        return None
    return ctx.reply(got, gate)


def _hold_removal(ctx, st, item_id: str) -> None:
    """Refuse to record cleanup item `item_id` resolved while its removal is not approved (`fixtures.removal_refusal`).
    An undecided removal gets its gate, unless one is open, and an approval that comes in time lets the record go on."""
    state = st.state
    item = _own_item(ctx, state, item_id)
    if item is not None and FX.removal(item) != FX.FREE and (no := ctx.refused({"kind": FX.GATE_KIND})):
        raise ToolRefused(f"{item_id} stays on the target as it is — {no}")
    why = FX.removal_refusal(item) if item is not None else None
    if item is None or why is None:
        return                                   # an item of another target, or none: the store's refusal
    if FX.removal(item) == FX.UNDECIDED:
        g = FX.open_gate(state, item)
        if g is not None and not GT.is_pending(g):      # decided, not written on the item yet
            why += (f" — leave it on the target as it is: the coordinator writes the decision of its removal gate on "
                    f"{item_id} at its next gate pass")
        else:
            if g is None:
                ctx.live()
                g = FX.removal_gate(ctx.scope_item, item)
                st.apply(g, actor=ctx.actor, stamp=ctx.stamp)
            told = _waited(ctx, g, lambda: FX.removal_refusal(_own_item(ctx, st.state, item_id) or item) is None)
            if told is None:
                return
            why += f" — leave it on the target as it is until its removal is approved. {told}"
    raise ToolRefused(why)


def _cleanup_tool(rec: Record, ctx, st):
    """`record_cleanup`. The store refuses the same records as `_hold_removal`, but opens no gate."""
    def fn(**given: Any) -> str:
        ev = rec.event(given, ctx.scope_item)
        if ev["kind"] == "cleanup.set" and ev.get("status") == "resolved":
            _hold_removal(ctx, st, ev["id"])
        return recorded(ctx, st, [ev])[0]
    return _typed(rec, fn)


def _capability(st, fid: str) -> tuple[dict, str, str | None]:
    """The arguments of `capability.use_refusal` for finding `fid`, read at one head of the ledger."""
    return GT.recorded(st, lambda h: (st.state, fid, CP.decision(h, fid)))


def _hold_capability(ctx, st, fid: str) -> None:
    """Refuse to register a fixture built with the primitive of finding `fid` until its capability is approved. The
    decision covers every row, so a gate open on another row is not asked again, nor waited for."""
    state, _, decided = read = _capability(st, fid)
    why = CP.use_refusal(*read)
    if why is None:
        return
    f = CP.named(state, fid)
    if f is not None and decided is None:
        si = ctx.scope_item or ctx.worker_id
        g = CP.open_gate(state, f["id"])
        if g is not None and g["handler"] != si:
            why += (f" — a capability gate is open for it on {g['handler']}, and its decision covers every target: "
                    "create nothing with that primitive, carry on with other work and register the object again once "
                    "it is decided")
        else:
            if g is None:
                ctx.live()
                g = CP.gate(si, f)
                st.apply(g, actor=ctx.actor, stamp=ctx.stamp)
            if (told := _waited(ctx, g, lambda: CP.use_refusal(*_capability(st, fid)) is None)) is None:
                return
            why += f" — create nothing with that primitive until it is approved. {told}"
    raise ToolRefused(f"{why} — nothing registered")


def _fixture_tool(rec: Record, ctx, st):
    """`record_fixture`. It takes `removable` and `type` only where the operator decides on objects their author cannot
    remove (`OwnerProfile.unremovable`), and there `removable` is required."""
    says = ctx.unremovable_asks
    if not says:
        rec = replace(rec, omit=rec.omit | {"removable", "type"})

    def fn(**given: Any) -> str:
        ev = rec.event(given, ctx.scope_item)
        if says and "removable" not in ev:
            raise ToolRefused("say whether you can remove the object once it exists: removable=true, or removable=false "
                              "with type=<its kind in one word> — nothing registered")
        if says and not ev["removable"] and "type" not in ev:
            raise ToolRefused("removable=false names the kind of object in one word, such as type=\"message\" — nothing "
                              "registered")
        if why := ctx.refused({"kind": FX.CHANGE_GATE_KIND}):          # it is registered to be created
            raise ToolRefused(f"{why} Nothing was registered")
        if ev.get("capability"):
            _hold_capability(ctx, st, ev["capability"])
        return recorded(ctx, st, [ev])[0]
    return _typed(rec, fn)


def _removal_request(ctx, state: dict, kind: str, item_id: str, how: str) -> dict[str, Any]:
    """The `gate.open` that asks for the removal of cleanup item `item_id`, `how` in the handler's words. Refused where
    it needs no gate, is denied or is being asked; `GateDecided` when its gate is decided and not yet applied."""
    if kind != FX.GATE_KIND:
        raise ToolRefused('cleanup names the loose end a destructive gate removes: gate_request(kind="destructive", '
                          "cleanup=<its id>, next_step=<the exact removal>)")
    item = _own_item(ctx, state, item_id)
    if item is None:
        raise ToolRefused("cleanup names a loose end recorded on your target (the id record_cleanup replied with), "
                          f"not {item_id!r}")
    standing, why = FX.removal(item), FX.removal_refusal(item)
    if why is None:
        reason = ("its removal is approved" if standing == FX.APPROVED
                  else "a registered fixture is removed as registered" if FX.is_fixture(item)
                  else "a loose end that is no artifact is undone as its removal or its note spells it")
        raise ToolRefused(f"{item_id} needs no gate: {reason} — remove exactly that, check it is gone and record it "
                          "resolved")
    if standing == FX.DENIED:
        raise ToolRefused(why)
    if (g := FX.open_gate(state, item)) is not None and not GT.is_pending(g):
        raise GateDecided(f"the removal gate of {item_id} is {g['status']}", dict(g))
    if g is not None:
        raise ToolRefused(f"a gate is open for the removal of {item_id}: nothing recorded, its decision comes as "
                          "rules/core.md §2 says")
    return FX.removal_gate(ctx.scope_item, item, how)


def _fixture_request(ctx, state: dict, kind: str, fids: Sequence[str], step: str) -> dict[str, Any]:
    """The `gate.open` of a state change on fixtures of the session's row. It asks about the types of object that stay
    on the target, less those approved on the host already; a type denied there refuses the request."""
    if kind != "state-change":
        raise ToolRefused('fixture names the objects of yours a state change acts on: gate_request(kind="state-change", '
                          "fixture=<its fx-N id, or a list of them>, next_step=<the change>)")
    si = ctx.scope_item or ctx.worker_id
    items = []
    for fid in dict.fromkeys(fids):
        if (item := FX.registered(state, si, fid)) is None:
            raise ToolRefused(f"{FX.change_refusal(state, si, fid)} — nothing recorded. A state change on anything "
                              'else is asked with gate_request(kind="state-change", next_step=...) and no fixture')
        items.append(item)
    types = sorted({x["type"] for x in items if FX.stays(x)})
    word = GT.recorded(ctx.store, lambda h: {t: said.status for t in types if (said := GA.stands(h, GA.STAYS, t, si))})
    if denied := [GA.stays_reach(TR.hostkey(si), t) for t, status in word.items() if status == "denied"]:
        raise ToolRefused(f"the operator denied {'; '.join(denied)}: a hard block, and no gate opens for it — nothing "
                          "recorded. Record what you did not create resolved, its note saying so, and say in your "
                          "hand-back what stays untested")
    return FX.change_gate(si, items, step, [t for t in types if t not in word])


_EXCLUSIVE_GATE = "account-exclusive"


def _exclusive_request(ctx, state: dict, kind: str, cred: str, step: str) -> dict[str, Any]:
    """The `gate.open` that asks that account `cred` be one row's at a time. The decision covers every row, so a gate
    open on any row refuses it (`GateDecided` for the session's own when it is decided and not yet applied)."""
    if kind != _EXCLUSIVE_GATE:
        raise ToolRefused("cred names the credential a cred-use gate asks about, or the account an account-exclusive "
                          'gate marks: gate_request(kind="account-exclusive", cred=<a test account of your host>, '
                          "next_step=<what breaks when rows share it>)")
    if not cred:
        raise ToolRefused('an account-exclusive gate names the account it marks: gate_request(kind="account-exclusive", '
                          "cred=<a test account of your host>, next_step=<what breaks when rows share it>)")
    si = ctx.scope_item or ctx.worker_id
    if (why := LS.exclusive_refusal(state, si, cred)) is not None:
        raise ToolRefused(f"{why} — nothing recorded")
    if (g := next((g for g in GT.of(state, kind=_EXCLUSIVE_GATE)
                   if LS.same_account(state, cred, (g.get("facts") or {}).get("cred") or "")), None)) is not None:
        if not GT.is_pending(g) and g["handler"] == si:
            raise GateDecided(f"the account-exclusive gate of {cred} is {g['status']}", dict(g))
        raise ToolRefused(f"an account-exclusive gate is open for {shown_cred({'cred': g['facts']['cred']})[0]} on "
                          f"{g['handler']}: its decision covers every row — nothing recorded")
    return GA.gate(_EXCLUSIVE_GATE, si, step, cred=cred)


_USE_GATE = "cred-use"


def _use_request(ctx, cred: str, why: str) -> dict[str, Any] | str:
    """The `gate.open` that asks for the use of `cred`, or the call's answer when the use needs no gate: the credential
    guard decides, as for a use. The store refuses the opening while another row's gate asks (`UseAsked`)."""
    p = credguard.requested(ctx, cred)
    if p is None:
        return f"approved: the use of {shown_cred({'cred': cred})[0]} needs no gate — nothing recorded, take the step now"
    if isinstance(p, str):
        raise ToolRefused(p)
    return {**p.ask.event, "next_step": p.ask.gate["next_step"], "facts": {**p.ask.event["facts"], "reason": why}}


def _path_request(state: dict, ev: dict[str, Any], fid: str) -> dict[str, Any]:
    """`gate.open` `ev` naming lead or finding `fid` as what its step serves (ADR-0039): one of the row's own, rated
    high or critical. The gate policy asks `findings.path_refusal` again at each gate pass."""
    if (why := path_refusal(state, ev["scope_item"], fid)) is not None:
        raise ToolRefused(f"finding: {why} — nothing recorded")
    return {**ev, "facts": {**(ev.get("facts") or {}), PATH_FACT: fid}}


# the parameter a request of each kind asks about in a gate of its own, beside a gate for the subjects of its step
_APART = {FX.GATE_KIND: "cleanup", "state-change": "fixture"}


def _subject_forms(kind: str, given: dict[str, str | list[str]], alone: bool) -> dict[str, list[str]]:
    """The subjects a `gate_request` names, each as the sorted values in the form they are compared in
    (`gate_ask.subject_form`). `alone`: the request names what its kind does not ask beside them (`_APART`)."""
    out: dict[str, list[str]] = {}
    for name, raw in given.items():
        values = [v for v in ([raw] if isinstance(raw, str) else raw) if v.strip()]
        try:
            if values:
                out[name] = sorted({GA.subject_form(name, v) for v in values})
        except ValueError as e:
            raise ToolRefused(f"{e} — nothing recorded") from None
    if not out:
        return out
    if alone:
        raise ToolRefused("cred and a crack's target each name a request of their own, and beside build, burst, endpoint and "
                          'object a request names cleanup only with kind="destructive" and fixture only with '
                          'kind="state-change": ask about them in another — nothing recorded')
    if kind not in GA.STEP_KINDS:
        raise ToolRefused(f"build, burst, endpoint and object name what your own step touches, on a gate of kind "
                          f"{', '.join(sorted(GA.STEP_KINDS))}, not {kind} — nothing recorded")
    if GA.BUILD in out and kind not in GA.BUILD_KINDS:
        raise ToolRefused('a build runs behind gate_request(kind="state-change", or "destructive" when its vetting says '
                          "it deletes, overwrites or crashes) — nothing recorded")
    if tools := [f for f in out.get(GA.BURST, ()) if f.startswith(GA.TOOL) and f.removeprefix(GA.TOOL) not in CRACKERS]:
        raise ToolRefused(f"burst {', '.join(tools)} names no guessing tool the noise guard counts "
                          f"({', '.join(sorted(CRACKERS))}) — nothing recorded")
    return out


def _subjects_left(ctx, si: str, subjects: dict[str, list[str]]) -> tuple[dict[str, list[str]], list[str], str | None]:
    """(the `subjects` still to be asked about, what is said of the others, the reply when none is left, else None).
    What an open gate asks about or a lasting approval covers is left out; a lasting denial refuses the request."""
    host, left, said, stands = TR.hostkey(si), dict[str, list[str]](), list[str](), dict[tuple[str, str], GA.Word | None]()
    by = dict[tuple[str, str] | None, dict]()      # the open gates that ask about a subject; under None: none does
    if not subjects:
        return left, said, None
    with ctx.store.pinned():
        history, state = ctx.store.projected(GT.HISTORY), ctx.store.state
        for name, values in subjects.items():
            for v in values:
                g = GA.asking(state, si, name, v)     # a decided one too: its decision is told by a session's read
                word = stands[name, v] = (None if g is not None and not GT.is_pending(g) or GA.SUBJECTS[name].denial != "turned"
                                          else GA.stands(history, name, v, si))
                asks = g if word is None else None
                by[None if asks is None else GT.identity(asks)] = asks or {}
                if word is not None:
                    said.append(f"an approval of {name} {v} stands on {host} for good")
                elif g is not None:
                    said.append(f"the open {g['kind']} gate on {g['handler']} asks about {name} {v}")
                else:
                    left.setdefault(name, []).append(v)
    if denied := GA.denials(stands, host):
        raise ToolRefused(f"{denied}: a hard block, and no gate opens for it again — nothing recorded. Do not reshape the "
                          "step to get past it.")
    if left:
        return left, said, None
    gates = [g for g in by.values() if g]
    if gates and len(by) == 1:
        return left, said, ctx.reply(ctx.awaited(gates[0]), gates[0])
    waits = ("".join(f". {w}" for w in dict.fromkeys(map(ctx.waits_for, gates)))
             or ". Ask any other step in a request that names none of these")
    return left, said, f"{'parked' if gates else 'standing'}: nothing recorded — {'; '.join(said)}{waits}"


def _asked_elsewhere(kind: str, next_step: str) -> None:
    """Refuse a `gate_request` for what a worker asks with another call. An install is told by the step's text, on an
    operator gate."""
    if kind == FX.CHANGE_GATE_KIND:
        raise ToolRefused('a state change on a fixture of yours is asked with gate_request(kind="state-change", '
                          "fixture=<its fx-N id>, next_step=<the change>)")
    if kind == CP.GATE_KIND:
        raise ToolRefused("a finding's capability is asked for where you register what you build with it: "
                          "record_fixture(what, where, removal, capability=<the finding's F-n id>)")
    if kind == "operator" and PV.requested(next_step) is not None:
        raise ToolRefused("an install is asked for with tool_request(tool=<manifest id>, packages=[...] or "
                          "project=<requirement file>, reason)")


def _new_host_address(ctx, kind: str, address: str) -> str | None:
    """The address a new-host gate's hostname was seen on, in the form of `models.gate_address`. Refused on another gate
    kind, for what is no address of a host and for one the scope excludes."""
    if kind != "new-host":
        raise ToolRefused('address belongs to a new-host gate: gate_request(kind="new-host", host=<hostname>, '
                          "address=<IP>)")
    try:
        found = M.gate_address(address)
    except ValueError as e:
        raise ToolRefused(str(e)) from None
    _joins(ctx, found or address)
    return found


def _joins(ctx, host: str) -> None:
    """Refuse a gate whose approval would bring `host` into scope while the scope excludes it."""
    if ctx.scope is not None and ctx.scope.classify(host) == "excluded":
        raise ToolRefused(f"{host} is in scope.out, denied by the operator or closed since it or a neighbour began to refuse "
                          "us: no gate opens it. Do not contact it; continue your assignment.")



_DRAFT_LINES = 10**9            # a draft is read whole: a section past any cut-off would read as missing
# a `#`/`##` heading line (up to three spaces before it), its text without closing `#`s or a trailing colon
_HEADING = re.compile(r" {0,3}#{1,2}\s+(.+?)[\s#:]*")


def _sections(text: str) -> dict[str, str]:
    """A draft's `#`/`##` headings, case-folded, each with the text under it up to the next one (a heading line inside
    a fenced code block is text, a `###` one too)."""
    out: dict[str, str] = {}
    head = None
    for line, kind in CC.draft_lines(text):
        m = _HEADING.fullmatch(line) if kind == "text" else None
        if m is not None:
            head = m.group(1).casefold()
            out.setdefault(head, "")
        elif head is not None:
            out[head] += line.strip()
    return out


def _sections_refusal(text: str, sections: Sequence[str]) -> str | None:
    """Why draft `text` lacks one of the `sections` of its kind of work or leaves one empty; None when it fills each.
    Letter case does not count in a heading."""
    found = _sections(text)
    missing = [s for s in sections if s.casefold() not in found]
    empty = [s for s in sections if found.get(s.casefold()) == ""]
    if not missing and not empty:
        return None
    lacks = [f"no {', '.join(missing)} section" if missing else "", f"an empty {', '.join(empty)}" if empty else ""]
    return (f"has {' and '.join(x for x in lacks if x)}: a finding draft on this engagement fills a `## <section>` "
            f"heading with its text for each of {', '.join(sections)} (rules/core.md §3)")


def _check_sections(ex, draft: str, sections: Sequence[str]) -> str:
    """The text of finding draft `draft`, read in the pod; refused unless it fills each of `sections`."""
    key = pod_key(draft) or draft
    try:
        text = ex.read_file(key, offset=1, limit=_DRAFT_LINES)
    except ExecError as e:
        raise ToolRefused(f"the draft {key} could not be read ({str(e)[:160]}): nothing was recorded — call "
                          "record_finding again once it is written") from None
    if (why := _sections_refusal(text, sections)) is not None:
        raise ToolRefused(f"{key} {why} — nothing was recorded")
    return text


def _printed(ctx, hint: str = "", **texts: str | None) -> None:
    """Refuse a record one of whose `texts`, by parameter name, holds an internal name: a client's report prints them as
    recorded. `hint`: what the worker does instead, beyond rewording."""
    slug = ctx.slug
    for name, text in texts.items():
        if text and (why := IN.refusal(text, slug)) is not None:
            raise ToolRefused(f"{name}: {why}, and the client's report prints this text as recorded. Say it without "
                              f"them: another finding by what it is, a capture by what it shows{hint} — nothing was "
                              "recorded")


_MARKER_HINT = ("; a marker is a line the target printed, or for a value you plant on the target the string "
                "proof_marker gives you")


def _no_evidence(ex, name: str, path: str, shown: str) -> str | None:
    """Why `path`, given as `name`, shows nothing: it is no non-empty file of the pod's evidence directory. None when it is
    one. The store reads no pod, so a call asks here."""
    return None if ex.evidence_holds(path) else (f"{name} {path} is no non-empty file of your pod's evidence directory: "
                                                 f"save what shows {shown} there and name that file")


def _finding_tool(rec: Record, ctx, st, ex):
    """`record_finding`. The finding and the check of its proof are one write, and the check names the proof it read:
    when the draft's record cites another by then, the whole record is refused."""
    def fn(**given: Any) -> str:
        ev = rec.event(given, ctx.scope_item)
        proof = ev.get("proof")
        cited: dict[str, Any] = proof if isinstance(proof, dict) else {}
        _printed(ctx, _MARKER_HINT, title=ev.get("title"),
                 **{"proof.marker": cited.get("marker"), "proof.observed": cited.get("observed")})
        text = _check_sections(ex, ev["draft"], ctx.finding_sections) if is_draft(ev.get("draft") or "") else ""
        state = st.state
        repo = TR.repository(state, ev["scope_item"]) if ev.get("scope_item") else None
        if repo is not None:
            CC.check(ex, repo, ev.get("fix_site"), text)
        row = draft_record(state, finding_key({"draft": ev.get("draft")}), st.instances)
        outcome, pointer, read = None, ev.get("proof"), None
        if pointer is not None:
            try:
                outcome = PC.check(M.FindingProof.model_validate(pointer), ex, st, ctx.scope)
            except ExecError as e:
                raise PC.read_failure(e) from None
        elif row is not None and row.get("proof_state") == "checked":    # recorded again without one: it keeps its own
            held = row["proof"]
            pointer, read = proof_pointer(held), proof_binding(row)
            outcome = PC.Outcome("checked", digest=held.get("digest"), note=held.get("note"), grade=held.get("grade"),
                                 stream=held.get("stream"))
        unproven = outcome is None or outcome.state != "checked"
        if unproven and PC.floor_covers(ctx.proof_floor, ev.get("severity")):
            raise PC.floor_refusal(ctx.proof_floor, ev["severity"], outcome)
        if unproven and ctx.settles:
            raise PC.look_refusal(ev.get("facet"), outcome)
        if unproven and (lead := claimed_lead(st.loaded(state, ev), ev.get("scope_item"), ev["draft"], ev.get("root_cause"),
                                              ev.get("fix_site"))) is not None:
            raise PC.lead_refusal(lead, outcome)
        if (why := _no_evidence(ex, "artifact", ev["artifact"], "the finding")) is not None:
            raise ToolRefused(f"{why} — nothing was recorded")
        events = [{**ev, "actor": ctx.actor, "stamp": ctx.stamp}]
        if outcome is not None:
            events.append({"kind": "finding.proof", "actor": "coordinator", "draft": ev["draft"], "proof": pointer,
                           "state": outcome.state, "digest": outcome.digest, "note": outcome.note,
                           "grade": outcome.grade, "stream": outcome.stream, "proof_sha": read})
        out = recorded(ctx, st, events, actors_given=True)[0]
        if outcome is not None and ev.get("proof") is not None:
            out = f"{out}\nproof: {outcome.words}"
        return SH.hinted(ctx, [ev], out)
    return _typed(rec, fn)


_READ_LINES = re.compile(r"[^\s:]+:\d+")       # what a lead's `saw` names on a row with a repository: path:lines


def _lead_tool(rec: Record, ctx, st, ex):
    """`record_lead`. On a row with a repository `site` is checked as a finding's fix site, where the finding that
    proves the lead is filed. The lines `saw` names are not read."""
    def fn(**given: Any) -> str:
        ev = rec.event(given, ctx.scope_item)
        if ctx.role != "handler" and ctx.scope_item:
            ev["scope_item"] = ctx.scope_item         # a helper's lead lands on its handler's row
        if ctx.scope_item and (why := topics.refusal(ev.get("topic"), TR.kind_of(st.state, ctx.scope_item).leads_home)):
            raise ToolRefused(f"{why} — nothing was recorded")
        listed = bool(ctx.scope_item) and container_kind(st.state, ctx.scope_item) is not None
        if ctx.settles:
            own = TR.host_of(ctx.scope_item)
            if PK.its_own(st, ctx.scope_item, ev.get("host") or own):
                raise ToolRefused(f"what you meet on {own} you end yourself: record_finding, or record_deadend, with no lead first. A "
                                  "lead of yours is about another host, which `host` names — nothing was recorded")
        elif listed != bool(ev.get("host")):
            raise ToolRefused(("host: your row is a list or a range, so name the one host the claim is about" if listed else
                               "host: only a lead recorded on a list or a range names one, your row is its host")
                              + " — nothing was recorded")
        repo = TR.repository(st.state, ctx.scope_item) if ctx.scope_item else None
        if repo is not None:
            if _READ_LINES.search(ev["saw"]) is None:
                raise ToolRefused("saw names no path:lines: say which lines of which file of the repository you read "
                                  "(src/app/files.py:40-52) — nothing was recorded")
            if ev.get("site"):
                try:
                    CC.check(ex, repo, ev["site"])
                except ToolRefused as e:
                    raise ToolRefused("site is held to a finding's fix_site, where the finding that proves this lead "
                                      f"is filed: {e}") from None
        if ctx.scope_item and (found := leadcheck.alike(st, ctx.scope_item, ev)):
            return leadcheck.asked_first(st.state, found, ctx.scope_item, "a fact it lacks goes in record_map")
        said = recorded(ctx, st, [ev])[0]
        return f"{said}; owed by {FC.owing(st.state, st.state['findings'][-1]) or 'no row yet'}"
    return _typed(rec, fn)


def _answer_tool(rec: Record, ctx, st, ex):
    """`record_answer`: an event per entry, each admitted on its own; a call that records none is a refusal."""
    lists = dict(zip(rec.lists, rec.models, strict=True))

    def fn(**given: list[BaseModel]) -> str:
        named = [(name, n, {"kind": lists[name].model_fields["kind"].default,
                            **to_jsonable_python(e.model_dump(exclude_none=True)), "scope_item": ctx.scope_item})
                 for name in rec.lists for n, e in enumerate(given.get(name) or (), 1)]
        if not named:
            raise ToolRefused("name one entry at least, in answers or does_not_apply")
        refused: dict[int, str] = {}
        was = st.state
        held = FC.subjects(was, ctx.scope_item)
        recon, runs = {f["id"] for f in held if FC.recon(f)}, {f["id"] for f in held if FC.by_run(f)}
        for i, (_name, _n, ev) in enumerate(named):
            if ctx.role == "scout" and ev["facet"] not in recon:
                refused[i] = "it is no recon step: the target's handler settles it"
            elif ev["facet"] in runs:
                refused[i] = "the harness's run closes it, with or without a result: no session answers it"
            elif ev["kind"] != "facet.answer":
                continue
            elif why := _no_evidence(ex, "evidence", ev["evidence"], "the answer"):
                refused[i] = why
            elif fact := FC.lays(was, ctx.scope_item, ev["facet"], ev["value"]):     # stamped: the fold reads no facet
                ev["fact"] = fact
        _admitted(ctx, st, {i: ev for i, (_name, _n, ev) in enumerate(named)}, refused)
        now = st.state
        lines = [f"{named[i][0]} {named[i][1]} ({named[i][2]['facet']}): "
                 + (f"refused: {refused[i]}" if i in refused else
                    FC.answer_words(now, ctx.scope_item, named[i][2]["facet"], named[i][2]["kind"]))
                 for i in range(len(named))]
        if len(refused) == len(named):
            raise ToolRefused("no entry was recorded\n" + "\n".join(lines))
        return "\n".join([f"recorded {len(named) - len(refused)} of {len(named)} entries", *lines])
    return _typed(rec, fn)


def _attempt_tool(rec: Record, ctx, st):
    """`record_attempt`. The store admits a try whatever the state of its facet and past the row's ceiling, so the reply
    says when it closed nothing and when the ceiling is reached."""
    def fn(**given: Any) -> str:
        ev = rec.event(given, ctx.scope_item)
        si, label = ev["scope_item"], AT.facet_name(str(ev.get("facet") or ev.get("cve") or "").strip())
        cve = AT.tried_cve(label, ev.get("cve"))
        was = FC.label_state(st.state, si, label, cve)
        out = recorded(ctx, st, [ev])[0]
        now = st.state
        if (row := FC.row_of(now, si)) is not None and (at := AT.attempt_ceiling(now, row)).reached:
            out += f" (target {at.used}/{at.cap}) !! target ceiling reached"
        if words := FC.attempt_words(now, si, label, ev.get("outcome") or "failed", was, cve):
            out = f"{out}\n{words}"
        return out
    return _typed(rec, fn)


def _not_its_to_read(ctx, ev: Mapping[str, Any]) -> str | None:
    if ev.get("read") is None or ((found := IV.keyed(ev["asset"])) is not None and IV.host(found[0]) in ctx.reads):
        return None
    return f"{ev['asset']}: `read` is for a host of the part your assignment lists, and this is none"


def _inventory_tool(rec: Record, ctx, st):
    """`record_inventory`: an event per entry, each admitted on its own; a call that records none is a refusal. A
    login-only host is refused here, since the store reads no scope."""
    row = {"scope_item": ctx.scope_item} if ctx.scope_item else {}

    def fn(*, entries: list[BaseModel]) -> str:
        events = [{**rec.event(e.model_dump(), None), **row} for e in entries]
        refused = {n: why for n, ev in enumerate(events)
                   if (why := IV.login_only(ctx.scope, ev["asset"]) or _not_its_to_read(ctx, ev)) is not None}
        _admitted(ctx, st, dict(enumerate(events)), refused)
        lines = [f"entry {n + 1}: {why}" for n, why in sorted(refused.items())]
        if len(refused) == len(events):
            raise ToolRefused("no entry was recorded\n" + "\n".join(lines))
        return "\n".join([f"recorded {len(events) - len(refused)} of {len(events)} entries", *lines])
    return _typed(rec, fn)


_INGEST_LINES = 200_000         # the lines ingest_file reads: a longer file is refused, never parsed in part


def _ingested(events: list[dict[str, Any]]) -> str:
    """What an ingest records: its map ports and facts (said for an empty parse too), then the rest
    (`autoingest.summary`)."""
    mapped = [e for e in events if e["kind"].startswith("map.")]
    rest = AI.summary(e for e in events if not e["kind"].startswith("map."))
    ports, facts = (sum(len(e.get(k) or ()) for e in mapped) for k in ("ports", "facts"))
    return ", ".join(p for p in (f"{ports} port(s) and {facts} fact(s)" if mapped or not rest else "", rest) if p)


def record_tools(ctx) -> list[Callable[..., str]]:
    """The bodies of the record tools (`RECORDS`) for `ctx`'s session."""
    st, ex = ctx.store, ctx.exec
    tools = []
    for rec in RECORDS:
        if rec.name == "record_finding":
            tools.append(_finding_tool(rec, ctx, st, ex))
        elif rec.name == "record_deadend":
            tools.append(_deadend_tool(rec, ctx, st))
        elif rec.name == "record_met":
            tools.append(_met_tool(rec, ctx, st))
        elif rec.name == "record_cred":
            tools.append(_cred_tool(rec, ctx, st))
        elif rec.name == "record_outcome":
            tools.append(_outcome_tool(rec, ctx, st))
        elif rec.name == "record_cleanup":
            tools.append(_cleanup_tool(rec, ctx, st))
        elif rec.name == "record_fixture":
            tools.append(_fixture_tool(rec, ctx, st))
        elif rec.name == "record_lead":
            tools.append(_lead_tool(rec, ctx, st, ex))
        elif rec.name == "record_map":
            tools.append(_map_tool(rec, ctx, st))
        elif rec.name == "record_inventory":
            tools.append(_inventory_tool(rec, ctx, st))
        elif rec.name == "record_answer":
            tools.append(_answer_tool(rec, ctx, st, ex))
        elif rec.name == "record_attempt":
            tools.append(_attempt_tool(rec, ctx, st))
        elif rec.name == "record_chainlink":
            tools.append(_link_tool(rec, ctx, st))
        else:
            tools.append(_record_tool(rec, ctx, st))
    return tools


def _requested(st, ex, si: str, tool: str, names: list[str],
               project: str) -> PV.ToolSpec | list[str] | RQ.ProjectVenv:
    """What a `tool_request` asks for: the venv of requirement file `project`, the Debian packages `names`, else the
    entry `tool` of the manifest."""
    if project:
        return _requested_project(st, ex, si, project)
    if names:
        if why := PV.package_refusal(names):
            raise ToolRefused(why)
        return names
    try:
        known = PV.manifest()
    except (OSError, ValueError) as e:
        raise ToolRefused(f"the tool manifest cannot be read ({str(e)[:160]}): hand back naming the tool "
                          "you need") from None
    spec = known.get(tool)
    if spec is None:
        raise ToolRefused(PV.unknown_text(tool, known))
    return spec


def _requested_project(st, ex, si: str, project: str) -> RQ.ProjectVenv:
    """The venv request for requirement file `project` of handler `si`'s own repository, read in the pod."""
    repo = TR.handler_host(st.state, si)
    if not TR.is_repo(st.state, repo):
        raise ToolRefused(f"project installs the requirements of a code audit's repository: your target {si} is "
                          "not one")
    try:
        return RQ.read_project(project, repo, lambda args: ex.sh(RQ.PROJECT_READ, args=args))
    except RQ.ProjectRefused as e:
        raise ToolRefused(str(e)) from None
    except ExecError as e:
        raise ToolRefused(f"the pod could not be read ({str(e)[:160]}): nothing requested") from None


def _refs(creds: Sequence[dict]) -> str:
    """Credential rows `creds` by reference (`secret_gate.shown_cred`), comma-separated."""
    return ", ".join(shown_cred(c)[0] for c in creds)


def _retired_only(state: dict, a: dict) -> bool:
    """Account `a` has no recorded session in use (`leases.sessions`) and one retired when it became exclusive."""
    if LS.sessions(state, a):
        return False
    refs = {a["cred"], *((o["cred"],) if (o := LS.recorded_as(state, a)) is not None else ())}
    return any(c.get("session_of") in refs and LS.acct(state, c).get("retired") for c in state["cred_approvals"])


def _review_rating(floor: str, key: str, rec: dict | None, severity: str) -> None:
    """Refuse a review's rating of `key` when it is no finding draft, or when proof floor `floor` covers the rating and
    the draft's proof is not checked. `rec`: the draft's record, None when it has none."""
    if not is_draft(key):
        raise ToolRefused(f"severity rates a finding draft; {key} is a document of the deliverable set: give none")
    state = (rec or {}).get("proof_state") or "none"
    if PC.floor_covers(floor, severity) and state != "checked":
        raise ToolRefused(f"a {severity} rating needs a checked proof on this engagement (proof floor: {floor}) and the "
                          f"proof of {key} is {state}: accept without a severity (it keeps "
                          f"{(rec or {}).get('severity') or M.UNRATED}) or revise naming the proof it needs")


_VERDICTS = ("accept", "revise", "reject", "detach")
_ROW_VERDICTS = ("accept", "reject")


def _gate_review_text(ctx, reasoning: str, cross_note: str, observed: str | None = None) -> None:
    """On an engagement that gates secrets, refuse a verdict whose texts hold a literal secret, the reasoning read whole
    and as the ledger's note cuts it. A target's name is no secret (`EventStore.past_names`)."""
    if not ctx.store.secret_gated():
        return
    texts = {"reasoning": reasoning, "reasoning (its ledger note)": review_note(reasoning), "cross_note": cross_note,
             "observed": observed or ""}
    for name, text in texts.items():
        secret_gate(ctx.store.state["engagement"]["owner"], f"verdict.{name}", text, ctx.store.past_names(text))


def _row_verdict(ctx, row: str, verdict: str, reasoning: str, cross_note: str, severity: str | None,
                 duplicate_of: str | None, claim: str | None = None) -> str:
    """A reviewer's verdict on the coverage verdict of `row`, a row of its review. The coordinator records it. What only
    a finding draft's verdict carries is refused."""
    if row_key(row) not in ctx.reviews:
        rows = sorted(k.removeprefix(row_key("")) for k in ctx.reviews if is_row_key(k))
        raise ToolRefused(f"row must be the row whose coverage verdict your review names: {', '.join(rows) or 'none'}")
    if verdict not in _ROW_VERDICTS:
        raise ToolRefused(f"a row's coverage verdict takes {'|'.join(_ROW_VERDICTS)}")
    if severity is not None or duplicate_of is not None:
        raise ToolRefused("severity and duplicate_of belong to a finding draft's verdict: give neither for a row")
    if claim is not None:
        raise ToolRefused("a claim check belongs to a finding draft's accept: give none for a row")
    _gate_review_text(ctx, reasoning, cross_note)
    if ctx.on_verdict:
        ctx.on_verdict(ctx.worker_id, {"row": row, "verdict": verdict, "reasoning": reasoning, "cross_note": cross_note})
    return f"recorded {verdict} for the coverage verdict of {row}"


def _claim_check(key: str, verdict: str, rec: dict | None, claim: str | None, shown: str | None,
                 observed: str | None) -> None:
    """Refuse a claim check the ledger would not take (`fold.findings.claim_refusal`). The accept of a finding draft
    whose proof is checked needs one, and no other verdict carries one."""
    grade = proof_grade(rec or {})
    if claim is None:
        if shown is not None or observed is not None:
            raise ToolRefused("shown and observed belong to claim=overstated: give neither without it")
        if verdict == "accept" and is_draft(key) and grade is not None:
            proof = (rec or {}).get("proof") or {}
            held = PC.held_in(proof) or "the job's .out and .err under the jobs directory, or the evidence file"
            control = f"; the control's: {files}" if (files := PC.control_in(proof)) is not None else ""
            raise ToolRefused(
                f"the proof of {key} is checked ({proof.get('kind')} {proof.get('ref')}, grade {grade}): an accept needs "
                f"the claim check. Read the outputs its proof line names ({held}{control}), compare them with the "
                "`observed` sentence and the `shows` grade, and give claim=supported, or claim=overstated with `shown` "
                "(the grade the outputs support) and `observed` (the corrected sentence)")
        return
    if claim not in M.CLAIM_VERDICTS:
        raise ToolRefused(f"claim must be {'|'.join(M.CLAIM_VERDICTS)}: output that supports nothing of the claim is a "
                          "revise, not a claim")
    if verdict != "accept" or not is_draft(key):
        raise ToolRefused(f"a claim check rides the accept of a finding draft; this verdict is a {verdict} on {key}")
    if grade is None:
        raise ToolRefused(f"the proof of {key} is not checked: there is no claim to check, give no claim")
    if claim == "supported":
        if shown is not None or observed is not None:
            raise ToolRefused("a supported claim names no shown or observed: give them only with claim=overstated")
        return
    _overstated_check(grade, shown, observed)


def _overstated_check(grade: str, shown: str | None, observed: str | None) -> None:
    """Refuse a `claim=overstated` without `shown` and `observed`, or with a `shown` above the proof's `grade`."""
    if shown is None or observed is None:
        raise ToolRefused("claim=overstated needs `shown` (reached|accepted|effect: the grade the output supports) and "
                          "`observed` (the corrected one-sentence account)")
    if shown not in PROOF_SHOWS:
        raise ToolRefused(f"shown must be {'|'.join(PROOF_SHOWS)}")
    if PROOF_SHOWS.index(shown) > PROOF_SHOWS.index(grade):
        raise ToolRefused(f"shown {shown} is above the proof's grade {grade}: a claim check only lowers it")
    if not OBSERVED_MIN <= len(observed.strip()) <= SAID_MAX:
        raise ToolRefused(f"observed is one sentence of {OBSERVED_MIN} to {SAID_MAX} characters")


def _review_checks(ctx, key: str, verdict: str, severity: str | None, duplicate_of: str | None,
                   claim: str | None = None, shown: str | None = None, observed: str | None = None) -> None:
    """Refuse a verdict on review file `key` that the ledger would not take, before the coordinator hears of it."""
    store = ctx.store
    st = store.state
    f = by_draft(st, key)
    f, inst = (f, None) if f is not None else (store.instances.of_draft(st, key) or (None, None))
    if f is not None:       # the instances the ledger's admission of the verdict reads (`EventStore.loaded`)
        st = store.loaded(st, {"kind": "finding.review", "id": (inst or f)["id"], "verdict": verdict,
                               "duplicate_of": duplicate_of})
        f = find(st["findings"], "id", f["id"])
    if (why := verdict_refusal(st, verdict, f, inst, duplicate_of, si=ctx.scope_item)) is not None:
        raise ToolRefused(why)
    if duplicate_of is not None and not is_draft(key):
        raise ToolRefused(f"duplicate_of folds a finding draft in; {key} is a document of the deliverable set: give none")
    if verdict == "revise" and f is not None and (limit := revise_capped(st, f)) is not None:
        raise ToolRefused(f"{f['id']} ({key}) has used its {limit} revise round(s): "
                          "this review decides. Call verdict again on it with "
                          "accept (state the shortfall in the reasoning) or reject (say why).")
    if severity is not None:
        _review_rating(ctx.proof_floor, key, inst or f, severity)
    _claim_check(key, verdict, inst or f, claim, shown, observed)


def _writable(ctx, name: str, content: str) -> None:
    """Refuse a document the session was not given, one for a client that holds an internal name, and an audited one
    that holds a secret. `on_deliverable` hears of the last two."""
    if name not in ctx.deliverables:
        raise ToolRefused(f"name must be one of the documents this session writes: "
                          f"{', '.join(sorted(ctx.deliverables)) or 'none'}")

    def refused(found: Sequence[Hit], why: str) -> ToolRefused:
        if ctx.on_deliverable:
            ctx.on_deliverable(ctx.worker_id, name, found)
        return ToolRefused(f"{name} {why} — nothing was written")
    if found := held(ctx.deliverables[name], content, ctx.slug):
        raise refused(found, f"is read by a third party and holds {said(found)}: names that mean nothing outside "
                             "this engagement, each with the heading it stands under. Name a finding by its title or by "
                             "the number your assignment gives it, a capture by its file name and what it shows "
                             "(rules/core.md §3); a word of the target's own that reads as one (F-16, DE-10115) is "
                             "written with a space for its hyphen (F 16)")
    if audited(ctx.deliverables[name], ctx.store):
        values = credential_values(ctx.roe.provided_credentials, ctx.eng_dir, ctx.store.state,
                                   partial(files_given, lambda: ctx.exec, limit=EVIDENCE_MAX_BYTES))
        if (secret := leak(content, ctx.store, values)) is not None:
            hit = Hit("", *(secret if secret.ref else ("apparent secret", secret.what)), "text")
            raise refused([hit], f"holds {secret.what}{secret.ref and f': {secret.ref}'}. Cite the evidence file that "
                                 "holds it, in a document a third party reads by its file name alone, and never the value")


class LedgerTools(Bodies):
    def skill_list(self) -> str:
        """Catalogue of methodology skills: each name, what it covers, and the references skill_ref opens."""
        return self.sk.index_text()

    def skill_load(self, name: str) -> str:
        """Load a skill's SKILL.md — do this before acting on its surface."""
        text = self.sk.load(name)
        self.ctx.opened.add(Open(name))
        return text

    def skill_ref(self, skill: str, name: str) -> str:
        """Open one of a loaded skill's references (one hop)."""
        text = self.sk.ref(skill, name)
        self.ctx.opened.add(Open(skill, name.removesuffix(".md")))
        return text

    def skill_search(self, query: str, limit: int = 8) -> str:
        """Find a technique, tool, protocol or error string across every skill and reference: matching sections,
        best first, each named by the skill_ref/skill_load call that opens it."""
        return self.sk.search(query, limit)

    def ingest_file(self, path: str, format: str = "nmap-xml", host: str = "") -> str:
        if format in AK.kinds():
            return self._ingest_artifact(path, AK.kinds()[format], host)
        text = self.ex.read_file(path, offset=1, limit=_INGEST_LINES)
        if text.total_lines > _INGEST_LINES:
            raise ToolRefused(f"{path} has {text.total_lines} lines and ingest_file reads {_INGEST_LINES}: nothing "
                              "recorded; record_map what it holds")
        data: str = text
        try:
            events = ingest(data, format, source=self.ctx.scope_item or self.ctx.worker_id,
                            proxied=GW.proxied(self.ex.gateway))
        except ValueError as e:                  # an unknown format, a file not of it, a parse that is no observation
            raise ToolRefused(str(e)) from None
        ledger, left = AI.Held(self.st, self.ctx.actor, self.ctx.stamp), list[str]()
        events = [kept for ev in AI.prepared(self.ctx, events, [host] if host.strip() else [],
                                             lambda why, subject, _n=1: left.append(f"left out {subject}: {why}"))
                  if (kept := ledger.news(ev)) is not None]
        deltas = recorded(self.ctx, self.st, events)
        gated = self.st.secret_gated()
        unparsed = ([AI.not_parsed(format, label, why, gated=gated) for label, why in unread(text)]
                    if format == "nxc-db" else [])
        return "\n".join([f"ingested {_ingested(events)} from {path}", *deltas, *left, *unparsed])
    ingest_file.__doc__ = ("Parse a tool output file in the pod into observations (format: "
                           f"{', '.join([*FORMATS, *AK.kinds()])}): the ports and facts of the hosts it names, a domain's users, groups, "
                           "computers and memberships, a host's shares, the inventory's assets (dnsx, subfinder, "
                           "amass, tlsx's certificate names: never a target); never a finding, a credential or a password. "
                           "`host`: the in-scope host that served the data (a domain controller). A known format a "
                           "job writes under recon/ is recorded for you when the job ends. An artifact kind (url-list: gau, waybackurls, "
                           "katana -silent output; bloodhound-zip: a BloodHound collection) is kept whole, up to 256 "
                           "MiB: artifact_query lists it and says how it is read.")

    def _ingest_artifact(self, path: str, kind: AK.Kind, host: str = "") -> str:
        """`ingest_file` of an artifact kind: the file is copied out of the pod whole and recorded, in one write, with
        what the kind's rules select of it. A file over the cap or a failed transfer keeps nothing and is journaled."""
        ctx = self.ctx
        try:            # the path's confinement, its existence, its first bytes: the stream stops one past them
            head = b"".join(self.ex.stream_file(path, limit=AI.HEAD_BYTES))[:AI.HEAD_BYTES]
        except POD_FAILURES:
            head = b""
        if not kind.sniff(head):
            raise ToolRefused(f"{path} is no {kind.name}: {kind.description}")
        try:
            stored = MA.copy_out(ctx, path, kind.name)
        except MA.NotCopied as e:
            journal(ctx, f"ingest_file ({ctx.actor}): {kind.name} {path} {e}")
            raise ToolRefused(f"{path} {e}") from None
        served = AI.in_scope(ctx.scope, [host])
        try:
            events, dropped = MA.selection(ctx, kind, stored, name=posixpath.join(self.ex.workspace, path),
                                           source=MA.source_text(None, ""), served=served)
        except ValueError as e:
            raise ToolRefused(str(e)) from None
        left = [f"left out {n} {why}: {subject}" for why, subject, n in dropped]
        ledger = AI.Held(self.st, ctx.actor, ctx.stamp)
        events = [kept for ev in AI.prepared(ctx, events, served,
                                             lambda why, subject, _n=1: left.append(f"left out {subject}: {why}"))
                  if (kept := ledger.news(ev)) is not None]
        kept = f"(artifact {stored.hash[:12]}, {stored.size} bytes kept)"
        if not events:
            return "\n".join([f"nothing new in {path} {kept}: the ledger holds what its rules select of it", *left])
        deltas = recorded(ctx, self.st, events)
        return "\n".join([f"ingested {AI.summary(events)} from {path} {kept}", *deltas[:1], *left])

    def gate_request(self, kind: str, next_step: str, host: str = "", address: str = "", cleanup: str = "",
                     fixture: str | list[str] = "", cred: str = "", target: str = "", tried: str = "", finding: str = "",
                     build: str | list[str] = "", burst: str | list[str] = "", endpoint: str | list[str] = "",
                     object: str | list[str] = "") -> str:
        """Ask for a decision before a gated step. The call waits a few seconds for the gate pass and returns its
        answer: `approved:` (take the step now), `denied:`, or `parked: gate recorded` when a person decides it or no
        answer came in time; rules/core.md §2 says what you do on each. `build`, `burst`, `endpoint` and `object` name
        what your own step touches, one value or a list: `build` the CVE ids whose build in builds/<CVE-id>/ the step
        runs (kind "state-change", or "destructive"), each one a CVE fact of your host records; `burst` each request
        loop it sends as the noise guard reads it: its path (/login, no query or trailing slash; a path covers itself
        and nothing under or above it), tool:<name> for a run of a guessing tool, or * for a loop that names no path or
        a variable one; `endpoint` the URLs or host:port services it changes; `object` the target's objects it changes,
        <type>/<name> (user/admin). They combine in one request, decided as a whole: an approval of a burst or a build
        stands on your host for good, of an endpoint or an object for this step. One an approval already covers, or an
        open gate asks about, is left out, and the reply says so. They go on kind noise, state-change, destructive,
        active-interaction, disclosure or checkpoint, never beside cred or target. Beside `fixture` (state-change) or
        `cleanup` (destructive) they get a gate of their own: the reply gives the answer of each gate, and an approval of
        one is none of the other. kind="scope" (reach
        a destination outside the declared scope) and kind="new-host" (report a host you found: once approved it joins
        scope) need host=<IP, CIDR or hostname>: one gate per destination. In ctf a range and a neighbour of the target wait
        for the operator, and an address no record of the target names is refused: record first where the target gave it. A new-host hostname takes address=<IP>, the
        address you saw it on: it decides whether the name is a target of its own or a vhost of the target owning that
        address. Without it the map and the pod's resolver decide, and a name no address is known for stays unplaced
        until you record it with record_map on its address. `fixture` names the fixtures a state-change gate is for, one
        id or a list when one action changes several (the operator's decision on one registered `removable: false` covers
        its `type` on your host, and a type he denied is refused with no gate), and `cleanup` the artifact a destructive
        gate is for, one gate per item (rules/core.md §2). kind="account-exclusive" with cred=<an account of your host>
        asks that the account be one row's at a time: say in next_step what breaks when rows share it. Approved, every
        row but its holder is refused it and its sessions, and you lease it like any exclusive account. kind="cred-use"
        with cred=<a recorded credential's reference> asks for its use, by every row on any host in scope: say in
        next_step what the use is for.
        `target` and `tried` name a `crack` gate alone: gate_request(kind="crack", target=<the hash, or the hash file,
        as it will stand in the command>, tried=<what you tried first — the local configuration files and binaries you
        read, the credential stores you checked — and what each showed>, next_step=<the exact command and why>). Offline
        cracking is a last resort: read the local configuration and binaries and settle the row's foothold checks first,
        then ask; an empty `tried` is refused. Build the final hash file first, with every hash you mean to crack, and
        name it in the first ask. The gate is the operator's in every mode, and a crack with a word list the rules of
        engagement approve needs none (rules/core.md §2); an approval covers cracking
        that target, a denial bars it, and a different crack needs its own gate. `finding` names the lead or finding of
        your own row, by its id (F-NNN), that the step serves when it is rated high or critical (rules/core.md §2). It
        is refused, nothing recorded, for another row's id, one the ledger does not hold, an instance's, and a lead or
        finding rated below high or rejected by its review. A request of any kind but operator and crack whose host,
        address or next_step names a target the scope order holds back from your row is refused, no gate opened; those
        two may name one. A kind the rules of engagement list as a refused step is refused for good, whatever was
        approved before."""
        _asked_elsewhere(kind, next_step)
        fixtures = [f.strip() for f in ([fixture] if isinstance(fixture, str) else fixture) if f.strip()]
        apart = {k: v for k, v in (("cleanup", [cleanup.strip()] if cleanup.strip() else []), ("fixture", fixtures)) if v}
        alone = bool(cred.strip() or target.strip() or kind == GT.CRACK or apart and [*apart] != [_APART.get(kind)])
        subjects = _subject_forms(kind, {GA.BUILD: build, GA.BURST: burst, GA.ENDPOINT: endpoint, GA.OBJECT: object},
                                  alone)
        if subjects and apart:
            own, step = ("; ".join(f"{name} {', '.join(values)}" for name, values in about.items()) for about in (apart, subjects))
            both = {"kind": kind, "host": host, "address": address, "tried": tried, "finding": finding}
            asks = ((own, step, {"cleanup": cleanup, "fixture": fixture}), (step, own, subjects))
            return self.ctx.batch("gate_request", [
                (about, ask := {**both, **named, "next_step": f"{next_step} — but for {rest}, which a gate of its own asks about"},
                 partial(self.gate_request, **ask)) for about, rest, named in asks])
        # a credential's own guard rules its use: one the client gave is none of those refused
        if kind != _USE_GATE and (why := self.ctx.refused({"kind": kind, "ask": kind, "facts": subjects})):
            raise ToolRefused(why)
        services = [GA.endpoint_host(e) for e in subjects.get(GA.ENDPOINT, ())]
        if kind != "operator" and kind != GT.CRACK:
            self.ctx.check_held(next_step, host, address, *services)
        seen = _new_host_address(self.ctx, kind, address) if address.strip() else None
        led: dict[str, str] = {}
        if kind in HOST_GATES and host.strip():
            _joins(self.ctx, host)
            led = self.ctx.host_facts(kind, host, seen, asked=True)
        for service in services:
            self.ctx.check_destination(service)
        if (target.strip() or tried.strip()) and kind != GT.CRACK:
            raise ToolRefused('target and tried name a crack gate alone: gate_request(kind="crack", target=..., '
                              'tried=..., next_step=...)')
        si = self.ctx.scope_item or self.ctx.worker_id
        left, said, answer = _subjects_left(self.ctx, si, subjects)
        if answer is not None:
            return answer
        try:
            facts = {**left, **led, **(noiseguard.seen(self.st, si) if kind == "noise" else {})}
            ev = GA.gate(kind, si, next_step, host=host if kind in HOST_GATES else None,
                         address=seen) | ({"facts": facts} if facts else {})
            if cleanup.strip():
                ev = _removal_request(self.ctx, self.st.state, kind, cleanup.strip(), next_step)
            if fixtures:
                ev = _fixture_request(self.ctx, self.st.state, kind, fixtures, next_step)
            if kind == _USE_GATE:
                if isinstance(use := _use_request(self.ctx, cred.strip(), next_step), str):
                    return use
                ev = use
            elif cred.strip() or kind == _EXCLUSIVE_GATE:
                ev = _exclusive_request(self.ctx, self.st.state, kind, cred.strip(), next_step)
            if kind == GT.CRACK:
                ev = bruteguard.crack_gate(self.ctx, target, tried, next_step)
            if finding.strip():
                ev = _path_request(self.st.state, ev, finding.strip())
            self.ctx.live()
            self.st.apply(ev, actor=self.ctx.actor, stamp=self.ctx.stamp)
        except (GateDecided, UseAsked) as e:     # the gate it asks is open, decided or another row's: none opens beside it
            if left:
                asked = ", ".join(f"{name} {v}" for name, values in left.items() for v in values)
                said.append(f"the open {e.gate['kind']} gate on {e.gate['handler']} asks about this step and not about "
                            f"{asked}: ask about that under a next_step of its own")
                return f"parked: nothing recorded — {'; '.join(said)}"
            return self.ctx.reply(self.ctx.awaited(e.gate), e.gate)
        return self.ctx.reply(self.ctx.awaited(ev), ev, f" Left out: {'; '.join(said)}." if said else "")

    def ask_planner(self, question: str) -> str:
        """Ask the planner one question about your own row (5 to 1000 characters): one whose answer changes what this
        session does next and that your brief, the ledger and the source do not answer, or your reply to a question a
        planner steer put to you. It returns at once and nothing waits for the answer: go on with your stage. The
        planner answers, if at all, with a steer of its own. A session asks at most three
        questions. Not for a flaw of another row's class (`record_lead`), a decision before a gated step or what is ours
        to supply (`gate_request`), or an access to the target you lack (your hand-back's `blocked_on`)."""
        si = self.ctx.scope_item
        if self.ctx.role != "handler" or not si:
            raise ToolRefused(f"ask_planner asks about a handler's own row; role {self.ctx.role} holds no row")
        reads = self.ctx.planner_reads
        if (why := reads() if reads is not None else NO_PLANNER) is not None:
            raise ToolRefused(f"{why}: nothing recorded; {ASK_INSTEAD}")
        (delta,) = recorded(self.ctx, self.st, [{"kind": "handler.ask", "scope_item": si, "question": question}])
        return f"{delta}: the planner reads it at its next turn; go on with your stage, nothing waits for an answer"

    def row_read(self, section: SV.SectionName, subject: str = "", offset: Annotated[int, Field(ge=0)] = 0) -> str:
        """One section of your own row's ledger, as the row's whole brief holds it: a section your first message left
        out, named at its end with the rows it left out, or any other of your row's. `subject` keeps the section's
        lines that name it (an id such as FT-3, DE-2 or F-001, a port such as 445/tcp, a credential's reference);
        `offset` is the line a page starts at, and a page that is not the section's end names the call that reads on.
        It reads your row alone (a subject that is another row is refused) and no event or file."""
        si = self.ctx.scope_item
        if not si:
            raise ToolRefused("row_read reads your own row; this session holds none")
        scope, reads = self.ctx.scope, self.ctx.planner_reads
        try:
            return SV.row_page(self.st, si, self.ctx.role, section, subject, offset,
                               lambda h: scope is not None and scope.holds(h),
                               planner=reads is not None and reads() is None, now=datetime.now(UTC))
        except ValueError as e:
            raise ToolRefused(str(e)) from None

    def tool_request(self, tool: str = "", reason: str = "", packages: list[str] | None = None,
                     project: str = "") -> str:
        """Ask for what the pod lacks (`command -v` finds no such tool; rules/core.md §5), `reason` saying what you
        need it for: `tool`; `packages` (at most 20 names, e.g. ["flex", "gperf"]); or, on a code audit, `project`,
        the pod path of a requirements file or pyproject.toml committed in your repository's checkout right under
        /workspace (e.g.
        "/workspace/<name>/requirements.txt"): the PyPI requirements by name it names (with its -r includes and the
        static dependencies of a project of the checkout it names, `-e .`) are pip-installed from PyPI into the venv
        /workspace/venv-<name>; a file naming anything else (another index, find-links, a constraints file, a URL, a
        VCS or path requirement outside the checkout) is refused, each such line named. The call waits for the gate
        pass's answer as `gate_request` does (rules/core.md §2): an install that takes longer is parked, and its
        outcome comes as the gate's decision."""
        si = self.ctx.scope_item
        if self.ctx.role != "handler" or not si:
            raise ToolRefused(f"tool_request asks for a handler's own target; role {self.ctx.role} holds no target")
        names = list(dict.fromkeys(packages or ()))
        if [bool(tool), bool(names), bool(project)].count(True) != 1:
            raise ToolRefused('name one of tool=<manifest id>, packages=["<Debian package>", ...] or '
                              'project="/workspace/<checkout>/requirements.txt"')
        if not reason.strip():
            raise ToolRefused("reason: say in a few words what you need the tool for")
        wanted = _requested(self.st, self.ex, si, tool, names, project)
        self.ctx.live()
        ev = PV.request_gate(si, wanted, reason)
        self.st.apply(ev, actor=self.ctx.actor, stamp=self.ctx.stamp)
        return self.ctx.reply(self.ctx.awaited(ev), ev, f" It asks for {PV.request_name(ev['facts'])}.")

    def listener_request(self, purpose: L.ListenerPurpose | None = None,
                         port: Annotated[int | None, Field(ge=1, le=L.MAX_PORT)] = None) -> str:
        """Book another callback-listener port for your target, by one of two arguments (rules/core.md §4: which to
        give, what each `purpose` is for, which ports you may bind): `purpose` books a free port the harness picks,
        `port` books that TCP port by its number, for a protocol that fixes it (SMB 445, LDAP 389). A number is refused
        when another target holds it, when the pod does not publish it and receives only on the ports it publishes, or
        when intrusion detection flags it by its number (4444). Returns the port, the ports you hold and, for a pod behind
        a gateway, the callback address, also for a port you hold already. When another target holds the number, hand back
        with waiting_for="port" once nothing else is left to do; your next stage then starts with it booked. A booking by
        `purpose` stays with your row until it closes with a verdict or the operator cancels it. One by its number also
        goes back while no session of your row or of its helpers runs and nothing in the pod listens on it, a park
        included: a later session books it again before it binds it, and a relay left listening keeps it."""
        si, published = self.ctx.scope_item, self.ctx.listener_published
        if self.ctx.role != "handler" or not si:
            raise ToolRefused(f"listener_request books for a handler's own target; role {self.ctx.role} holds no "
                              "target")
        if (purpose is None) == (port is None):
            raise ToolRefused(f"give one of purpose=<{'|'.join(L.PURPOSES)}> or port=<number>")
        held = L.held(self.st.state, si)
        if port is not None:
            if port in held:
                at = self._taken(port, self.st.state["last_seq"])
                return f"listener port {port} is already booked for {si}; ports you hold: {', '.join(map(str, held))}{at}"
            if why := L.number_refusal(st := self.st.state, port, published):
                self.ctx.refused_ports |= L.taken(st, si, [port]).keys()
                raise ToolRefused(why)
        elif purpose not in L.PURPOSES:
            raise ToolRefused(f"purpose must be one of {', '.join(L.PURPOSES)}")
        else:
            port = L.allocate(self.st.state, self.ctx.listener_pools, purpose, published, L.released(self.st.log))
            if port is None:
                raise ToolRefused(f"{L.exhausted_text(self.ctx.listener_pools, purpose, published)} — "
                                  "work with the ports you hold and say so in your hand-back")
        self.ctx.live()
        done = self.st.apply_many([{"kind": "listener.alloc", "port": port, "handler": si, "purpose": purpose or ""}],
                                  actor=self.ctx.actor, stamp=self.ctx.stamp)
        at = self._taken(port, done.positions[0])
        ports = ", ".join(map(str, L.held(self.st.state, si)))
        return f"listener port {port}{f' ({purpose})' if purpose else ''} booked for {si}; ports you hold: {ports}{at}"

    def _taken(self, port: int, position: int) -> str:
        """The words on the callback address, once the pod's gateway applied the ledger's `position`; "" for a pod with
        no gateway. A `ToolRefused` leaves the port booked: only the coordinator's pass gives it back."""
        gw = self.ex.gateway
        if gw is None:
            return ""
        if GW.wait_applied(gw, position, GATEWAY_S) and (at := GW.callback(GW.state(gw) or {})):
            return f"; callback address {at}"
        raise ToolRefused(f"the gateway did not take the booking of port {port} within {GATEWAY_S:g} seconds: no callback reaches "
                          f"it. The port stays booked for you: ask again with listener_request(port={port}), and when that is "
                          "refused too, go on without a callback and say so in your hand-back")

    def proof_marker(self) -> str:
        """A fresh marker for a value you plant on your target to prove a finding: the name of a test object, the
        text you write and read back, the path of a callback. Plant it, then cite it as the `marker` of the proof whose
        output shows it; one marker per proof. A proof whose marker is a line the target itself printed needs none."""
        if self.ctx.role != "handler" or not self.ctx.scope_item:
            raise ToolRefused(f"proof_marker issues markers for a handler's own target; role {self.ctx.role} holds no "
                              "target")
        return (f"{self.ctx.marker()} — plant exactly this string and cite it as the proof's marker; it is new, so the "
                "control you ran before does not hold it")

    def lease_account(self, cred: str = "") -> str:
        """Take a test account of your host (`cred`: its reference from your brief or the refusal that sent you here;
        empty: the first free exclusive one); what it does is the account's state, as your brief names it. An
        exclusive account no row holds is leased to your row for this session, up to the row's lease limit (a second
        identity, the victim of an access-control test, is leased here, never borrowed from another row). On a
        single-session account it takes the login turn when no row holds it, never counted against the limit: check the
        recorded session once more and log in only if it is dead; your record_cred of the session with derived_from=<the
        account>, a new one or the one still alive recorded again, gives the turn back. A refusal says what to do in its
        place. Every lease and login turn is given back when your session ends."""
        si = self.ctx.scope_item
        if self.ctx.role != "handler" or not si:
            raise ToolRefused(f"lease_account leases for a handler's own row; role {self.ctx.role} holds no row")
        if not cred:                     # the first free one; with none, one another row holds, which says what to do
            if not (pick := LS.free(self.st.state, si) or LS.others(self.st.state, si)):
                raise ToolRefused("no free test account of this host: it has none another row will give back — hand "
                                  "back `blocked_on` the account")
            cred = pick[0]["cred"]
        self.ctx.live()                  # the store's refusal (`leases.lease_refusal`) is the call's
        self.st.apply({"kind": "account.lease", "cred": cred, "scope_item": si},
                      actor=self.ctx.actor, stamp=self.ctx.stamp)
        state = self.st.state
        a = find(state["cred_approvals"], "cred", cred) or {}
        ref = shown_cred(a)[0]
        if LS.state(state, a) == LS.EXCLUSIVE:
            afresh = ("; log in afresh: no session recorded before it became exclusive is yours to use"
                      if _retired_only(state, a) else "")
            return f"test account {ref} leased to {si}; accounts you hold: {_refs(LS.held(state, si))}{afresh}"
        recorded = _refs(LS.sessions(state, a)) or "none recorded"
        return (f"login turn of {ref} taken. Check its recorded session once more ({recorded}): another row may have "
                f"renewed it. If it works, record it again with record_cred(cred=<its reference>, derived_from={ref!r}); "
                "if not, log in now and record the new session the same way, under the same reference. Either record "
                "gives the turn back; so does the end of your session")

    async def spawn_helper(self, role: str, task: str, skill: str = "", refs: list[str] | None = None,
                           constraints: str = "", surface: str = "") -> str:
        """Spawn a scout, generator, screen or cve helper; returns a helper id (helper_wait). `skill` and `refs`
        (references of that skill) are inlined in its first message. A screen helper REQUIRES
        `surface`: the host its screen session connects to (the RDP/VNC host); one screen helper per surface host runs
        at a time, whichever row spawns it. §5b and your Helpers section own the lanes. A cve helper works the product,
        version or CVE your task names; a product's advisory lookup is the coordinator's booking, once in the run."""
        si = self.ctx.scope_item
        if role not in M.HELPER_ROLES:
            raise ToolRefused(f"helpers are {', '.join(M.HELPER_ROLES[:-1])} or {M.HELPER_ROLES[-1]} only")
        if self.ctx.no_helper is None or not si:
            raise ToolRefused("helpers are not available in this session")
        refs = list(refs or [])
        if refs and not skill:
            raise ToolRefused("refs name references of `skill`: name the skill too")
        if skill and not self.ctx.skills.has(skill):
            raise ToolRefused(f"no skill {skill!r}; skills: {', '.join(m.name for m in self.ctx.skills.index())}")
        own = self.ctx.skills.refs(skill) if refs else []
        if bad := [r for r in refs if r.removesuffix(".md") not in own]:
            raise ToolRefused(f"skill {skill!r} has no reference {', '.join(map(repr, bad))}; its references: "
                              f"{', '.join(own) or 'none'}")
        if (no := self.ctx.no_helper(role)) is not None:
            raise ToolRefused(no)
        self.ctx.live()                  # the store's refusal (`fold/helpers.py`: the caps, the surface) is the call's
        at = self.st.apply_many([{
            "kind": "helper.spawn", "role": role, "scope_item": si,
            "asked": {"task": task, "constraints": constraints or None, "skill": skill or None, "refs": refs,
                      "surface": surface or None}}],
            actor=self.ctx.actor, stamp=self.ctx.stamp).positions[0]
        if self.ctx.pass_due is not None:
            self.ctx.pass_due()
        return next(self.st.log.tail(at - 1, ("helper.spawn",)))["id"]

    async def helper_wait(self, helper_id: str, max_seconds: float = 300) -> str:
        """Wait for a helper's hand-back (returns its summary). A helper that ended earlier, in this run or before a restart, answers the same way: its hand-back, or
        that its run's end cut it with what it had recorded."""
        wait, note = self.ctx.clamp_wait(max_seconds)
        text = await self._helper_told(helper_id, wait)
        return f"{note}\n{text}" if note else text

    async def _helper_told(self, hid: str, seconds: float) -> str:
        """What the ledger says of booking `hid` of the session's row once it returned (`helpers.told`), or that it
        still runs after `seconds`. The wait looks again on the loop and holds no thread: a handler may wait minutes."""
        deadline = time.monotonic() + seconds
        while True:
            self.ctx.live()
            b = HS.booking(self.st.state, hid)
            if b is None or b["scope_item"] != self.ctx.scope_item:
                raise ToolRefused(f"no helper {hid} for this target")
            if b["status"] == HS.RETURNED:
                return HS.told(b, next(e for e in self.st.log.backward(("helper.return",), scope_item=b["scope_item"])
                                       if e["id"] == hid))
            if (left := deadline - time.monotonic()) <= 0:
                return f"{hid}: still running after {seconds:.0f}s; call helper_wait again"
            await asyncio.sleep(min(HELPER_LOOK_S, left))

    def verdict(self, verdict: str, reasoning: str, file: str = "", row: str = "", cross_note: str = "",
                severity: M.Severity | None = None, duplicate_of: str | None = None, claim: str | None = None,
                shown: str | None = None, observed: str | None = None) -> str:
        """Record a review verdict for one file of your review, or with `row` instead of `file` for the coverage
        verdict of the row your review names. A verdict writes no file: a finding draft is judged as the copy your
        assignment names for it and keeps its own path as `file`, an accepted one is promoted with your review after
        it, and a document of the
        deliverable set stays as the reporter wrote it. A finding's draft takes accept|revise|reject; an instance's
        (your assignment names it `instance F-NNN.k of F-NNN`) or an entry point's (`entry point <id>.e<n> of <id>`) is
        accepted (it holds) or detached (detach: another root cause, judged as a finding of its own next round; the
        entry points of a detached instance keep their own verdicts); a row's coverage verdict takes accept (the work
        its brief shows supports it) or reject (it does not). `severity`, on the accept of a draft (a finding's, an
        instance's or an entry point's; never a row's or a document's): your rating, which becomes the draft's.
        `duplicate_of`, on an accept of a draft: the finding (F-NNN) on the same host
        this draft is an occurrence of — the draft becomes an instance of it. `claim`: the claim check, which an accept
        of a finding draft (or instance, or entry point) whose proof your assignment shows as checked needs: read the
        outputs its proof line names, the control's among them, not the draft's description of them, and compare them
        with the draft's `observed` sentence and `shows` grade; is the control the same request without the flaw?
        `supported`: the outputs show what the proof says they do. `overstated`: they show less, so also give `shown`
        (reached|accepted|effect, never above the grade the brief shows) and `observed` (the corrected account, one
        sentence of 10 to 1000 characters, which the client's report prints: it names no finding id, job id, evidence/
        path or the engagement). Output that supports nothing of the claim is a `revise` or `reject`, not a claim; a
        claim rides an accept only."""
        if file and row:
            raise ToolRefused("a verdict is on one file or on one row: give `file` or `row`, not both")
        if row:
            return _row_verdict(self.ctx, row, verdict, reasoning, cross_note, severity, duplicate_of,
                                claim or shown or observed)
        if verdict not in _VERDICTS:
            raise ToolRefused(f"verdict must be {'|'.join(_VERDICTS)}")
        if (why := review_severity_refusal(verdict, severity)) is not None:
            raise ToolRefused(why)
        key = pod_key(file)
        if key is None or is_row_key(key) or key not in self.ctx.reviews:    # one file of the session's review, however spelled
            files = sorted(k for k in self.ctx.reviews if not is_row_key(k))
            raise ToolRefused(f"file must be one of the files of your review: {', '.join(files) or 'none'}"
                              " (a file outside it gets a cross-file note in your hand-back, never a verdict)")
        _review_checks(self.ctx, key, verdict, severity, duplicate_of, claim, shown, observed)   # before the coordinator hears of it
        _printed(self.ctx, observed=observed)
        _gate_review_text(self.ctx, reasoning, cross_note, observed)    # the ledger note and the promoted file hold this text
        path = pod_path(key)
        rec = {"file": path, "verdict": verdict, "reasoning": reasoning, "cross_note": cross_note, "severity": severity,
               "duplicate_of": duplicate_of, **({"claim": claim} if claim else {}),
               **({"shown": shown, "observed": observed.strip()} if claim == "overstated" and shown and observed else {})}
        read = self.ex.read_file(self.ctx.review_copies.get(key, path), offset=1, limit=10**9)
        # what the promoted file holds, the version judged and the review after it, checked like any write of it
        note = check_content(self.ctx, path, reviewed(read, rec))
        if self.ctx.on_verdict:
            self.ctx.on_verdict(self.ctx.worker_id, rec)
        return f"recorded {verdict} for {path}" if not note else f"{note}\nrecorded {verdict} for {path}"

    def write_deliverable(self, name: str, content: str) -> str:
        """Write one document of the deliverable set to /workspace/<name> in the pod: `name` is exactly one of the
        documents your assignment lists (analysis.md, the kind of work's documents, a bug bounty's deliverables/index.md and
        deliverables/<finding id>.md for each candidate finding). A document your assignment lists as read by a third
        party is refused, and nothing is written, when it holds an internal name: a ledger id, a job id, an
        `evidence/` path or the engagement's name (`rules/core.md` §3 says how such a document names a finding and a
        capture). Such a document is refused too when it holds the value of a registered credential, and on an engagement
        that gates secrets any document that holds one or a secret; the refusal names the credential by its reference."""
        _writable(self.ctx, name, content)
        out = self.ex.write_file(f"{POD_ROOT}/{name}", content, worker_id=self.ctx.worker_id)
        if self.ctx.on_deliverable:
            self.ctx.on_deliverable(self.ctx.worker_id, name, ())
        return out
