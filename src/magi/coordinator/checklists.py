"""The checklist scan: which steps each row holds, opened and withdrawn as the ledger and the content change.

A declaration opens one facet for each subject its `per` names (`PER`) that its `when` admits (`holds`), both read from
the ledger. One whose words or whose subject's label changed is opened again and keeps its state. One that left the content, or whose condition
no longer holds, is withdrawn while it is unanswered, and stays once it is closed or ruled out. A row's events are
recorded in one transaction.

A closed host row is read too, because its leads' rows and its neighbours learn more of the host later. A port, product,
domain or account that none of its steps was about reopens it, once for each (`_reopening`), an account that only logs in once
with all those of its credential. A step new to the content about a known subject reopens nothing.

A row is told of its new facets by a steer of the harness's own (`opening`). There is none before the row's first
handler or while the row waits for its scout, whose brief lists them, and none for a step the harness's own run settles.

docs/architecture/stages.md ("Steps") tells when the steps of each phase open."""
from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from functools import cache, cached_property
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, NamedTuple, cast

from magi.clock import utc_stamp
from magi.exec.fetchers import sources
from magi.exec.pipelines import (
    Pipeline,
    PipelineError,
    Policy,
    Seed,
    fits,
    gate_refusal,
    host_names,
    load_pipelines,
)
from magi.exec.scope import lab_name
from magi.mcp import results as R
from magi.redaction import looks_like_secret
from magi.skills import checklists as CL
from magi.state import Refused
from magi.state import access as AC
from magi.state import attempts as AT
from magi.state import cve_tries as CT
from magi.state import dead_ends as DE
from magi.state import environment as EN
from magi.state import facets as FC
from magi.state import lifecycle as LC
from magi.state import models as M
from magi.state import picks as PK
from magi.state import pipeline_runs as RN
from magi.state import placement as PL
from magi.state import products as PD
from magi.state import rows as RW
from magi.state import scanned as SC
from magi.state import standing as SDG
from magi.state import tracks as TR
from magi.state import triggers as TG
from magi.state.changes import Changes, Cursor
from magi.state.fold.leases import DERIVED
from magi.state.fold.map import CVES
from magi.state.queries import cve_facts
from magi.state.store import owner_gates_secrets
from magi.state.tracks import is_tls, is_web
from magi.state.triggers import HARNESS
from magi.state.views.spawn import open_recon, source_findings

from . import driver as DV
from . import live_commands as LV
from . import passes as PS
from . import skill_triggers as SKT
from . import targets as T
from . import tracking as TK
from .memory import steer_blocks

if TYPE_CHECKING:
    from .loop import Coordinator


class ChecklistState:
    """What the scan keeps between passes: the declarations and their stamp, by row the lines about its internal names
    and about the scans `roe.scan.never` keeps out, and which of these lines this run journaled."""

    def __init__(self) -> None:
        self.stamp: tuple | None = None
        self.decls: tuple[list[CL.InForce], list[CL.InForce]] = ([], [])
        self.inside: dict[str, tuple[str, str]] = {}
        self.never: dict[str, tuple[str, str]] = {}
        self.told: dict[tuple[str, str], tuple[str, str]] = {}


def _stamp(c: Coordinator) -> tuple:
    """What the declarations on the rows come from besides the ledger. A change of it has every row read again."""
    named = c.eng.checklists
    return (c.content_stamp, CL.stamp(Path(c.rt.content_dir), c.eng.work), None if named is None else tuple(named),
            DV.scan_policy(c), sources(c.eng.roe.sources.github_orgs), T.by_inventory(c), c.settings.value("scope.names"))


def _closed(st: Mapping, row: Mapping) -> bool:
    """Whether `row` works a host and closed on its own work. One held or set aside is the operator's to reopen."""
    return LC.done(row) and not LC.set_aside(row) and TR.works_host(row) and LC.row_held(st, row) is None


def _reads(st: Mapping, row: Mapping) -> bool:
    """Whether the scan reads `row`: it takes work, or something new on its host may reopen it."""
    return LC.takes_work(st, row) or _closed(st, row)


SCAN = PS.Declared(SKT.ROW_PARTS | AC.MOVED_BY | {"dead_ends", "handlers", "helpers", "cred_approvals", "accounts", "engagement", "chain_ends",
                                                 AC.ACCESS, DERIVED}, inputs=_stamp,
                   aside={"attempts": "a facet a session's attempts exhausted or achieved, read at its hand-back, which moves the row",
                          RN.SECTION: "the run that closed a step (`facets.held`), whose answer no condition reads",
                          CVES: "a CVE fact, which moves the map host it is recorded on"})


@dataclass(frozen=True)
class Subject:
    """What one facet is about: its key ('' for the row itself), the words a brief shows and, for a port, its map
    row. `under`: what stands in the key before `key`. `of`: the key as the ledger spells it, once `subjects` gave it the
    form a step keeps. `account`: the label names accounts. `said`: the words that tell whether the key reads as a secret, where
    they are not the label."""
    key: str
    label: str
    port: Mapping | None = None
    under: str = ""
    of: str = ""
    account: bool = False
    said: str = ""


class Shared:
    """What a scan of `rows` reads once for all of them, each part but their map hosts (`hosts`) when a step first asks for it.
    `every`: they are all the rows. `tries` says who owes the try of a CVE."""

    def __init__(self, st: dict, mp: Mapping, rows: Collection[str], *, every: bool = False, tries: CT.Tries = CT.NONE) -> None:
        self.tries = tries
        self.hosts = RW.machines(st, mp, rows)
        self.held = AC.Held(st, mp, None if every else rows)
        self.comps: Callable[[], list[dict]] = cache(lambda: RW.components(mp))
        self.depth: Callable[[str | None], str | None] = cache(_depth)
        self._domains: dict[str, list[str]] = {}
        self._st, self._mp = st, mp

    @cached_property
    def _scanned(self) -> dict[str, dict]:
        """The rows' map hosts as the scans alone recorded them, by host."""
        named = {h["host"]: h for hosts in self.hosts.values() for h in hosts}
        return {h["host"]: h for h in SC.hosts(self._mp, [*named.values()])}

    def domains(self, si: str, hosts: list[dict]) -> list[str]:
        """The domains row `si`, with map hosts `hosts`, is a controller of."""
        if (got := self._domains.get(si)) is None:
            got = self._domains[si] = TG.controlled(self._st, RW.names_with(si, hosts), [self._scanned[h["host"]] for h in hosts])
        return got


def _holders(si: str, at: str | None, least: int, hosts: list[dict], shared: Shared, domain: str | None = None) -> dict[str, list[AC.Right]]:
    """The rights of strength `least` or more at the place `at` of row `si`, the oldest first: of its host under "", or of each
    directory it serves, of `domain` alone when given, under its name."""
    if at != AC.DIRECTORY:
        return {"": shared.held.on(si, at, least)}
    return {d: shared.held.of(d, least) for d in shared.domains(si, hosts) if domain in (None, d)}


def _phase_reached(st: dict, si: str, row: Mapping, d: CL.Declared, hosts: list[dict], shared: Shared) -> bool:
    """Whether step `d` about the row as a whole opens with its phase. An attempt of a child row counts for its host's row, and a
    stated verdict counts even while facets hold it back."""
    if d.phase == "recon":
        return True
    if d.phase == "foothold":
        return any(AT.tried_on(st, r["scope_item"]) for r in TR.host_rows(st, si))
    if d.phase == "post-exploitation":
        at, right = (d.at, d.right) if d.right else (d.at or AC.HOST, "runs")
        return any(_holders(si, at, AC.STRENGTH[right], hosts, shared).values())
    return bool(row.get("carried_verdict") or row.get("held_verdict"))


def subjects(st: dict, mp: Mapping, si: str, row: Mapping, d: CL.Declared, hosts: list[dict], shared: Shared) -> list[Subject]:
    """The subjects declaration `d` opens a facet for on row `si`, one each, in the form a step keeps: one the secret gate
    refuses would hold back every step of its row. A label that reads as a secret is withheld where the owner gates
    secrets, an account's everywhere."""
    def kept(s: Subject) -> Subject:
        label = s.label[:M.FACET_SUBJECT_MAX]
        if (looks_like_secret(s.label) or looks_like_secret(label)) and (s.account or owner_gates_secrets(st["engagement"]["owner"])):
            label = AC.WITHHELD if s.account else f"{d.per} withheld"
        return Subject(FC.subject_key(s.key, s.said or s.label, s.under), label, s.port, of=s.under + s.key)
    return [kept(s) for s in _subjects(st, mp, si, row, d, hosts, shared)]


def _itself(st: dict, _mp: Mapping, si: str, row: Mapping, d: CL.Declared, hosts: list[dict], shared: Shared) -> list[Subject]:
    """The row, once the declaration's phase is reached."""
    return [Subject("", "the row")] if _phase_reached(st, si, row, d, hosts, shared) else []


def _ports(_st: dict, _mp: Mapping, si: str, _row: Mapping, _d: CL.Declared, hosts: list[dict],
           *_: object) -> list[Subject]:
    return [Subject(key := RW.port_key(si, h, p), key, p) for h in hosts for p in RW.open_ports([h])]


def _accounts(_st: dict, _mp: Mapping, si: str, _row: Mapping, d: CL.Declared, hosts: list[dict], shared: Shared) -> list[Subject]:
    """The accounts that hold the right `d` asks for, the oldest first. One that runs commands or administers there, or that got in
    with no credential, is a subject of its own. The others are one a credential, the first each got in with, whose label names them."""
    out: dict[str, Subject] = {}
    for domain, held in _holders(si, d.at, AC.STRENGTH[d.right or "logs-in"], hosts, shared).items():
        of: dict[tuple[str, str], list[AC.Right]] = {}
        for r in held:
            of.setdefault(AC.account_key(r), []).append(r)
        groups: dict[str, list[str]] = {}
        for (under, name), rights in of.items():
            who = AC.account_text(first := rights[0]._asdict())
            if who and (max(r.strength for r in rights) > AC.LOGS_IN or not rights[0].creds):
                out[under + name] = Subject(name, who, under=under, account=True)
                continue
            ref = rights[0].creds[0]
            under = f"{domain}/" if domain else ""
            groups.setdefault(ref, []).append(AC.account_label(first) if who else ref)
            out[under + ref] = Subject(ref, _listed(groups[ref]), under=under, account=bool(who), said=ref)
    return [*out.values()]


def _listed(names: list[str]) -> str:
    """`names` in a label's room, those past it counted."""
    text = ", ".join(names)
    for n in range(len(names) - 1, 0, -1):
        if len(text) <= M.FACET_SUBJECT_MAX:
            break
        text = f"{', '.join(names[:n])} (+{len(names) - n} more)"
    return text


def _cves(st: dict, mp: Mapping, si: str, _row: Mapping, _d: CL.Declared, _hosts: list[dict],
          shared: Shared) -> list[Subject]:
    """Each CVE with exploit code whose try the row owes."""
    if not any(si in rows for rows in shared.tries.owing.values()):
        return []
    return [Subject(f["id"], f["id"]) for f in cve_facts(st, mp, si) if f["exploit"] != "none" and shared.tries.owes(si, f["id"])]


def _dead_ends(st: dict, _mp: Mapping, si: str, *_: object) -> list[Subject]:
    """The row's own dead ends that close a route: the structural ones that stand or are claimed, and the conditional
    ones of any kind."""
    mine = RW.rows_by(st.get("dead_ends") or (), "target", si)
    lapsed = DE.unconfirmed(st, mine)
    return [Subject(x["id"], x["id"]) for x in mine if DE.conditional(x)
            or x.get("kind") == "structural" and DE.listed(x, lapsed) in (DE.CLAIMED, DE.STANDING)]


def _goals(st: dict, _mp: Mapping, si: str, *_: object) -> list[Subject]:
    """Each goal that an achieved attempt of the row named, while that achievement stands."""
    if not any(a.get("goal") for a in AT.of(st, si)):
        return []
    return [Subject(g, f"goal {g}") for g in dict.fromkeys(a["goal"] for _, a in FC.recorded(st, si)
                                                           if a.get("achieved") and a.get("goal"))]


def _seed(st: dict, _mp: Mapping, si: str, *_: object) -> list[Subject]:
    return [Subject("", "the seed")] if RW.container_kind(st, si) is not None else []


class Per(NamedTuple):
    """What a declaration's `per` names. Its steps are on the row that works the host (`host`) or the one that holds the
    record (`row`). `reopens` is the reason a new subject reopens a closed host row for, if it does."""
    holder: Literal["host", "row"]
    subjects: Callable[..., list[Subject]]
    reopens: M.RevisitReason | None = None


PER: Mapping[CL.Per, Per] = {
    "row": Per("host", _itself),
    "port": Per("host", _ports, reopens="surface"),
    "product": Per("host", lambda st, mp, si, row, d, hosts, _: [Subject(k, v) for k, v in PD.of(hosts).items()],
                   reopens="surface"),
    "account": Per("host", _accounts, reopens="account"),
    "domain": Per("host", lambda st, mp, si, row, d, hosts, shared: [Subject(x, x) for x in shared.domains(si, hosts)],
                  reopens="surface"),
    "cve": Per("host", _cves),
    "deadend": Per("row", _dead_ends),
    "goal": Per("row", _goals),
    "seed": Per("row", _seed),
    "object": Per("host", lambda st, mp, si, row, d, hosts, shared: [Subject(x, x) for x in EN.types_on(st, si, hosts, shared.comps())]),
}


def _subjects(st: dict, mp: Mapping, si: str, row: Mapping, d: CL.Declared, hosts: list[dict],
              shared: Shared) -> list[Subject]:
    per = PER[d.per]
    if per.holder == "host" and not TR.works_host(row):
        return []
    return per.subjects(st, mp, si, row, d, hosts, shared)


def evidence_unopened(st: dict, mp: Mapping, si: str, gid: str, decls: list[CL.InForce]) -> list[str]:
    """The declarations that the scan will open on row `si` for goal `gid` and the ledger does not hold yet, because the
    attempt that named the goal is newer than the last scan. The goal is not met before them."""
    row = TR.coverage_row(st, si)
    if row is None or not LC.takes_work(st, row):
        return []
    shared = Shared(st, mp, (si,))
    hosts = shared.hosts[si]
    said = Said(st, si, hosts, shared)
    held = {(x.get("decl") or {}).get("declared") for x in FC.of(row) if FC.declared(x)
            and x.get("state") != FC.WITHDRAWN and (x.get("subject") or {}).get("key") == gid}
    return [f.full_id for f in decls if f.decl.per == "goal" and f.full_id not in held
            and any(s.key == gid and holds(st, mp, si, row, f, s, hosts, said)
                    for s in subjects(st, mp, si, row, f.decl, hosts, shared))]


def _account_held(_st: dict, _mp: Mapping, si: str, _row: Mapping, f: CL.InForce, s: Subject, hosts: list[dict], shared: Shared) -> bool:
    """Whether an account holds the right `f` asks for. For a port, one that stands at a service does so at that port alone."""
    d = f.decl
    held = _holders(si, d.at, AC.STRENGTH[d.right or "logs-in"], hosts, shared, s.of if d.per == "domain" else None)
    return any(s.port is None or r.place != AC.SERVICE or s.key in RW.ports_in(si, hosts, f"{r.by.host}:{r.service}")
               for rights in held.values() for r in rights)


def _conditional(st: dict, _mp: Mapping, _si: str, _row: Mapping, _f: CL.InForce, s: Subject, *_: object) -> bool:
    return (d := DE.by_id(st, s.key)) is not None and DE.conditional(d)


def _audited(st: dict, _mp: Mapping, si: str, *_: object) -> bool:
    return (repo := TR.code_of(st, si)) is not None and bool(source_findings(st, repo))


# what each value of a `has` condition asks of a row and a subject; `source` asks for an accepted finding in the audit
# of the row's source code
HAS: Mapping[CL.Has, Callable[..., bool]] = {
    "account": _account_held,
    "conditions": _conditional,
    "source": _audited,
    "hostname": lambda st, mp, si, row, f, s, hosts, _: bool(host_names(hosts)),
}


@dataclass(frozen=True)
class Said:
    """What the map says of row `si` for a `when` to read, each part read once, when a condition first asks."""
    st: dict
    si: str
    hosts: list[dict]
    shared: Shared

    @cached_property
    def ports(self) -> list[Mapping]:
        return RW.open_ports(self.hosts)

    @cached_property
    def os(self) -> str | None:
        return TG.os_family(TG.host_os(self.hosts))

    @cached_property
    def services(self) -> list[TG.Mention]:
        """What the map calls the row's services."""
        return TG.mentions(self.si, self.hosts, TG.row_facts(self.hosts, RW.components_among(self.st, self.shared.comps(), self.si)))


def holds(st: dict, mp: Mapping, si: str, row: Mapping, f: CL.InForce, s: Subject, hosts: list[dict],
          said: Said) -> bool:
    """Whether every condition of declaration `f` holds of subject `s`. For a port, `service`, `web` and `tls` read that
    port alone, and `has: account` the accounts of a service at that port alone. `facet` reads the answer of the prerequisite's facet about the same subject."""
    d = f.decl
    ports = [s.port] if s.port is not None else said.ports
    for k, v in d.when.items():
        if k == "os" and said.os != str(v).lower():
            return False
        if k == "service" and not TG.called(v if isinstance(v, list) else [str(v)], said.services,
                                            s.key if s.port is not None else None):
            return False
        if k == "web" and bool(v) != any(is_web(p) for p in ports):
            return False
        if k == "tls" and bool(v) != any(is_tls(p) for p in ports):
            return False
        if k == "has" and not HAS[cast(CL.Has, v)](st, mp, si, row, f, s, hosts, said.shared):
            return False
        if k == "facet" and (pre := f.prerequisite):
            other, want = pre
            mine = next((x for x in FC.of(row) if (x.get("decl") or {}).get("declared") == other
                         and (x.get("subject") or {}).get("key", "") == s.key
                         and x.get("state") != FC.WITHDRAWN), None)
            answer = FC.held(st, si, mine).get("answer") if mine is not None else None
            value = answer.get("value") if answer and mine and FC.answers(si, mine, answer) else None
            if not isinstance(value, str) or value.lower() != want.lower():
                return False
    return True


def _depth(run: str | None) -> str | None:
    """The `roe.depth` pipeline `run` waits for, None when it waits for none."""
    return load_pipelines()[run].depth if run else None


def _subject(f: CL.InForce, s: Subject) -> dict[str, str]:
    return {"per": f.decl.per, "key": s.key, "label": s.label}


def _said_again(x: Mapping, f: CL.InForce, s: Subject, depth: str | None) -> bool:
    """Whether held step `x` of declaration `f` about `s` says something else than they say now, an account's spelling apart."""
    decl, about = x["decl"], x["subject"]
    return ((decl["digest"], decl.get("depth"), about["per"], about["label"].casefold())
            != (f.digest, depth, f.decl.per, s.label.casefold()))


def _open_event(si: str, f: CL.InForce, s: Subject, depth: str | None) -> dict[str, Any]:
    d = f.decl
    return {"kind": "facet.open", "scope_item": si, "declared": f.full_id, "subject": _subject(f, s),
            **({"closes": d.closes.model_dump(exclude_none=True, exclude_defaults=True)}
               if d.closes.how != "attempt" else {}),
            "title": d.title, "phase": d.phase, "do": d.do, **({"skill": f.skill} if f.skill else {}),
            **({"ref": f.ref} if f.ref else {}), **({"needs": list(d.needs)} if d.needs else {}),
            **({"run": d.run} if d.run else {}), **({"depth": depth} if depth else {}), "digest": f.digest}


def row_events(st: dict, mp: Mapping, row: Mapping, decls: list[CL.InForce], shared: Shared) -> tuple[list[dict[str, Any]], int]:
    """The `facet.withdraw` and `facet.open` that bring the declared facets of `row` in line with `decls`, and how many
    new facets were left out because the row holds `FACETS_MAX`."""
    si = row["scope_item"]
    hosts = shared.hosts[si]
    said = Said(st, si, hosts, shared)
    want: dict[tuple[str, str], tuple[CL.InForce, Subject]] = {}
    about: dict[tuple, list[Subject]] = {}          # by all that `subjects` reads of a declaration
    for f in decls:
        d = f.decl
        if (found := about.get(of := (d.per, d.phase, d.right, d.at))) is None:
            found = about[of] = subjects(st, mp, si, row, d, hosts, shared)
        for s in found:
            if holds(st, mp, si, row, f, s, hosts, said):
                want.setdefault((f.full_id, s.key), (f, s))
    while gone_first := [k for k, (f, s) in want.items() if (pre := f.prerequisite) and (pre[0], s.key) not in want]:
        for k in gone_first:                       # its prerequisite is not wanted: neither is it
            del want[k]
    held = {((x.get("decl") or {}).get("declared", ""), (x.get("subject") or {}).get("key", "")): x
            for x in FC.of(row) if FC.declared(x)}
    in_force = {f.full_id for f in decls}
    unwanted = {x["id"]: "condition" if key[0] in in_force else "content" for key, x in held.items()
                if key not in want and x.get("state") != FC.WITHDRAWN}
    gone: dict[str, list[str]] = {}
    for f, state in FC.states(st, si, mp) if unwanted else ():
        if f["id"] in unwanted and state not in (FC.CLOSED, FC.RULED_OUT):
            gone.setdefault(unwanted[f["id"]], []).append(f["id"])
    out: list[dict[str, Any]] = [{"kind": "facet.withdraw", "scope_item": si, "ids": ids, "why": why}
                                 for why, ids in gone.items()]
    room = M.FACETS_MAX - FC.live(row) + sum(len(ids) for ids in gone.values())
    left = 0
    for key, (f, s) in want.items():
        x = held.get(key)
        if x is None and room <= 0:
            left += 1
        elif x is None or x.get("state") == FC.WITHDRAWN or _said_again(x, f, s, shared.depth(f.decl.run)):
            out.append(_open_event(si, f, s, shared.depth(f.decl.run)))
            room -= x is None or x.get("state") == FC.WITHDRAWN
    return out, left


def _reopening(si: str, row: Mapping, evs: Iterable[Mapping]) -> dict[str, Any] | None:
    """The event that reopens closed row `si` for the first subject of `evs` whose key no step of the row was ever about and
    that has not reopened the row before, None when there is none. Withdrawn steps count too."""
    held = {(x.get("subject") or {}).get("key", "") for x in FC.of(row)}
    granted = {g["cred"] for g in row.get("revisits") or ()}
    about = (e["subject"] for e in evs if e["kind"] == "facet.open")
    return next(({"kind": "coverage.revisit", "scope_item": si, "key": s["key"], "reason": reason} for s in about
                 if (reason := PER[s["per"]].reopens) and s["key"] not in held and s["key"] not in granted),
                None)


OPENING = ("The harness opened {n} facet(s) of your row from its checklists: {facets}. Settle each by its closer: "
           "record_answer for one a fact closes, record_attempt for one an attempt closes; one a ledger record closes "
           "is closed once the ledger holds that record.")
OPENED = "facets="                   # how the trigger of an opening steer begins
RECORDS = ("facet.open", "facet.withdraw", "coverage.revisit")      # the kinds the scan records beside it
OPENING_SHOWN = 12                   # the facets an opening line names by id; the rest are counted


def opening(si: str, opened: Sequence[Mapping]) -> dict[str, Any]:
    """The harness's steer that tells row `si`'s session of the declared facets `opened`."""
    shown = [f"{f['id']} {f.get('name')} ({(f.get('subject') or {}).get('label') or 'the row'})"
             for f in opened[:OPENING_SHOWN]]
    more = f" and {len(opened) - OPENING_SHOWN} more" if len(opened) > OPENING_SHOWN else ""
    text = OPENING.format(n=len(opened), facets="; ".join(shown) + more)
    return LV.steer_event(si, R.unmarked(text), trigger=f"{OPENED}{opened[0]['id']}")


def opened_since(c: Coordinator, si: str, told: set[str]) -> Callable[[], tuple[str, Callable[[bool], None]] | None]:
    """The reader that tells a running scout of row `si` the recon facets, standing orders and picked leads that came
    since its start, each until a text that carried it was sent. The reader adds their ids to `told`."""
    def orders() -> list[dict]:
        st = c.store.state
        parent = (TR.coverage_row(st, si) or {}).get("parent")
        return [o for o in SDG.in_force(st, planner=c.planner_on) if SDG.binds(o, si, parent)]
    told |= {f["id"] for f in c.store.read(lambda st, mp: open_recon(st, mp, si))} | {o["id"] for o in orders()}

    def read() -> tuple[str, Callable[[bool], None]] | None:
        new = [f for f in c.store.read(lambda st, mp: open_recon(st, mp, si)) if f["id"] not in told]
        by_harness = {"actor": HARNESS, "ts": utc_stamp(c.now())}
        came = {o["id"]: LV.steer_event(si, f"standing order {SDG.order_line(o)}") | {"actor": SDG.author(o), "ts": o["ts"]} for o in orders()}
        came |= {f["id"]: LV.steer_event(si, f"Also yours to end on this host: {R.unmarked(PK.asked(f))}") | by_harness
                 for f in PK.unended(c.store.state, si)}
        given = {i: ev for i, ev in came.items() if i not in told}
        if not (new or given):
            return None

        def settle(sent: bool) -> None:
            if sent:
                told.update(given, (f["id"] for f in new))
        return steer_blocks([*given.values(), *([opening(si, new) | by_harness] if new else [])]), settle
    return read


@dataclass(frozen=True)
class Plan:
    """What a pass records: the events per row, how many new facets `FACETS_MAX` left out per row, and the
    reopenings."""
    events: dict[str, list[dict[str, Any]]]
    left: dict[str, int]
    reopens: list[dict[str, Any]]


def pipeline_facts() -> dict[str, CL.PipelineFacts]:
    """What a declaration's `run` is checked against, by pipeline. A pipeline that does not load is a
    `ChecklistFault`."""
    try:
        return {p.name: CL.PipelineFacts(p.table is not None, p.session, p.surveys)
                for p in load_pipelines().values()}
    except PipelineError as e:
        raise CL.ChecklistFault(f"pipelines: {e}") from None


def _all_internal(c: Coordinator) -> bool:
    """Whether the engagement counts every name of its scope as internal, those a scout meets on a network included."""
    return c.settings.value("scope.names") == "internal"


def inside_line(c: Coordinator, seed: Seed, left: Sequence[str]) -> tuple[str, str]:
    """What is told of the internal names of `seed`, or of those met on one that lists none, and the pipelines `left` out
    for them, and for the operator alone the setting that changes it, '' where it would not."""
    names, every = sorted(seed.internal), _all_internal(c)
    which = "its names count" if every or seed.hushed else f"{len(names)} of its names ({', '.join(names[:3])}{', …' if names[3:] else ''}) count"
    sets = every and not (names and all(map(lab_name, names)))
    why = ("they end as no public name does" if not sets else "scope.names says so" if c.eng.scope.names else
           "scope.in holds a private network or address")
    return (f"{seed.listed}: {which} as internal, since {why}. The harness tells them to the pod's own resolver alone"
            + (f" and leaves out {', '.join(left)}." if left else "."),
            " `magi set scope.names public` changes that, and tells these names outside." if sets else "")


def never_line(seed: Seed, kept: Sequence[Pipeline]) -> tuple[str, str]:
    """What is told of the scans that `roe.scan.never` alone keeps from `seed`, and what would have them run."""
    return (f"{seed.listed}: `roe.scan.never` of this engagement keeps out {', '.join(f'{p.name} ({p.words})' for p in kept)}.",
            " `magi set roe.scan.never` with the names that are to stay on the list, or `[]`, has the others run.")


def lets(c: Coordinator, policy: Policy) -> Callable[[Pipeline], bool]:
    """Whether the harness may run a pipeline at all: `policy` does not refuse it even once approved, and the operator
    asked for the outside source it calls, if any."""
    given = {None, *sources(c.eng.roe.sources.github_orgs)}
    return lambda p: p.fetcher in given and gate_refusal(p, policy, False, "approved") is None


def may_start(c: Coordinator) -> list[str]:
    """The pipelines the engagement's checklists name that may run, none when the checklists do not read."""
    try:
        live, _repo = CL.in_force(Path(c.rt.content_dir), c.eng.work, c.eng.checklists, pipeline_facts())
    except CL.ChecklistFault:
        return []
    known, may = load_pipelines(), lets(c, DV.scan_policy(c))
    return [n for n in dict.fromkeys(f.decl.run for f in live if f.decl.run) if may(known[n])]


def _held_to(c: Coordinator, st: dict) -> Callable[[str], list[CL.InForce]]:
    """The declarations in force on a row, by its kind. A container row worked by its inventory holds the seed steps
    whose pipeline fits it and may run, and a network whose hosts come from the map those of them that discover hosts. Any
    other container holds none."""
    live, repo = c.checklist_scan.decls
    surveys = [f for f in live if f.decl.per == "seed"]
    hosts = [f for f in live if f.decl.per != "seed"]

    def of_seed(si: str, surveys: list[CL.InForce]) -> list[CL.InForce]:
        if (seed := T.seed_of(c, st, si)) is None:
            return []
        known, policy = load_pipelines(), DV.scan_policy(c)

        def fit(to: Seed, under: Policy) -> list[CL.InForce]:
            fitting, may = fits(to), lets(c, under)
            return [f for f in surveys if fitting(p := known[f.decl.run or ""]) and may(p)]
        held, inside, never = fit(seed, policy), c.checklist_scan.inside, c.checklist_scan.never
        inside.pop(si, None)
        never.pop(si, None)
        if seed.internal or _all_internal(c):
            inside[si] = inside_line(c, seed, [f.decl.run or "" for f in fit(replace(seed, internal=frozenset()), policy) if f not in held])
        unlisted = replace(policy, scan=policy.scan.model_copy(update={"never": []}))
        if policy.scan.never and (kept := [known[f.decl.run or ""] for f in fit(seed, unlisted) if f not in held]):
            never[si] = never_line(seed, kept)
        return held

    def of(si: str) -> list[CL.InForce]:
        if TR.row_kind(st, si) == TR.REPOSITORY:
            return repo
        if T.inventory_kind(c, si, st) is not None:
            return of_seed(si, surveys)
        if (kind := RW.container(si)) == "cidr":
            return of_seed(si, [f for f in surveys if load_pipelines()[f.decl.run or ""].stage == "discovery"])
        return hosts if kind is None else []
    return of


def wanted(st: dict, mp: Mapping, held_to: Callable[[str], list[CL.InForce]], rows: Collection[str] | None = None,
           tries: CT.Tries = CT.NONE) -> Plan:
    """What the scan records on the rows it reads, of `rows` alone when given. A closed row gets its reopening and
    nothing else."""
    out, left, reopens = {}, {}, []
    read = {r["scope_item"]: r for r in st.get("coverage") or () if (rows is None or r["scope_item"] in rows) and _reads(st, r)}
    shared = Shared(st, mp, read, every=rows is None, tries=tries)
    for si, r in read.items():
        evs, n = row_events(st, mp, r, held_to(si), shared)
        if LC.done(r):
            if (ev := _reopening(si, r, evs)) is not None:
                reopens.append(ev)
            continue
        if evs:
            out[si] = evs
        if n:
            left[si] = n
    return Plan(out, left, reopens)


def dirty_rows(st: dict, mp: Mapping, ch: Changes, log: Callable[[int, Collection[str]], Iterable[Mapping]]) -> set[str] | None:
    """The rows whose steps change set `ch` can have changed, each with its host's row, which reads what its child rows
    tried. `log`: `Read.log` of the head it ends at. None for every row."""
    rows, places = SKT.dirty_rows(st, mp, ch, _reads), AC.moved(st, mp, ch, log)
    if rows is None or places is None or any(ch.parts.get(part, ()) is None for part in ("handlers", "dead_ends")):
        return None
    rows |= set(ch.parts.get("handlers") or ())
    code = [f for key in ch.parts.get("findings") or () if (f := RW.find(st["findings"], "id", key))]
    code += RW.components_keyed(mp, ch.parts.get("components") or ())
    repos = {TR.host_of(x.get("scope_item") or "") for x in code}
    rows |= {x["value"] for x in st.get("scope") or () if x["section"] == "in" and x.get("code") in repos}
    ends = {d["target"] for key in ch.parts.get("dead_ends") or () if (d := RW.find(st["dead_ends"], "id", key))}
    joined = {host for key in ch.parts.get(PL.ADDRESSES) or () for host in key}
    if ends or places or joined:
        names, at = RW.Names(st, mp, vhosts=RW.vhosts(st)), AC.machines(st, mp, joined | {host for host, _ in places})
        rows.update(ends, *map(names.owners_of, ends.union(*(m.keys for m in at.values()))))
        if realms := {n for _, realm in places if realm for n in (realm, AC.domain_of(st, realm))}:
            rows |= {si for si, domains in TG.controllers(st, mp, names).items()
                     if any(not realms.isdisjoint(AC.domain_names(st, d)) for d in domains)}
    return rows | {TR.host_of(si) for si in rows}


def scan(c: Coordinator) -> None:
    """One pass of the scan over the rows that changed. A refusal is logged, and the next pass reads the same rows
    again. A checklist file that does not validate stops the run (`content_fault`)."""
    state: ChecklistState = c.checklist_scan
    reopened = False

    def read(lent: PS.Read, moved: Changes) -> tuple[Plan, Cursor]:
        if (stamp := _stamp(c)) != state.stamp:
            state.decls = CL.in_force(Path(c.rt.content_dir), c.eng.work, c.eng.checklists, pipeline_facts())
            state.stamp = stamp
        st, mp = lent.st, lent.mp
        tries = CT.tries(st, mp, lent.store.projected(CVES))
        rows = dirty_rows(st, mp, moved, lent.log)
        if rows is not None and not (rows := rows | tries.moved):
            return Plan({}, {}, []), lent.at
        return wanted(st, mp, _held_to(c, st), rows, tries), lent.at

    def act(found: tuple[Plan, Cursor]) -> bool:
        nonlocal reopened
        plan, at = found
        ok = True
        for of, lines in (("inside", state.inside), ("never", state.never)):
            for si, line in lines.items():
                if state.told.get((of, si)) != line:
                    state.told[of, si] = line
                    c.log(f"  {''.join(line)}")
                    c.journal("target", "".join(line), scope_item=si)
        for ev in plan.reopens:         # decided at the head that was read, so an operator's word since stands
            done = c.decide([ev], at)
            taken = done is not None and not done.returned
            reopened, ok = reopened or taken, ok and taken
        for si, n in plan.left.items():
            c.telemetry.log_once(f"  checklist scan: {si} holds {M.FACETS_MAX} facets: {n} declared facet(s) not opened")
        for si, evs in plan.events.items():
            had = {f.get("id") for f in FC.of(TR.coverage_row(c.store.state, si))}
            try:
                c.apply_many(evs, reraise=(Refused,))
                st = c.store.state
                briefed = TK.rescout_owed(st, si) or RW.find(st["handlers"], "scope_item", si) is None
                opened = [f for f in FC.of(TR.coverage_row(st, si)) if f.get("id") not in had and not FC.driven(st, si, f)]
                if opened and not briefed:
                    c.log(f"  ledger: {c.store.apply(opening(si, opened), actor=HARNESS)}")
            except Refused as e:
                c.telemetry.log_once(f"  checklist scan: {si}: {e}")
                ok = False
        return ok

    try:
        c.steps.run(SCAN, read, act)
    except CL.ChecklistFault as e:
        c.content_fault(f"content invalid: {e}")
    if reopened:                        # its steps are open before a session of it starts
        scan(c)
