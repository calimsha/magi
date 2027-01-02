"""The readers of the things an argument may name (`core.Param.of`), each candidate under a name a person knows it by. A
reader whose thing hangs on another argument, such as the facets of the row `target`, gives none before that is known.
Whether a command takes a candidate is the command's to say. `ops.py` and `host.py` hold more readers."""
from __future__ import annotations

from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path

from magi.config import paths
from magi.engagement import settings as S
from magi.engagement.layout import engagements
from magi.exec.pipelines import load_pipelines
from magi.skills import topics
from magi.skills.service import SkillMeta, SkillsService
from magi.state import dead_ends as DE
from magi.state import facets as FC
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import goals as GL
from magi.state import leases as LS
from magi.state import lifecycle as LC
from magi.state import rows as RW
from magi.state import standing as SD
from magi.state import supports as SU
from magi.state import tracks as TR
from magi.state.findings import findings, lead_name, leads
from magi.state.secret_gate import shown_cred
from magi.state.text import cut, short_name

from .core import Candidate, Ctx, Given, reads

LABEL_MAX = 160                 # characters of a sentence that names a candidate
HOLDERS_MAX = 200               # the hosts, and as many components, searched for one that holds a fact


@reads("all")
def _all(_ctx: Ctx, _given: Given) -> Iterator[Candidate]:
    yield Candidate("*", "Every target")


@reads("row")
def _rows(ctx: Ctx, _given: Given) -> Iterator[Candidate]:
    for r in (st := ctx.state)["coverage"]:
        name = FC.row_name(st, r)
        yield Candidate(r["scope_item"], f"{r['parent']}: {name}" if TR.is_track(r) else name, LC.WORDS["operator"][LC.state(r)])


@reads("worker")
def _workers(ctx: Ctx, _given: Given) -> Iterator[Candidate]:
    for key in ctx.workers:
        yield Candidate(key, key, "at work")


@reads("support")
def _supports(ctx: Ctx, _given: Given) -> Iterator[Candidate]:
    for s in SU.standing(ctx.state):
        yield Candidate(s["id"], f"The tunnel to {', '.join(s['nets'])}", f"{s['id']}, {s['state']}")


@reads("vhost")
def _vhosts(ctx: Ctx, _given: Given) -> Iterator[Candidate]:
    rows = {r["scope_item"] for r in ctx.state["coverage"]}
    for name, si in RW.vhosts(ctx.state).items():
        yield Candidate(name, name, f"on {si}", "it is a target already" if name in rows else "")


@reads("facet")
def _facets(ctx: Ctx, given: Given) -> Iterator[Candidate]:
    for f, state in ctx.facets.get(given.get("target") or "", ()):
        if state != FC.WITHDRAWN:
            yield Candidate(f["id"], FC.shown_name(f) or f["id"], f"{f['id']}, {FC.WORDS[state]}")


@reads("gate")
def _gates(ctx: Ctx, given: Given) -> Iterator[Candidate]:
    for g in GT.pending(ctx.state):
        if g["handler"] == given.get("target"):
            yield Candidate(g["next_step"], cut(g["next_step"], LABEL_MAX), GA.shown_line(g))


@reads("option")
def _options(ctx: Ctx, given: Given) -> Iterator[Candidate]:
    asks = [g for g in GT.pending(ctx.state) if g["handler"] == given.get("target") and g.get("options")
            and given.get("step") in (None, "", g["next_step"])]
    if len(asks) == 1:
        for o in asks[0]["options"]:
            yield Candidate(o["id"], o["label"], o["effect"])


@reads("finding")
def _findings(ctx: Ctx, _given: Given) -> Iterator[Candidate]:
    for f in findings(ctx.state):
        yield Candidate(f["id"], f.get("title") or f["id"], f"{f['id']}, {f.get('severity') or 'unrated'}")


@reads("lead")
def _leads(ctx: Ctx, _given: Given) -> Iterator[Candidate]:
    for f in leads(ctx.state):
        yield Candidate(f["id"], lead_name(f), f"{f['id']}, on {f.get('affected') or f['scope_item']}")


@reads("dead-end")
def _dead_ends(ctx: Ctx, _given: Given) -> Iterator[Candidate]:
    for d in ctx.state["dead_ends"]:
        yield Candidate(d["id"], short_name(d["objective"], d.get("name")), f"{d['id']}, on {d['target']}")


@reads("condition")
def _conditions(ctx: Ctx, given: Given) -> Iterator[Candidate]:
    d = DE.by_id(ctx.state, given.get("deadend") or "") or {}
    for n, text, waits in DE.conditions(d):
        yield Candidate(str(n), text, DE.wait_words(waits))


@reads("fact-holder")
def _fact_holders(ctx: Ctx, given: Given) -> Iterator[Candidate]:
    """The hosts and components that hold a fact, first those of the host of the dead end given."""
    d, mp = DE.by_id(ctx.state, given.get("deadend") or ""), ctx.store.map
    for r in (*(RW.machine(ctx.state, mp, TR.host_of(d["target"])) if d else ()),
              *RW.map_page(mp, "hosts", offset=0, limit=HOLDERS_MAX), *RW.map_page(mp, "components", offset=0, limit=HOLDERS_MAX)):
        if n := len(r.get("facts") or ()):
            yield Candidate(name := r.get("host") or r["path"], name, f"{n} fact{'' if n == 1 else 's'}")


@reads("fact")
def _facts(ctx: Ctx, given: Given) -> Iterator[Candidate]:
    on, mp = given.get("on") or "", ctx.store.map
    for r in (RW.host_keyed(mp, on), *RW.components_keyed(mp, (on,))):
        for f in (r or {}).get("facts") or ():
            yield Candidate(f["what"], f["what"], cut(str(f.get("value") or ""), LABEL_MAX))


@reads("recorded-credential")
def _recorded_credentials(ctx: Ctx, _given: Given) -> Iterator[Candidate]:
    """The ledger's credentials by reference, without those whose reference is withheld."""
    st = ctx.state
    for c in st["cred_approvals"]:
        ref, who = shown_cred(c)
        if ref == c["cred"]:
            yield Candidate(ref, ref, f"{c['type']}{who}, {LS.status(st, c)}")


@reads("goal")
def _goals(ctx: Ctx, _given: Given) -> Iterator[Candidate]:
    for g in GL.goals(ctx.state):
        rests = f", from {r}" if (r := GL.record(g)) else ""
        yield Candidate(g["id"], g["text"], f"{g['id']}, {GL.standing(ctx.state, g)}{rests}")


@reads("order")
def _orders(ctx: Ctx, _given: Given) -> Iterator[Candidate]:
    for o in SD.active(ctx.state):
        yield Candidate(o["id"], cut(o["text"], LABEL_MAX), f"{o['id']}, {'the planner’s' if SD.author(o) == SD.PLANNER else 'yours'}")


@lru_cache(maxsize=1)
def _corpus(content: Path) -> SkillsService:
    """The skills of the content directory. The service is kept, since it caches its index."""
    return SkillsService(content / "skills")


def _skill(m: SkillMeta) -> Candidate:
    return Candidate(m.name, m.name, m.summary.removeprefix(f"{m.name}: "))


@reads("skill")
def _skills(_ctx: Ctx, _given: Given) -> Iterator[Candidate]:
    yield from map(_skill, _corpus(paths.content_dir()).index())


@reads("reference", none="No page yet: set the skill first")
def _refs(_ctx: Ctx, given: Given) -> Iterator[Candidate]:
    """What a session of the skill given may be told to read, in the names `SkillsService.opens` takes: the references
    of another skill are named `<skill>/<reference>`."""
    by_name = {m.name: m for m in _corpus(paths.content_dir()).index()}
    if (own := by_name.pop(given.get("skill") or "", None)) is None:
        return
    yield _skill(own)
    for ref in own.references:
        yield Candidate(ref, ref, own.name)
    for m in by_name.values():
        yield _skill(m)
        for ref in m.references:
            yield Candidate(f"{m.name}/{ref}", f"{m.name}/{ref}")


@reads("audit-reference")
def _audit_refs(_ctx: Ctx, _given: Given) -> Iterator[Candidate]:
    for ref in _corpus(paths.content_dir()).refs(TR.AUDIT_SKILLS[0]):
        yield Candidate(ref, ref)


@reads("topic")
def _topics(ctx: Ctx, given: Given) -> Iterator[Candidate]:
    """The topics of a lead on a host. A repository's lead takes none."""
    if (si := given.get("target")) and TR.kind_of(ctx.state, si).leads_home:
        for t in topics.table().values():
            yield Candidate(t.topic, t.topic, t.asks)


@reads("surface")
def _surfaces(ctx: Ctx, given: Given) -> Iterator[Candidate]:
    si, rows = given.get("target") or "", {r["scope_item"] for r in ctx.state["coverage"]}
    for t in TR.SURFACES.values():
        yield Candidate(t.slug, t.slug.replace("-", " "), t.objective.format(host=si or "the repository"),
                        "it is open already" if TR.track_key(si, t.slug) in rows else "")


@reads("pipeline")
def _pipelines(_ctx: Ctx, _given: Given) -> Iterator[Candidate]:
    for p in load_pipelines().values():
        yield Candidate(p.name, p.words or p.name, p.name)


@reads("setting")
def _settings(_ctx: Ctx, _given: Given) -> Iterator[Candidate]:
    for key, spec in S.SPECS.items():
        yield Candidate(key, key, spec.help)


@reads("engagement")
def _engagements(ctx: Ctx, _given: Given) -> Iterator[Candidate]:
    for t, s, d in engagements(ctx.root):
        if ctx.eng_dir is None or d.resolve() != ctx.d.resolve():
            yield Candidate(f"{t}/{s}", f"{t}/{s}")


@reads("archive")
def _archives(ctx: Ctx, _given: Given) -> Iterator[Candidate]:
    for t, s, _d in engagements(ctx.root, archived=True):
        yield Candidate(f"{t}/{s}", f"{t}/{s}", "archived")
