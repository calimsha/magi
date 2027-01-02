"""The Findings tab: the findings, the leads and the dead ends, each a list of lines in groups (`grouped`), the
deliverables, the debrief, and the pane of one finding, lead, dead end or document."""
from __future__ import annotations

import functools
import logging
import re
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from markupsafe import Markup

from magi import addresses as A
from magi.commands.core import offered_at
from magi.commands.paging import page_asked, paginate
from magi.coordinator.targets import no_scout
from magi.engagement.deliverables import (
    POD_ROOT,
    deliverable_set,
    finding_files,
    is_set_name,
    promoted,
    set_shape,
)
from magi.engagement.layout import ANALYSIS_FILE, DEBRIEF_FILE, RENDERS_DIR
from magi.engagement.loader import EngagementError, engagement_in, load_engagement, load_work, load_works
from magi.engagement.models import Deliverable
from magi.engagement.profile import WorkProfile
from magi.exec.service import Withheld
from magi.state import EventStore
from magi.state import access as AC
from magi.state import dead_ends as DE
from magi.state import facets as FC
from magi.state import findings as F
from magi.state import gates as GT
from magi.state import goals as GL
from magi.state import models as M
from magi.state import picks as PK
from magi.state import rank as RK
from magi.state import scanned as SC
from magi.state import tracks as TR
from magi.state.fold.leases import DERIVED
from magi.state.fold.map import CVES
from magi.state.instances import Instances
from magi.state.queries import NOTES
from magi.state.text import short_name
from magi.state.views import viewed

from .. import pods as WP
from ..context import UNAVAILABLE
from ..render import md
from ..viewmodels import pod_name, scouted
from . import RUN, STATE, Fragment, Reads, TabView

log = logging.getLogger("magi.web")

REFS = re.compile(r"(?<![\w/])(?:evidence|loot)/[\w.@%+=:,/-]*[\w/]|(?<![\w/])ref:[\w.-]+")
GROUP, MORE = 10, 50      # the lines of a group a list opens with, and those of each further page of it
OVERVIEW_FINDINGS = 5     # the findings the Overview lists, highest severity first
INSTANCES_PAGE = 25       # the instances ("Also on") of one page of a finding's detail
UNRATED = "unrated"       # the section of a finding without a known severity
STATUSES = ("pending", "accept", "revise", "reject")    # the review states the `status` filter names
# the groups of the leads and of the dead ends in the order they are read, each with the standings it holds; `settle`
# holds the leads nobody settled that a scout may be sent to (`_group`)
LEAD_GROUPS = {"settle": (), "owed": (PK.OPEN,), "scout": (PK.DUE, PK.RUNNING, PK.HELD, PK.REVIEW, PK.BACK), "client": (PK.CLIENT,),
               "held": (PK.HOLDS,), "closed": (PK.CLEAR, PK.RULED_OUT, PK.ASIDE, PK.LEFT, PK.UNPROVEN, PK.DEPTH, PK.SCOPE, PK.BLOCK,
                                               PK.RIGHT, PK.PORT, PK.DORMANT)}
DEAD_END_GROUPS = {"conditional": (DE.CONDITIONAL,), "claimed": (DE.CLAIMED, DE.UNCONFIRMED),
                   "settled": (DE.STANDING, DE.REFUTED, DE.LIFTED, DE.MET)}

ReadDraft = Callable[[str, int], str]
Actions = Callable[..., tuple[dict[str, Any], dict[str, Any]]]      # `WebContext.actions`, of the engagement

CVE = re.compile(r"cve-\d[\d-]*")
POD_UP = ("pod-up",)                            # the command a reader offers when its body waits for the pod
DELIVERABLES = ("report-render", *POD_UP)       # those the Deliverables offer

# a lead's standing hangs on its row, its records and the scouts at work, and whether it may be picked on the scope and
# its rules; its pane also asks whether the command takes it (`targets.no_scout`)
LISTED = Reads(frozenset({"findings", "coverage", "attempts", "dead_ends", "engagement", "scope", "scope_rules", "goals", "gates", "handlers", "host_addresses", GL.FINISH}),
               inputs={RUN: lambda v: sorted(scouted(v.co))})
LEAD = Reads(LISTED.parts | {"lead.add", "lead.pick", "inventory"}, inputs={**LISTED.inputs, "settings": lambda v: v.settings})
# what "Not tested" reads beside the snapshot: the map and the list of hosts, the CVEs looked up, the runs, the stages, the
# end of a picked host's scout and how the cracks ended
DEBRIEF = Reads(STATE | {AC.ACCESS, DERIVED, "components", CVES, SC.SCANNED, GT.HISTORY, "run.end", "coverage.close", *RK.SECTIONS, *FC.STAGE_KINDS},
                frozenset({NOTES}), {"settings": lambda v: v.settings, "tables": lambda v: v.tables,
                                      "cracks": lambda v: v.st.runs.cracks()})


def reads(v: TabView) -> Reads | None:
    """None for the Deliverables, which read the engagement directory and the pod."""
    return None if v.sub == "deliverables" else DEBRIEF if v.sub == "debrief" else LISTED


def build(v: TabView, out: dict[str, Any]) -> None:
    if v.sub == "debrief":
        out["html"] = debrief_html(viewed(v.st, "debrief"))
        return
    if v.sub != "deliverables":
        out.update(LISTS[v.sub or "findings"](v))
        if v.sub == "leads":
            out["a"], _pod = v.actions(slugs=("findings-import",), pod=False)
        return
    state = v.state
    reviews = doc_rounds(state)
    view = deliverables(v.d, state, state["engagement"]["work"])
    a, pod = v.actions(slugs=DELIVERABLES)
    last = latest_reviews(reviews)
    for x in view["docs"]:
        x["review"] = last.get(x["name"])
    out.update(view, reviews=reviews, renders=renders(v.d), a=a,
               pod_reason=None if pod.get("status") == "running" else pod_reason(pod))


# ---------------------------------------------------------------- deliverables

def _work(name: str) -> WorkProfile | None:
    try:
        return load_work(name)
    except EngagementError:
        return None


def _settings(d: Path) -> Deliverable:
    """The engagement's `deliverable` settings as its engagement.yaml holds them (the defaults when it does not
    load)."""
    try:
        return load_engagement(d).deliverable
    except EngagementError:
        return Deliverable()


def _any_docs() -> list[str]:
    """What an engagement whose work file does not load may hold: the fixed documents of every kind of work."""
    return list(dict.fromkeys([ANALYSIS_FILE, *(e.file for w in load_works().values() for e in w.deliverables
                                                if not e.per)]))


def _reports(work: WorkProfile | None, findings: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """The findings by the name of the report each has in a per-finding set, never the name of a fixed document of the
    set; empty for a set without such reports."""
    if work is None or (pf := work.per_finding) is None:
        return {}
    fixed = {e.file for e in work.deliverables if not e.per}
    return {name: f for f in findings if (name := f"{pf.file}/{f['id']}.md") not in fixed}


def doc_rounds(state: dict[str, Any]) -> list[dict[str, Any]]:
    """The deliverable reviews, oldest first; `round` counts its document's reviews and is not the one the review
    recorded."""
    return [{**r, "round": n} for n, r in F.numbered(F.deliverable_reviews(state))]


def latest_reviews(reviews: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """The latest review of each document, by its name (the review's pod path below /workspace); `reviews` oldest
    first."""
    return {str(r.get("artifact") or "").removeprefix(f"{POD_ROOT}/"): r for r in reviews}


def deliverables(d: Path, state: dict[str, Any], work: str) -> dict[str, Any]:
    """The documents of the set the engagement expects now or has promoted, in set order, then the debrief. `host`: it
    is promoted; `draft`: the set expects it now, so the reporter's draft may be in the pod."""
    kind = _work(work)
    settings = _settings(d)
    dset = deliverable_set(kind, settings, state) if kind else None
    expected = dset.names if dset else (ANALYSIS_FILE,)
    reports = _reports(kind, F.findings(state))
    names = dict.fromkeys([*expected, *(promoted(kind, d) if kind else _any_docs()), DEBRIEF_FILE])
    docs = [{"name": n, "host": (d / n).is_file(), "draft": n in expected, "finding": reports.get(n)} for n in names
            if n in expected or (d / n).is_file()]
    return {"docs": docs, "appendix": list(dset.appendix) if dset else [], "shape": set_shape(kind) if kind else None,
            "per_finding": settings if kind and kind.per_finding else None}


def is_doc(work: str, name: str) -> bool:
    """Whether the reader serves `name`: the debrief, or a document the engagement's deliverable set may hold."""
    kind = _work(work)
    return name == DEBRIEF_FILE or (is_set_name(kind, name) if kind else name in _any_docs())


def renders(d: Path) -> list[dict[str, str]]:
    """The cuts the operator rendered into `<engagement dir>/renders/`, by name: the regular `.md` files directly in it
    (never a symlink or a dotfile). Empty when the directory is absent or is itself a symlink."""
    out = d / RENDERS_DIR
    if out.is_symlink() or not out.is_dir():
        return []
    return [{"name": p.name} for p in sorted(out.iterdir(), key=lambda p: p.name)
            if p.name.endswith(".md") and not p.name.startswith(".") and not p.is_symlink() and p.is_file()]


def render_view(d: Path, name: str) -> dict[str, Any] | None:
    """The cut `name` as sanitised HTML; None when `renders` does not list it. The name is checked against the listing
    before it is joined into a path."""
    if name not in {r["name"] for r in renders(d)}:
        return None
    try:
        text = (d / RENDERS_DIR / name).read_text(errors="replace")
    except OSError:
        return None
    return {"name": name, "html": md(text)}


def pod_reason(pod: dict[str, Any]) -> str:
    """Why the pod cannot serve a read now, in a few words ("pod exited", "pod absent", "docker unavailable")."""
    status = str(pod.get("status") or "unknown")
    return status if status.startswith("docker") else f"pod {status}"


def pod_reader(ctx, st: EventStore, t: str, s: str, root: Path) -> ReadDraft:
    """The reader of a draft in the pod. It withholds the credentials' files that `WebContext.withheld` names of `st`
    and of a fresh read of the ledger, so that a credential recorded since the response began is withheld too."""
    pod = pod_name(root, t, s)
    held = ctx.withheld(t, s, st)
    with ctx.reading(t, s) as now:              # a read of its own, released before the pod is read
        held = list(dict.fromkeys([*held, *ctx.withheld(t, s, now)]))    # judged by device and inode, not by spelling

    def read(path: str, limit: int) -> str:
        return str(WP.pod_read(pod, path, limit=limit, docker=ctx.docker, cfg=ctx.cfg, exclude=held))
    return read


def _body(host: Path | None, pod_path: str | None, cap: int, read_draft: ReadDraft | None, draft_reason: str | None,
          promoted: str) -> tuple[Markup | None, str, str, str | None]:
    """(html, source, why there is none, the pod's reason) of the promoted file `host`, else of the draft at `pod_path`.
    A withheld draft reads as UNAVAILABLE, and nothing of the refusal is shown."""
    if host is not None and host.is_file():
        return md(host.read_text(errors="replace")), promoted, "", None
    if pod_path is None:
        return None, "", "no artifact recorded", None
    not_promoted = "" if host is None else "not promoted; "
    if read_draft is None:
        reason = draft_reason or "no pod"
        return None, "", f"{not_promoted}draft not readable: {reason}", reason
    try:
        return md(read_draft(pod_path, cap)), "draft in the pod", "", None
    except Withheld:
        return None, "", f"{not_promoted}draft {UNAVAILABLE}", None
    except Exception as e:
        log.warning("draft unreadable: %s", pod_path, exc_info=True)
        return None, "", f"{not_promoted}draft unreadable: {e}", None


def _live(ctx, st: EventStore, t: str, s: str, view: Callable[..., dict[str, Any]], *, needs_pod: bool, a=None,
          pod=None, actions: Actions | None = None) -> dict[str, Any]:
    """`view` with the actions `a`. Docker is asked for the pod only when the body needs it, and a draft is read only
    while the pod runs; else the actions offer Pod up."""
    if not needs_pod:
        return {**view(), "a": a}
    if pod is None:
        a, pod = (actions or functools.partial(ctx.actions, t, s))(slugs=POD_UP)
    if pod.get("status") == "running":
        return {**view(read_draft=pod_reader(ctx, st, t, s, ctx.root)), "a": a}
    return {**view(draft_reason=pod_reason(pod)), "a": a}


def doc_view(d: Path, name: str, *, draft: bool = False, read_draft: ReadDraft | None = None,
             draft_reason: str | None = None) -> dict[str, Any]:
    """One deliverable for the reader: the promoted file, or the pod's draft when there is none or `draft` asks for
    it."""
    html, source, error, reason = _body(None if draft else d / name, f"{POD_ROOT}/{name}", 5000, read_draft,
                                        draft_reason, "promoted (engagement dir)")
    return {"name": name, "html": html, "source": source, "error": error, "draft": draft, "draft_reason": reason}


def doc_facts(state: dict[str, Any], work: str, name: str) -> dict[str, Any]:
    """What the ledger holds about one document: its latest `review` and, for a per-finding report, its `finding`."""
    return {"review": latest_reviews(doc_rounds(state)).get(name),
            "finding": _reports(_work(work), F.findings(state)).get(name)}


def doc_detail(ctx, st: EventStore, t: str, s: str, d: Path, name: str, *, state: dict[str, Any], work: str,
               draft: bool, a=None, pod=None,
               actions: Actions | None = None) -> dict[str, Any]:
    """`doc_view` with its actions and what the ledger holds about the document."""
    view = functools.partial(doc_view, d, name, draft=draft)
    return {**_live(ctx, st, t, s, view, needs_pod=draft or not (d / name).is_file(), a=a, pod=pod, actions=actions),
            **doc_facts(state, work, name)}


# ---------------------------------------------------------------- findings

def evidence_refs(*texts: str | None) -> list[str]:
    """The evidence/loot paths and `ref:` ids named in the ledger's text about a finding, in order, once each."""
    out: list[str] = []
    for text in texts:
        for m in REFS.findall(text or ""):
            if m not in out:
                out.append(m)
    return out


def finding_view(f: dict[str, Any], d: Path, instances: Instances, read_draft: ReadDraft | None = None,
                 draft_reason: str | None = None, q: Mapping[str, str] | None = None) -> dict[str, Any]:
    """One finding for the reader, its body the promoted file, else the pod's draft. It can have hundreds of instances
    (ADR-0016): one page of those still on it is listed, and only that page is read whole from the ledger."""
    q = q or {}
    host, path = finding_files(f)
    html, source, missing, reason = _body(d / host if host else None, path or None, 2000, read_draft, draft_reason, "promoted")
    held = instances.held(f["id"])
    asked = q.get("instances_q", "").strip()
    found = search(asked, _hosts, lambda i: _text(i, "path"), lambda i: _text(i, "path"))
    shown = [i for i in held if found(i)] if asked else held
    page = paginate(shown, page_asked(q.get("instances_page")), INSTANCES_PAGE)
    out = F.with_proof(f, instances.get(f["id"], [i["id"] for i in page["rows"]]))
    if f.get("instance_summary"):
        out["instances"] = out.get("instances", [])
    return {"f": out, "html": html, "source": source, "missing": missing, "refs": evidence_refs(f.get("note")),
            "draft_reason": reason, "instances": {"page": page["page"], "pages": page["pages"], "size": INSTANCES_PAGE,
                                                   "total": page["total"], "of": len(held), "q": asked}}


def finding_detail(ctx, st: EventStore, t: str, s: str, d: Path, f: dict[str, Any], rid: str, instances: Instances,
                   q: Mapping[str, str] | None = None, *,
                   actions: Actions | None = None) -> dict[str, Any]:
    """`finding_view` with the leads that the finding proves under an id of its own, and the commands on `rid`: the
    finding, or an instance or entry point of it."""
    host, _path = finding_files(f)
    proves = [lead for lead, by in FC.proofs(st, st.state).items() if by == f["id"]]
    return {**_live(ctx, st, t, s, functools.partial(finding_view, f, d, instances, q=q),
                    needs_pod=bool(host) and not (d / host).is_file(), actions=actions), "proves": proves,
            "a": (actions or functools.partial(ctx.actions, t, s))(slugs=offered_at("finding"), pod=False, target=rid)[0]}


# ---------------------------------------------------------------- debrief

_CAPS = re.compile(r"^((?:[A-Z][A-Z/]+\b ?)+)(.*)$")


def _esc(text: str) -> str:
    """Ledger text as literal markdown: HTML-significant characters as entities, markdown markup escaped."""
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"([\\`*_\[\]#|])", r"\\\1", text)
    return re.sub(r"^(\d+)\.", r"\1\\.", re.sub(r"^([-+])", r"\\\1", text))


def debrief_md(text: str) -> str:
    """The ledger's debrief view as markdown: headings for its title and parts, a bullet for each section line with its
    detail lines nested under it, and the notes as a list of their own."""
    out: list[str] = []
    notes = False
    indents: list[int] = []          # the indentation of each open list level above the current line
    for ln in (text or "").splitlines():
        s = ln.strip()
        if not s:
            continue
        if s.startswith("== ") and s.endswith(" =="):
            out += [f"## {_esc(s[3:-3])}", ""]
        elif s.startswith("-- ") and s.endswith(" --"):
            notes, indents = s == "-- notes --", []
            out += ["", f"### {_esc(s[3:-3]).capitalize()}", ""]
        elif notes:
            if s.startswith("[") or not out or not out[-1].startswith("- "):
                out.append("- " + _esc(s))
            else:
                out[-1] += " " + _esc(s)
        else:
            ind = len(ln) - len(ln.lstrip())
            while indents and indents[-1] >= ind:
                indents.pop()
            depth = len(indents)
            indents.append(ind)
            m = _CAPS.match(s) if depth == 0 else None
            body = f"**{_esc(m.group(1).strip())}** {_esc(m.group(2).strip())}" if m else _esc(s)
            out.append("    " * depth + "- " + body.strip())
    return "\n".join(out) + "\n"


def debrief_html(text: str) -> Markup:
    return md(debrief_md(text))


def _section(f: dict) -> str:
    """The severity section finding `f` is listed in, UNRATED without a known severity."""
    sev = f.get("severity")
    return sev if sev in M.SEVERITIES else UNRATED


def holding(rows: list[dict], rid: str, instances: Instances) -> dict | None:
    """The finding of `rows` that `rid` names, by its own id or that of an instance or entry point of it."""
    own = next((f for f in rows if f.get("id") == rid or any(e.get("id") == rid for e in F.entry_points(f))), None)
    if own is not None or (owner := instances.owner(rid)) is None:
        return own
    return next((f for f in rows if f["id"] == owner), None)


def _hosts(rec: dict[str, Any]) -> list[str]:
    """The hosts finding or instance `rec` is on, by its row and its asset, as `magi.addresses.host_of` writes them."""
    return [h for k in ("scope_item", "affected") if (v := rec.get(k)) and (h := A.host_of(v)) is not None]


def _cve_text(f: dict[str, Any], sketched: Sequence[dict[str, Any]]) -> str:
    """The text of finding `f` and of its instances (`sketched`) that may name a CVE, in lower case."""
    proof = f.get("proof") or {}
    parts = [str(f.get(k) or "") for k in ("title", "root_cause", "note", "affected", "fix_site", "draft", "artifact",
                                            "container_artifact")]
    parts += [*(f.get("preconditions") or ()), *evidence_refs(f.get("note")), F.observed_of(f),
              str(proof.get("marker") or ""), str(proof.get("ref") or "")]
    parts += [str(i.get(k) or "") for i in sketched for k in ("scope_item", "path", "draft", "artifact")]
    return "\n".join(parts).lower()


def _tokens(raw: str | None) -> list[str]:
    """The values a comma-separated filter names, lower case, once each."""
    return list(dict.fromkeys(x for x in (p.strip().lower() for p in (raw or "").split(",")) if x))


def search[T](raw: str, hosts: Callable[[T], Iterable[str]], text: Callable[[T], str],
               cves: Callable[[T], str]) -> Callable[[T], bool]:
    """Whether a record answers `raw`, a list's one search box: an address or a CIDR is matched against its `hosts`, a
    CVE id against its `cves`, and any other text against its `text` and hosts, whatever the case."""
    asked = raw.strip().lower()
    if (net := A.network(asked)) is not None:
        return lambda x: any((a := A.address(h)) is not None and a in net for h in hosts(x))
    if CVE.fullmatch(asked):
        named = re.compile(rf"(?<!\w){re.escape(asked)}(?!\d)")
        return lambda x: named.search(cves(x)) is not None
    return lambda x: asked in text(x) or any(asked in h for h in hosts(x))


def _text(rec: Mapping[str, Any], *keys: str) -> str:
    return "\n".join(str(rec.get(k) or "") for k in ("id", *keys)).lower()


def grouped[T](q: Mapping[str, str], groups: Mapping[str, Sequence[T]], shown: Callable[[T], bool],
                line: Callable[[T], Any]) -> dict[str, Any]:
    """A list as a page shows it: of each group, how many records `shown` lets through and the lines of the first GROUP.
    `?group=` asks one group alone, `?page=` its next MORE. `of` and `tally` count all the list holds."""
    page, asked = page_asked(q.get("page")), q.get("group")
    end = GROUP + MORE * (page - 1)
    hits = {key: [x for x in every if shown(x)] for key, every in groups.items()}
    tally = {key: len(every) for key, every in groups.items() if every}
    return {"total": sum(map(len, hits.values())), "of": sum(tally.values()), "tally": tally, "groups": [
        {"key": key, "total": len(rows), "left": max(0, len(rows) - end),
         "rows": [line(x) for x in rows[0 if page == 1 else end - MORE:end]]}
        for key, rows in hits.items() if rows and asked in (None, "", key)]}


def _finding_line(f: dict[str, Any]) -> dict[str, Any]:
    """`severity`: the group that holds it in the list; `also`: its instances, those of a detached one aside."""
    held = F.instance_facts(f).get("n", {})
    return {"id": f["id"], "name": f.get("title") or f["id"], "where": f.get("affected") or f.get("scope_item") or "",
            "severity": _section(f), "review": f.get("review"), "proof_state": f.get("proof_state"), "proof_grade": F.best_grade(f),
            "demonstrated": F.demonstrated(f), "also": held.get(F.PENDING, 0) + held.get(F.HOLDS, 0)}


def _on(f: dict[str, Any], sketched: Mapping[str, Sequence[dict[str, Any]]]) -> list[str]:
    """The hosts finding `f` and its instances (`sketched`, by finding) are on."""
    return [h for rec in (f, *sketched.get(f["id"], ())) for h in _hosts(rec)]


def _findings_list(v: TabView) -> dict[str, Any]:
    """The findings in report order, grouped by severity: those `?q=` finds in a review state `?status=` names, joined
    by a comma. `status` counts each state under the search, `reviews` in all."""
    ranked, groups = F.ranked_findings(v.state), dict[str, list[dict]]()
    for f in ranked:
        groups.setdefault(_section(f), []).append(f)
    asked, sketched = _tokens(v.q.get("status")), functools.cache(v.st.instances.sketches)

    def hosts(f: dict[str, Any]) -> list[str]:
        return _on(f, sketched())
    found = search(v.q.get("q", ""), hosts, lambda f: _text(f, "title", "root_cause", "affected", "scope_item"),
                    lambda f: _cve_text(f, sketched().get(f["id"], ())))
    hits = {f["id"]: str(f.get("review") or "") for f in ranked if found(f)}
    under, every = Counter(hits.values()), Counter(str(f.get("review") or "") for f in ranked)
    return {**grouped(v.q, groups, lambda f: f["id"] in hits and (not asked or hits[f["id"]] in asked), _finding_line),
            "status": {k: under[k] for k in STATUSES},
            "reviews": {k: every[k] for k in STATUSES},
            "demonstrated": sum(n["demonstrated"] for n in F.tally(v.state).values())}


# ---------------------------------------------------------------- leads and dead ends

def _group(p: PK.Pick) -> str:
    """Lead `p`'s group of LEAD_GROUPS: `settle` for one nobody settled that a scout may be sent to."""
    return "settle" if p.state in (PK.OPEN, PK.LEFT) and p.free else next(
        group for group, states in LEAD_GROUPS.items() if p.state in states)


def _leads(v: TabView) -> list[PK.Pick]:
    picked, others = PK.leads(v.st, v.state, scouted(v.co))
    return [*(p for h in picked for p in h.ends), *others]


def _lead_line(p: PK.Pick) -> dict[str, Any]:
    """`by`: the record that says how it stands, or the row that owes it when that is not its host; `met`: no lead, but
    what a picked host's scout ended there beside them."""
    return {"id": p.id, "name": p.name or p.id, "where": p.host, "state": p.state, "met": not p.lead,
            "by": p.record.get("id") if p.state else p.si or None if _group(p) == "owed" and p.si != p.host else None}


def _leads_list(v: TabView) -> dict[str, Any]:
    """The leads by how each stands, those `?q=` finds."""
    groups: dict[str, list[PK.Pick]] = {g: [] for g in LEAD_GROUPS}
    for p in _leads(v):
        groups[_group(p)].append(p)

    def text(p: PK.Pick) -> str:
        return "\n".join((p.id.lower(), p.name.lower(), _text(p.lead or p.record, "title", "objective", "fix_site", "root_cause"),
                          _text(p.lead.get("lead_by") or {}, "saw")))
    found = search(v.q.get("q", ""), lambda p: [A.host_of(p.host) or ""], text, text)
    return grouped(v.q, groups, found, _lead_line)


def frag_lead(v: TabView, out: dict[str, Any]) -> None:
    """The lead `?id=`, or what a picked host's scout met there without one; None for an id that names neither. `row`:
    the row that owes it or that its scout works; the commands of `a` carry the refusal they would give."""
    out["lead"], out["a"] = None, {}
    p = next((p for p in reversed(_leads(v)) if p.id == v.q.get("id")), None)
    if p is None:
        return
    f = p.lead or p.record
    out["lead"] = {**_lead_line(p), "group": _group(p), "title": p.title, "why": p.why, "row": p.si or None,
                   "record": p.record.get("id"),
                   **{k: f.get(k) for k in ("lead_by", "lead_from", "severity", "root_cause", "fix_site", "preconditions")}}
    if p.lead:
        host = PK.host_for(v.state, p.id)
        try:
            why = no_scout(v.st, engagement_in(v.st), p.id, host) if p.free else PK.refusal(v.st, p.id, host)
        except EngagementError as e:
            why = f"engagement.yaml does not load: {str(e)[:200]}"
        out["a"] = v.actions_on("lead", p.id, why)


def _dead_end_host(d: dict[str, Any]) -> str:
    return A.host_of(TR.host_of(d["target"])) or ""


def _dead_end_line(d: dict[str, Any], state: str | None) -> dict[str, Any]:
    host, slug = TR.split(d["target"])
    return {"id": d["id"], "name": short_name(d["objective"], d.get("name")) or d["id"], "state": state,
            "where": host if slug and TR.is_lead_slug(slug) else d["target"],
            "generalizes": bool(d.get("generalizes"))}


def _dead_ends_list(v: TabView) -> dict[str, Any]:
    """The dead ends by the list each belongs to, the newest first, those `?q=` finds."""
    every, lapsed = v.state["dead_ends"], DE.unconfirmed(v.state)
    states = {d["id"]: DE.listed(d, lapsed) for d in every}
    groups = {g: [d for d in reversed(every) if states[d["id"]] in held] for g, held in DEAD_END_GROUPS.items()}

    def text(d: dict[str, Any]) -> str:
        return "\n".join((short_name(d["objective"], d.get("name")).lower(), DE.unless_words(d).lower(),
                          _text(d, "objective", "failure_signature", "why", "target")))
    found = search(v.q.get("q", ""), lambda d: [_dead_end_host(d)], text, text)
    return grouped(v.q, groups, found, lambda d: _dead_end_line(d, states[d["id"]]))


def frag_dead_end(v: TabView, out: dict[str, Any]) -> None:
    """The dead end `?id=`, None for an id that names none. `unless`: its conditions, each with what it waits for, `wait` a
    kind of `models.Wait` or whose judgement it is, `detail` what it says beside; `met`: the number of the one that is met."""
    d = DE.by_id(v.state, v.q.get("id", ""))
    lapsed = DE.unconfirmed(v.state, [d] if d else [])
    out["dead_end"] = None if d is None else {
        **_dead_end_line(d, DE.listed(d, lapsed)), "named": DE.named(d), "met_by": DE.met_by(d),
        "unless": [{"text": u, "wait": w.get("of") or w["kind"], "detail": None if w.get("of") else DE.wait_detail(w) or None}
                   for _, u, w in DE.conditions(d)],
        **{k: d.get(k) for k in ("objective", "failure_signature", "why", "kind", "severity", "met", "refuted_by",
                                 "lifted_by", "created_by")}}
    out["a"] = {} if d is None else v.actions(slugs=offered_at("dead-end"), pod=False, target=d["id"])[0]


def on_host(v: TabView, names: Collection[str]) -> dict[str, list[dict[str, Any]]]:
    """The findings, leads and dead ends on the host that goes by `names`, as `A.host_of` writes them. What a scout met
    there without a lead is listed as the finding or dead end it recorded."""
    lapsed, sketched = DE.unconfirmed(v.state), v.st.instances.sketches()
    return {"findings": [_finding_line(f) for f in F.ranked_findings(v.state)
                         if any(h in names for h in _on(f, sketched))],
            "leads": [{**_lead_line(p), "group": _group(p)} for p in _leads(v) if p.lead and A.host_of(p.host) in names],
            "dead_ends": [_dead_end_line(d, DE.listed(d, lapsed)) for d in reversed(v.state["dead_ends"])
                          if _dead_end_host(d) in names]}


LISTS: Mapping[str, Callable[[TabView], dict[str, Any]]] = {
    "findings": _findings_list, "leads": _leads_list, "dead-ends": _dead_ends_list}


def tallies(v: TabView) -> dict[str, dict[str, int]]:
    """How many findings, leads and dead ends there are, each by the groups of its list, in their order."""
    lapsed, of = DE.unconfirmed(v.state), {state: group for group, states in DEAD_END_GROUPS.items() for state in states}
    counted = {"findings": ((*M.SEVERITIES, UNRATED), Counter(map(_section, F.findings(v.state)))),
               "leads": (LEAD_GROUPS, Counter(map(_group, _leads(v)))),
               "dead-ends": (DEAD_END_GROUPS, Counter(of[DE.listed(d, lapsed)] for d in v.state["dead_ends"]))}
    return {part: {group: n[group] for group in groups if n[group]} for part, (groups, n) in counted.items()}


# ---------------------------------------------------------------- the Overview's findings

def frag_findings(v: TabView, out: dict[str, Any]) -> None:
    """The OVERVIEW_FINDINGS first findings in report order, each as its list shows it."""
    out["rows"] = [_finding_line(f) for f in F.ranked_findings(v.state)[:OVERVIEW_FINDINGS]]


FRAGMENTS: dict[str, Fragment] = {"findings": Fragment(frag_findings, Reads(frozenset({"findings"}))),
                                  "lead": Fragment(frag_lead, LEAD),
                                  "dead_end": Fragment(frag_dead_end, Reads(frozenset({"dead_ends", "handlers"})))}
