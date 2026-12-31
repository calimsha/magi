"""The attack path as a graph: the ledger's links made into nodes and edges, and laid out from left to right.
`docs/architecture/web.md` (Appearance and chain graph) tells what is drawn and what is left out.

Every label is text a worker wrote, so an attacker can have shaped it: this module builds no markup, and the client
draws labels as text. Of a credential only its reference, username and type are drawn, a reference or a name that reads
as a secret withheld (`access.cred_names`).

Nodes never overlap. The label of an edge that goes forward stays inside the gap after its source column, which is as
wide as its widest label, and the labels of one gap are stacked. The label of any other edge sits above its nodes.
"""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Collection, Mapping
from functools import cached_property, partial

from magi.state import access as AC
from magi.state import chain_links as CL
from magi.state import findings as F
from magi.state import rows as RW
from magi.state.leases import PROVIDED_FOUND_ON
from magi.state.models import SEVERITIES
from magi.state.secret_gate import ref_text, shown_cred
from magi.state.tracks import hostkey

from . import chain_paths as CP
from . import chain_scope as CS

NODE_H = 46
NODE_MIN_W = 130
NODE_MAX_W = 360
BADGE_H = 22          # a host's findings strip under its two label lines
CHAR_W = 8.0          # 13px node label
SUB_W = 6.6           # 11px mono sub line
EDGE_W = 6.6          # 11px mono edge label
PAD = 40
ROW_GAP = 24
GAP_MIN = 36          # inter-layer gap floor
GAP_PAD = 10          # clearance around a label inside its gap
LBL_STACK = 17        # min baseline pitch of labels stacked in one gap
LBL_ASC = 11          # label box: ascent above the baseline
LBL_DESC = 4          # label box: descent below the baseline
LOOP_LIFT = 62        # height of a backward-edge arc above the higher node
LABEL_CAP = 42
WRAP_W = 30           # an entry's text is drawn on up to two lines of this many characters
SUB_CAP = 48
EDGE_CAP = 30

FIND_LIMIT = 30         # nodes one search lists

KINDS = ("entry", "host", "cred", "finding")            # `entry`: the end of a link that names none of the others
_SEV_CLASS = {s: f"cg-sev-{s}" for s in SEVERITIES}
_LINK_CLASS = {"confirmed": "cg-confirmed", "failed": "cg-failed"}      # a hypothesis is drawn dashed
FAILED_MARK = "✗ "


def severity_of(f: dict) -> str:
    """A finding's severity bucket: its own when it is one of SEVERITIES, else the lowest."""
    sev = (f.get("severity") or "").strip().lower()
    return sev if sev in SEVERITIES else "info"


def _trunc(text: str, cap: int) -> str:
    return text if len(text) <= cap else text[: cap - 1] + "…"


_ANNOTATION = re.compile(r"\s*\([^()]*\)\s*$")
_SEPARATORS = re.compile(r"[\s_-]+")


def _wrap(text: str) -> tuple[str, str]:
    """An entry's text as the two lines its box draws: cut at a space before `WRAP_W` where there is one, the second
    line cut with an ellipsis when it still does not fit."""
    if len(text) <= WRAP_W:
        return text, ""
    cut = text.rfind(" ", WRAP_W // 2, WRAP_W + 1)
    cut = cut if cut > 0 else WRAP_W
    return text[:cut].rstrip(), _trunc(text[cut:].lstrip(), WRAP_W)


def node_key(text: str) -> str:
    """What makes two spellings of an entry one node: the text case-folded, its trailing parentheticals dropped, each
    run of whitespace, hyphens and underscores one space."""
    bare = text.strip()
    while (cut := _ANNOTATION.sub("", bare)) != bare and cut.strip():
        bare = cut
    return _SEPARATORS.sub(" ", bare.casefold()).strip() or text.strip().casefold()


def shown_end(text: str) -> str:
    """What a link names, as the page shows it: a credential's reference by `shown_cred`, any other text as recorded."""
    return text if ref_text(text) is None else shown_cred({"cred": text})[0]


class _Edges(list):
    """The drawn edges in the order they were made, and which of them there already are."""

    def __init__(self) -> None:
        super().__init__()
        self.seen: set[tuple] = set()


def _edge(edges: _Edges, a: str, b: str, label: str, dashed: bool = False, cls: str = "",
          sev: str | None = None) -> None:
    label = _trunc((label or "").strip(), EDGE_CAP)
    key = (a, b, label, dashed, cls)
    if key not in edges.seen:
        edges.seen.add(key)
        edges.append({"from": a, "to": b, "label": label, "dashed": dashed, "cls": cls, "sev": sev})


def _counts(findings: list[dict]) -> dict[str, int]:
    out: dict[str, int] = dict.fromkeys(SEVERITIES, 0)
    for f in findings:
        out[severity_of(f)] += 1
    return out


def _badge(counts: dict[str, int]) -> dict:
    """The strip under a host: "N findings" and a pip per severity present, `dx` its offset from the start of the
    text."""
    total = sum(counts.values())
    text = f"{total} finding" + ("" if total == 1 else "s")
    dx = len(text) * SUB_W + 10
    pips = []
    for k in SEVERITIES:
        if counts[k]:
            pips.append({"k": k, "n": counts[k], "dx": int(dx)})
            dx += 11 + len(str(counts[k])) * SUB_W + 8
    return {"total": total, "text": text, "sev": pips, "w": int(dx - 8)}


class _Ledger:
    """The ledger's hosts, credentials and findings by name, and the graph's nodes made on first use."""

    def __init__(self, state: dict, mp: Mapping) -> None:
        self._read = state, mp
        self.hosts: dict[str, dict] = {}
        self.by_hostname: dict[str, str] = {}
        for h in RW.hosts(mp):
            self.hosts[h["host"]] = h
            for hn in h.get("hostnames") or []:
                self.by_hostname.setdefault(hn, h["host"])
        self.creds = {c["cred"]: c for c in state.get("cred_approvals") or []}
        self.cred_names = AC.cred_names(state)
        self.findings = {f["id"]: f for f in F.findings(state)}
        self.scope_items = {r["scope_item"] for r in state.get("coverage") or []}
        self.scope_hks = {hostkey(si) for si in self.scope_items}
        self.nodes: dict[str, dict] = {}
        self.links: list[dict] = []
        self.seen_links: set[tuple] = set()

    @cached_property
    def rights(self) -> dict[str, list[AC.Right]]:
        """What stands by each credential."""
        return AC.by_cred(AC.tried(*self._read))

    def node(self, nid: str, kind: str, label: str, sub: str = "", cls: str = "") -> dict:
        n = self.nodes.get(nid)
        if n is None:
            text = (label or "").strip() or "?"
            sub = _trunc((sub or "").strip(), SUB_CAP)
            label, label2 = _wrap(text) if kind == "entry" else (_trunc(text, LABEL_CAP), "")
            w = int(min(NODE_MAX_W, max(NODE_MIN_W, max(max(len(label), len(label2)) * CHAR_W, len(sub) * SUB_W) + 22)))
            n = self.nodes[nid] = {"id": nid, "kind": kind, "label": label, "label2": label2, "text": text, "aliases": [],
                                   "sub": sub, "cls": cls, "w": w, "h": NODE_H}
        return n

    def host_ident(self, ref: str) -> tuple[str, str, str]:
        """The node id, label and sub line of the host `ref` names (a mapped host's own row when it names one)."""
        hk = hostkey(ref)
        canon = (ref if ref in self.hosts else hk if hk in self.hosts
                 else self.by_hostname.get(ref) or self.by_hostname.get(hk))
        row = self.hosts.get(canon) if canon else None
        if row is not None:
            return "host:" + row["host"], row["host"], row.get("os") or (row.get("hostnames") or [""])[0] or ""
        return "host:" + hk, hk, ""

    def host_node(self, ref: str) -> dict:
        nid, label, sub = self.host_ident(ref)
        return self.node(nid, "host", label, sub)

    def cred_node(self, ref: str) -> dict:
        name = self.cred_names[ref]
        return self.node("cred:" + name.id, "cred", name.ref, " · ".join(x for x in (name.user, self.creds[ref].get("type")) if x))

    def finding_node(self, f: dict) -> dict:
        sub = " · ".join(x for x in (f.get("id"), f.get("severity")) if x)
        return self.node("finding:" + f["id"], "finding", f.get("title") or f["id"], sub,
                         cls=_SEV_CLASS[severity_of(f)])

    def entry(self, ref: str) -> str:
        """The entry node `ref` is a spelling of, made on first use."""
        n = self.node("entry:" + node_key(ref), "entry", ref)
        if ref != n["text"] and ref not in n["aliases"]:
            n["aliases"].append(ref)
        return n["id"]

    def resolve(self, ref: str | None) -> str | None:
        ref = (ref or "").strip()
        if not ref:
            return None
        if ref in self.creds:
            return self.cred_node(ref)["id"]
        if ref in self.findings:
            return self.finding_node(self.findings[ref])["id"]
        if ref in self.hosts or hostkey(ref) in self.hosts or ref in self.by_hostname:
            return self.host_node(ref)["id"]
        if ref in self.scope_items or hostkey(ref) in self.scope_hks:
            return self.host_node(ref if ref in self.scope_items else hostkey(ref))["id"]
        return self.entry(shown_end(ref))


def build(state: dict, mp: Mapping, show: Collection[str] = (), focus: str | None = None, *,
          min_severity: str | None = None, limit: int = CS.CAP, hops: int = CP.NEIGHBOURHOOD) -> dict:
    """The laid-out chain, whole or within `hops` links of the node `focus`; `show`: the severities drawn as leaves of
    hosts. The paths are those of the whole chain whatever is drawn, and `scope` says what was left out."""
    g = _Ledger(state, mp)
    findings = list(g.findings.values())
    shown = [s for s in SEVERITIES if s in show]
    floor = min_severity if min_severity in SEVERITIES else None
    by_host = _by_host(g)
    summary = {"total": len(findings), "counts": _counts(findings), "shown": shown, "off_path": 0}
    scope: dict = {"min_severity": floor, "limit": limit, "limit_max": CS.CAP_MAX, "hops": hops,
                   "hidden": {"severity": 0, "cap": 0, "kinds": {}}}
    edges = _path_edges(g, [h for _, h in CL.links(state)])
    if not edges:
        return {"empty": not (g.hosts or g.scope_items or findings), "linked": False, "nodes": [], "edges": [],
                "width": 0, "height": 0, "findings": summary,
                "paths": CP.goals([], {}), "labels": {}, "focus": None, "nodes_total": 0, "scope": scope}
    _credential_edges(g, edges)
    _fold_findings(g, edges, by_host, shown, set())
    summary["off_path"] = sum(len(fs) for hid, fs in by_host.items() if hid not in g.nodes)
    paths = CP.goals(g.links, {nid: n["text"] for nid, n in g.nodes.items()})
    labels = {nid: {k: g.nodes[nid][k] for k in ("kind", "text", "aliases")} for nid in sorted(_core(paths))}
    total = len(g.nodes)                                 # the whole chain's, with the leaves of `show`
    asked = _materialise(g, focus) if focus else None
    if asked:                                            # it may be off the path: add its own links and findings
        _credential_edges(g, edges)
        _fold_findings(g, edges, by_host, shown, _leaves(asked, by_host))
    nodes = g.nodes
    if floor:
        nodes, edges, scope["hidden"]["severity"] = _above(nodes, edges, floor, asked)
    if asked in nodes:
        nodes, edges = _neighbourhood(nodes, edges, asked, hops)
    else:
        asked = None
    whole = nodes
    nodes, edges = CS.cap(nodes, edges, limit=limit, rank=_worst(whole, edges, by_host), core=_core(paths), focus=asked)
    scope["hidden"]["cap"] = len(whole) - len(nodes)
    scope["hidden"]["kinds"] = dict(Counter(n["kind"] for nid, n in whole.items() if nid not in nodes))
    return {**layout(nodes, edges), "linked": True, "findings": summary, "paths": paths,
            "labels": labels, "focus": asked, "nodes_total": total, "scope": scope}


def find(state: dict, mp: Mapping, needle: str, limit: int = FIND_LIMIT) -> dict:
    """The nodes a focus can name that hold `needle`, those on the path first; `total` counts every match, `matches`
    holds at most `limit`."""
    g = _Ledger(state, mp)
    _path_edges(g, [h for _, h in CL.links(state)])
    on_path = set(g.nodes)
    for ref in (*g.hosts, *sorted(g.scope_items)):
        g.host_node(ref)
    for ref in g.creds:
        g.cred_node(ref)
    for f in g.findings.values():
        g.finding_node(f)
    q = needle.strip().casefold()
    hits = [n for nid, n in g.nodes.items()
            if not q or any(q in t.casefold() for t in (nid, n["text"], n["sub"], *n["aliases"]))]
    hits.sort(key=lambda n: (n["id"] not in on_path, n["text"].casefold(), n["id"]))
    return {"total": len(hits), "matches": [{k: n[k] for k in ("id", "kind", "text", "aliases", "sub")} for n in hits[:limit]]}


def _materialise(g: _Ledger, focus: str) -> str | None:
    """The id of the node `focus` names, made here when it is not on the path; None when the ledger holds no such
    node."""
    kind, _, name = focus.partition(":")
    if kind == "finding" and name in g.findings:
        f = g.findings[name]
        si = (f.get("scope_item") or "").strip()
        if si:
            g.host_node(si)
        return g.finding_node(f)["id"]
    if kind == "cred" and (ref := next((r for r, n in g.cred_names.items() if n.id == name), None)) is not None:
        return g.cred_node(ref)["id"]
    if kind == "host" and (name in g.hosts or hostkey(name) in g.hosts or name in g.by_hostname or name in g.scope_items
                           or hostkey(name) in g.scope_hks):
        return g.host_node(name)["id"]
    return focus if focus in g.nodes else None


def _leaves(focus: str | None, by_host: dict[str, list[dict]]) -> set[str]:
    """The findings drawn as leaves because they are the focus's own: a focused host's, or the focused finding."""
    if focus is None:
        return set()
    if focus.startswith("finding:"):
        return {focus.removeprefix("finding:")}
    return {f["id"] for f in by_host.get(focus, ())}


def _sev_of(n: dict) -> str:
    """A finding node's severity, from the class the node carries."""
    return n["cls"].removeprefix("cg-sev-")


def _above(nodes: dict[str, dict], edges: list[dict], floor: str, keep: str | None) -> tuple[dict[str, dict], list[dict], int]:
    """The graph without the findings below `floor`, the links they make and the nodes that then have no link, and how
    many nodes went. Node `keep` stays."""
    at = SEVERITIES.index(floor)
    low = {nid for nid, n in nodes.items() if n["kind"] == "finding" and nid != keep and SEVERITIES.index(_sev_of(n)) > at}
    below = set(SEVERITIES[at + 1:])
    kept = [e for e in edges if e["from"] not in low and e["to"] not in low and e["sev"] not in below]
    linked = {x for e in edges for x in (e["from"], e["to"])}
    live = {x for e in kept for x in (e["from"], e["to"])} | {keep}
    gone = low | (linked - live)
    return {nid: n for nid, n in nodes.items() if nid not in gone}, kept, len(gone)


def _worst(nodes: dict[str, dict], edges: list[dict], by_host: dict[str, list[dict]]) -> dict[str, int]:
    """The index in `SEVERITIES` of the worst finding each node is, carries or has a link made by."""
    worst: dict[str, int] = {}

    def see(nid: str, sev: str) -> None:
        worst[nid] = min(worst.get(nid, len(SEVERITIES)), SEVERITIES.index(sev))

    for nid, n in nodes.items():
        if n["kind"] == "finding":
            see(nid, _sev_of(n))
    for hid, fs in by_host.items():
        if hid in nodes:
            for f in fs:
                see(hid, severity_of(f))
    for e in edges:
        if e["sev"]:
            see(e["from"], e["sev"])
            see(e["to"], e["sev"])
    return worst


def _core(paths: dict) -> set[str]:
    """The nodes on a path into a goal, and the goals."""
    return {n for r in paths["goals"] for n in (r["node"], *(m for p in r["paths"] for m in p["nodes"]))}


def _neighbourhood(nodes: dict[str, dict], edges: list[dict], focus: str,
                   hops: int) -> tuple[dict[str, dict], list[dict]]:
    """The nodes within `hops` links of `focus`, with the links among those before it and among those after it."""
    up, down = CP.neighbourhood(edges, focus, hops)
    kept = [e for e in edges if (e["from"] in up and e["to"] in up) or (e["from"] in down and e["to"] in down)]
    return {nid: n for nid, n in nodes.items() if nid in up or nid in down}, kept


def _path_edges(g: _Ledger, links: list[dict]) -> _Edges:
    """The drawn edge of each chain link, and the link itself in `g.links` (once, with the severity of its finding)."""
    edges = _Edges()
    for h in links:
        a, b = g.resolve(h.get("from")), g.resolve(h.get("to"))
        if a is None or b is None or a == b:
            continue
        cred = (h.get("credential") or "").strip()
        if cred in g.creds:
            g.cred_node(cred)
        cred = shown_end(cred)
        via = (h.get("via") or "").strip()
        how = f"{via} ({cred})" if via and cred else via or cred
        fid = (h.get("finding") or "").strip()
        label = " · ".join(x for x in (fid, how) if x)
        status = h.get("status")
        link = {"from": a, "to": b, "finding": fid or None, "sev": severity_of(g.findings[fid]) if fid in g.findings else None,
                "status": status, "via": via, "credential": cred or None}
        if (key := tuple(link.values())) not in g.seen_links:
            g.seen_links.add(key)
            g.links.append(link)
        _edge(edges, a, b, FAILED_MARK + label if status == "failed" else label, dashed=status == "hypothesis",
              cls=_LINK_CLASS.get(status or "", ""), sev=link["sev"])
    return edges


def _credential_edges(g: _Ledger, edges: _Edges) -> None:
    """Where each credential on the path was found, the rights that stand by it, and where it may work."""
    for ref, c in g.creds.items():
        nid = "cred:" + g.cred_names[ref].id
        if nid not in g.nodes:
            continue
        found = (c.get("found_on") or "").strip()
        if found == PROVIDED_FOUND_ON:
            _edge(edges, g.node("entry:" + found, "entry", found)["id"], nid, "found on")
        elif found:
            _edge(edges, g.host_node(found)["id"], nid, "found on")
        works = set[str]()
        for r in g.rights.get(ref, ()):
            works.add(at := g.host_node(r.host)["id"])
            says = AC.RIGHTS[r.strength] + (f" at {AC.service_label(r.service)}" if r.place == AC.SERVICE else "")
            _edge(edges, nid, at, says + ", session says" * r.claimed + ", in doubt" * r.doubt)
        for v in c.get("suspected_on") or []:
            if v.strip() and (at := g.host_node(v)["id"]) not in works:
                _edge(edges, nid, at, "suspected on", dashed=True)


def _fold_findings(g: _Ledger, edges: _Edges, by_host: dict[str, list[dict]], shown: list[str],
                   leaves: set[str]) -> None:
    """Give each drawn host the badge of its findings; those of the `shown` severities and those in `leaves` become
    leaves."""
    for hid, fs in by_host.items():
        n = g.nodes.get(hid)
        if n is None:
            continue
        badge = _badge(_counts(fs))
        n["badge"] = badge
        n["h"] = NODE_H + BADGE_H
        n["w"] = max(n["w"], badge["w"] + 22)
        for f in fs:
            if severity_of(f) in shown or f["id"] in leaves:
                _edge(edges, hid, g.finding_node(f)["id"], "")


def _by_host(g: _Ledger) -> dict[str, list[dict]]:
    """The findings by the node id of the host each is on, "" for one that names none."""
    out: dict[str, list[dict]] = {}
    for f in g.findings.values():
        si = (f.get("scope_item") or "").strip()
        out.setdefault(g.host_ident(si)[0] if si else "", []).append(f)
    return out


def finding_hosts(state: dict, mp: Mapping) -> list[dict]:
    """The hosts that hold a finding, the worst first; host "" stands for the findings that name none."""
    rows = [{"host": hid.removeprefix("host:"), "counts": _counts(fs), "worst": min(fs, key=lambda f: SEVERITIES.index(severity_of(f)))}
            for hid, fs in _by_host(_Ledger(state, mp)).items()]
    rows.sort(key=lambda r: ([-n for n in r["counts"].values()], r["host"]))
    return [{**r, "worst": r["worst"].get("title") or r["worst"]["id"]} for r in rows]


# ---------------------------------------------------------------- layout (left-to-right layered DAG)

def layout(nodes: dict[str, dict], edges: list[dict]) -> dict:
    if not nodes:
        return {"empty": True, "nodes": [], "edges": [], "width": 0, "height": 0}
    fwd = [e for i, e in enumerate(edges) if i not in _back_edges(nodes, edges)]
    layer = _layers(nodes, fwd)
    deepest = max(layer.values())
    for nid, n in nodes.items():
        if n["kind"] == "finding" and not any(e["from"] == nid or e["to"] == nid for e in edges):
            layer[nid] = deepest + 1       # an objective with no host link: end of the chain, not its start
    by_layer = _order(nodes, layer, edges)
    cols, colw, gaps = _columns(nodes, edges, layer, by_layer)
    _place(nodes, by_layer, cols)
    _labels(nodes, edges, cols, colw, gaps)
    _stack(edges)
    _shift(nodes, edges)
    _paths(nodes, edges)
    right = max(n["x"] + n["w"] for n in nodes.values())
    bottom = max(n["y"] + n["h"] for n in nodes.values())
    for e in edges:
        if e["label"]:
            right = max(right, e["lx"] + e["lw"] / 2)
            bottom = max(bottom, e["ly"] + LBL_DESC)
    return {"empty": False, "nodes": list(nodes.values()), "edges": edges,
            "width": int(right + PAD), "height": int(bottom + PAD)}


def _back_edges(nodes: dict[str, dict], edges: list[dict]) -> set[int]:
    """DFS back edges — excluded from layering (they would need infinite layers), still drawn as loops."""
    adj: dict[str, list[tuple[int, str]]] = {}
    for i, e in enumerate(edges):
        adj.setdefault(e["from"], []).append((i, e["to"]))
    colour = dict.fromkeys(nodes, 0)
    back: set[int] = set()

    def dfs(u: str) -> None:
        colour[u] = 1
        for i, v in adj.get(u, ()):
            if colour[v] == 0:
                dfs(v)
            elif colour[v] == 1:
                back.add(i)
        colour[u] = 2

    for nid in nodes:
        if colour[nid] == 0:
            dfs(nid)
    return back


def _layers(nodes: dict[str, dict], fwd: list[dict]) -> dict[str, int]:
    layer = dict.fromkeys(nodes, 0)
    for _ in range(len(nodes)):
        moved = False
        for e in fwd:
            if layer[e["from"]] + 1 > layer[e["to"]]:
                layer[e["to"]] = layer[e["from"]] + 1
                moved = True
        if not moved:
            break
    return layer


def _bary(nid: str, *, li: int, off: int, order: dict[int, dict[str, int]],
          nb: dict[str, list[str]]) -> tuple[float, int]:
    near = order.get(li + off, {})
    idx = [near[x] for x in nb.get(nid, ()) if x in near]
    base = sum(idx) / len(idx) if idx else float(order[li].get(nid, 0))
    return base, order[li].get(nid, 0)


def _order(nodes: dict[str, dict], layer: dict[str, int], edges: list[dict]) -> dict[int, list[str]]:
    """Barycentre ordering within each layer; insertion order is the stable tiebreak (deterministic)."""
    by_layer: dict[int, list[str]] = {}
    for nid in nodes:
        by_layer.setdefault(layer[nid], []).append(nid)
    order = {li: {nid: i for i, nid in enumerate(rows)} for li, rows in by_layer.items()}
    preds: dict[str, list[str]] = {}
    succs: dict[str, list[str]] = {}
    for e in edges:
        preds.setdefault(e["to"], []).append(e["from"])
        succs.setdefault(e["from"], []).append(e["to"])
    for _ in range(2):
        for li in sorted(by_layer):                    # downward sweep: gather under predecessors
            rows = sorted(by_layer[li], key=partial(_bary, li=li, off=-1, order=order, nb=preds))
            by_layer[li] = rows
            order[li] = {nid: i for i, nid in enumerate(rows)}
        for li in sorted(by_layer, reverse=True):     # upward sweep: gather over successors
            rows = sorted(by_layer[li], key=partial(_bary, li=li, off=1, order=order, nb=succs))
            by_layer[li] = rows
            order[li] = {nid: i for i, nid in enumerate(rows)}
    return by_layer


def _columns(nodes: dict[str, dict], edges: list[dict], layer: dict[str, int],
             by_layer: dict[int, list[str]]) -> tuple[dict[int, float], dict[int, float], dict[int, float]]:
    """Layer x positions with per-gap widths sized to the widest label crossing each gap."""
    need: dict[int, float] = {}
    for e in edges:
        if not e["label"]:
            continue
        e["lw"] = len(e["label"]) * EDGE_W        # every label is measured: loop and same-layer labels are drawn too
        la, lb = layer[e["from"]], layer[e["to"]]
        if lb > la:
            e["gap"] = la                     # the label rides the first gap the edge crosses
            need[la] = max(need.get(la, 0.0), e["lw"])
    gaps = {gi: max(GAP_MIN, w + 2 * GAP_PAD) for gi, w in need.items()}
    cols: dict[int, float] = {}
    colw: dict[int, float] = {}
    x = PAD
    for li in sorted(by_layer):
        cols[li] = x
        colw[li] = max(nodes[n]["w"] for n in by_layer[li])
        x += colw[li] + gaps.get(li, GAP_MIN)
    return cols, colw, gaps


def _place(nodes: dict[str, dict], by_layer: dict[int, list[str]], cols: dict[int, float]) -> None:
    for li, rows in by_layer.items():
        y = PAD
        for nid in rows:
            n = nodes[nid]
            n["x"], n["y"] = int(cols[li]), y
            n["rx"] = 20 if n["kind"] in ("entry", "cred") else 3
            n["tx"] = n["x"] + 11
            n["ty"] = n["y"] + 19 if n["sub"] or n["label2"] else n["y"] + 28
            n["ty2"] = n["y"] + 35
            if "badge" in n:
                n["by"] = n["y"] + NODE_H + BADGE_H // 2 + 4      # the strip text baseline
            y += n["h"] + ROW_GAP


def _mid(n: dict) -> int:
    """The height an edge meets a node at: the middle of its box."""
    return n["y"] + n["h"] // 2


def _labels(nodes: dict[str, dict], edges: list[dict], cols: dict[int, float],
            colw: dict[int, float], gaps: dict[int, float]) -> None:
    loop_stack: dict[int, int] = {}
    for e in edges:
        if not e["label"]:
            continue
        a, b = nodes[e["from"]], nodes[e["to"]]
        y1, y2 = _mid(a), _mid(b)
        if "gap" in e:
            cx = cols[e["gap"]] + colw[e["gap"]] + gaps[e["gap"]] / 2
            x1, x2 = a["x"] + a["w"], b["x"]
            e["lx"], e["ly"] = int(cx), int(y1 + (cx - x1) / (x2 - x1) * (y2 - y1))
        else:                                             # loop edge: label above the higher node
            lx = (a["x"] + a["w"] + b["x"]) / 2
            key = int(lx // 40)
            e["lx"] = int(lx)
            e["ly"] = int(min(a["y"], b["y"]) - 10 - loop_stack.get(key, 0) * LBL_STACK)
            loop_stack[key] = loop_stack.get(key, 0) + 1


def _stack(edges: list[dict]) -> None:
    """Labels sharing a gap are pushed apart to LBL_STACK pitch, top to bottom."""
    by_gap: dict[int, list[tuple[int, int, dict]]] = {}
    for i, e in enumerate(edges):
        if e["label"] and "gap" in e:
            by_gap.setdefault(e["gap"], []).append((e["ly"], i, e))
    for rows in by_gap.values():
        rows.sort(key=lambda r: (r[0], r[1]))
        prev = None
        for _ly, _i, e in rows:
            if prev is not None and e["ly"] < prev + LBL_STACK:
                e["ly"] = prev + LBL_STACK
            prev = e["ly"]


def _shift(nodes: dict[str, dict], edges: list[dict]) -> None:
    """Loop labels can rise or extend left of the first column: translate the graph into the canvas."""
    xs = [n["x"] for n in nodes.values()]
    ys = [n["y"] for n in nodes.values()]
    for e in edges:
        if e["label"]:
            xs.append(e["lx"] - e["lw"] / 2)
            ys.append(e["ly"] - LBL_ASC)
    dx, dy = int(max(0, PAD - min(xs))), int(max(0, PAD - min(ys)))
    if dx or dy:
        for n in nodes.values():
            n["x"] += dx
            n["tx"] += dx
            n["y"] += dy
            n["ty"] += dy
            n["ty2"] += dy
            if "by" in n:
                n["by"] += dy
        for e in edges:
            if e["label"]:
                e["lx"] += dx
                e["ly"] += dy


def _paths(nodes: dict[str, dict], edges: list[dict]) -> None:
    for e in edges:
        a, b = nodes[e["from"]], nodes[e["to"]]
        x1, y1 = a["x"] + a["w"], _mid(a)
        x2, y2 = b["x"], _mid(b)
        if x2 > x1:
            e["path"] = f"M{x1} {y1}L{x2} {y2}"
        else:                                             # same column or backwards: loop over the top
            e["path"] = f"M{x1} {y1}C{x1 + 50} {y1 - LOOP_LIFT} {x2 - 50} {y2 - LOOP_LIFT} {x2} {y2}"
