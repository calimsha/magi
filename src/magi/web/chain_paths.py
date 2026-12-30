"""The attack path read as paths into its goals, and the neighbourhood of a node (`docs/architecture/web.md`).

A goal is a node that no link leaves, a start one that no link enters. A chain without a goal takes its most reached
nodes, and in one without a start every node counts as a start. The paths into a goal are searched back from it, and
`capped` says that `ENUM_LIMIT` or `WORK_LIMIT` ended the search.

Paths of confirmed links, or of links with no status, come first, then those with a hypothesis, then those with a failed
link; the shorter come first among these. Goals are ordered by how many starts reach them.
"""
from __future__ import annotations

from collections import deque
from collections.abc import Collection

MAX_PATHS = 25            # paths kept per goal
MAX_DEPTH = 8             # links in one path
ENUM_LIMIT = 2000         # paths a goal's search finds before it stops
WORK_LIMIT = 20000        # links one goal's search tries before it stops, found paths or not
MAX_GOALS = 40
STATUSES = ("confirmed", "hypothesis", "failed")        # a link's, the best first
FALLBACK_GOALS = 3        # goals of a chain with no node it ends at
NEIGHBOURHOOD = 3         # links a node's neighbourhood reaches before and after it


def _rank(hops: list[dict]) -> int:
    statuses = {h.get("status") for h in hops}
    return 2 if "failed" in statuses else 1 if "hypothesis" in statuses else 0


def _reached(into: dict[str, list[int]], links: list[dict], goal: str) -> set[str]:
    """Every node with a way to `goal`, the goal not counted."""
    seen = {goal}
    todo = deque([goal])
    while todo:
        for i in into.get(todo.popleft(), ()):
            a = links[i]["from"]
            if a not in seen:
                seen.add(a)
                todo.append(a)
    seen.discard(goal)
    return seen

def _distances(links: list[dict], sources: Collection[str]) -> dict[str, int]:
    """The fewest links from a source to each node a source reaches (a source: 0)."""
    out: dict[str, list[str]] = {}
    for ln in links:
        out.setdefault(ln["from"], []).append(ln["to"])
    dist = dict.fromkeys(sources, 0)
    todo = deque(dist)
    while todo:
        n = todo.popleft()
        for b in out.get(n, ()):
            if b not in dist:
                dist[b] = dist[n] + 1
                todo.append(b)
    return dist


def _walk(into: dict[str, list[int]], links: list[dict], goal: str, sources: Collection[str],
          dist: dict[str, int]) -> tuple[list[list[int]], bool]:
    """The simple paths into `goal` from a source, each as its link numbers in order, and whether a limit ended the
    search. A node is followed only when a source reaches it within the links left (`dist`)."""
    found: list[list[int]] = []
    work = 0

    def back(node: str, tail: list[int], seen: set[str]) -> bool:
        nonlocal work
        for i in into.get(node, ()):
            a = links[i]["from"]
            if a in seen or a not in dist or len(tail) + 1 + dist[a] > MAX_DEPTH:
                continue
            work += 1
            if work > WORK_LIMIT:
                return True
            path = [i, *tail]
            if a in sources:
                found.append(path)
                if len(found) >= ENUM_LIMIT:
                    return True
            if len(path) < MAX_DEPTH and back(a, path, seen | {a}):
                return True
        return False

    return found, back(goal, [], {goal})


def goals(links: list[dict], text: dict[str, str]) -> dict:
    """The goals of the chain with their paths; `text`: by node id, the text it sorts by.
    `total` counts the paths found, of which MAX_PATHS are kept, and `more` the goals left out."""
    links = [ln for ln in links if ln["from"] != ln["to"]]
    into: dict[str, list[int]] = {}
    out: set[str] = set()
    for i, ln in enumerate(links):
        into.setdefault(ln["to"], []).append(i)
        out.add(ln["from"])
    nodes = list(dict.fromkeys(n for ln in links for n in (ln["from"], ln["to"])))
    starts = [n for n in nodes if n not in into]
    sources = set(starts or nodes)
    dist = _distances(links, sources)
    ends = [n for n in nodes if n not in out]
    reach = {n: _reached(into, links, n) for n in ends or nodes}
    if ends:                                         # the most reached are searched, the rest only counted
        chosen = sorted(ends, key=lambda n: (-len(reach[n] & sources), text[n].casefold()))[:MAX_GOALS]
    else:
        chosen = sorted(nodes, key=lambda n: (-len(reach[n]), text[n].casefold()))[:FALLBACK_GOALS]
    rows = []
    for g in chosen:
        found, capped = _walk(into, links, g, sources, dist)
        paths = [{"nodes": [links[p[0]]["from"], *(links[i]["to"] for i in p)],
                  "hops": [{k: links[i].get(k) for k in ("finding", "sev", "status", "via", "credential")} for i in p]}
                 for p in found]
        paths.sort(key=lambda p: (_rank(p["hops"]), len(p["hops"]),
                                  [text[n].casefold() for n in p["nodes"]], [(h["via"] or "").casefold() for h in p["hops"]]))
        rows.append({"node": g, "starts": len(reach[g] & sources), "total": len(found), "capped": capped,
                     "paths": paths[:MAX_PATHS]})
    rows.sort(key=lambda r: (-r["starts"], -r["total"], text[r["node"]].casefold()))
    return {"goals": rows, "more": max(0, len(ends) - len(rows)), "depth": MAX_DEPTH, "limit": MAX_PATHS}


def neighbourhood(edges: list[dict], focus: str, depth: int = NEIGHBOURHOOD) -> tuple[set[str], set[str]]:
    """The nodes within `depth` links before `focus` and within `depth` links after it, each set holding `focus`
    itself."""
    def spread(forward: bool) -> set[str]:
        nxt: dict[str, list[str]] = {}
        for e in edges:
            a, b = (e["from"], e["to"]) if forward else (e["to"], e["from"])
            nxt.setdefault(a, []).append(b)
        seen = {focus}
        level = [focus]
        for _ in range(depth):
            ahead = []
            for a in level:
                for b in nxt.get(a, ()):
                    if b not in seen:
                        seen.add(b)
                        ahead.append(b)
            level = ahead
        return seen

    return spread(False), spread(True)
