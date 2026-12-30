"""Which nodes of a large chain graph are drawn (`docs/architecture/web.md`).

Every node costs the layout and the client's drawing, so the server hands out at most `limit` of them. It takes the
best-ranked node and grows outward from it, so that what is drawn stays connected where the chain is. A node ranks by
its distance from the focus, then by whether it is on a path into a goal, its worst severity, its number of links and
its id.
"""
from __future__ import annotations

import heapq
from collections import deque
from collections.abc import Collection, Mapping

CAP = 150                 # nodes drawn unless the operator asks for more
CAP_MAX = 600             # the most nodes anyone can ask for
HOPS_MAX = 6              # the widest neighbourhood a focus can ask for


def clamp(value: object, default: int, low: int, high: int) -> int:
    """`value` as a whole number between `low` and `high`, `default` when it is not one."""
    try:
        return max(low, min(high, int(str(value))))
    except ValueError:
        return default


def _adjacent(edges: list[dict]) -> dict[str, list[str]]:
    adj: dict[str, list[str]] = {}
    for e in edges:
        adj.setdefault(e["from"], []).append(e["to"])
        adj.setdefault(e["to"], []).append(e["from"])
    return adj


def _near(adj: dict[str, list[str]], focus: str) -> dict[str, int]:
    """The fewest links, either way, from `focus` to each node that reaches it."""
    dist = {focus: 0}
    todo = deque([focus])
    while todo:
        a = todo.popleft()
        for b in adj.get(a, ()):
            if b not in dist:
                dist[b] = dist[a] + 1
                todo.append(b)
    return dist


def cap(nodes: dict[str, dict], edges: list[dict], *, limit: int, rank: Mapping[str, int], core: Collection[str],
        focus: str | None) -> tuple[dict[str, dict], list[dict]]:
    """At most `limit` of `nodes`, with the edges between them. `rank`: the worst severity of each node that has one,
    lower is worse; `core`: the nodes on a path into a goal."""
    if len(nodes) <= limit:
        return nodes, edges
    adj = _adjacent(edges)
    near = _near(adj, focus) if focus else {}
    worst = max(rank.values(), default=0) + 1

    def key(nid: str) -> tuple[int, bool, int, int, str]:
        return (near.get(nid, len(nodes)) if focus else 0, nid not in core, rank.get(nid, worst), -len(adj.get(nid, ())), nid)

    kept: dict[str, None] = {}
    for seed in sorted(nodes, key=key):
        if len(kept) >= limit:
            break
        if seed in kept:
            continue
        frontier = [(key(seed), seed)]
        while frontier and len(kept) < limit:
            _, nid = heapq.heappop(frontier)
            if nid in kept:
                continue
            kept[nid] = None
            for other in adj.get(nid, ()):
                if other not in kept:
                    heapq.heappush(frontier, (key(other), other))
    return ({nid: n for nid, n in nodes.items() if nid in kept},
            [e for e in edges if e["from"] in kept and e["to"] in kept])
