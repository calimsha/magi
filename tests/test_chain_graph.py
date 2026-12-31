"""The chain graph (`web/chain_graph.py`): the attack path drawn with findings folded into host badges, its layout,
labels, goals and paths, the node cap, focus and severity floor, and the web fragments that serve it."""
import itertools
import json

from fixtures.engyaml import new_engagement, set_scope
from fixtures.ledger_seed import came_of, seed

from magi.state import DB_NAME, EventStore
from magi.web import chain_graph as CG


def _ledger(d):
    s = EventStore(d)
    seed(s, "10.0.0.5", "10.0.0.9")
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.5", "hostnames": ["web.corp.local"], "os": "linux",
             "ports": ["80/tcp:http:nginx"]})
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.9", "hostnames": ["dc.corp.local"], "os": "windows",
             "ports": ["445/tcp:smb"]})
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.20"})          # a credential names only known targets
    s.apply({"kind": "finding.add", "id": "F1", "title": "RCE in web app", "severity": "high",
             "artifact": "findings/F1.md", "scope_item": "10.0.0.5"})
    s.apply({"kind": "finding.add", "id": "F2", "title": "Domain admin", "severity": "critical",
             "artifact": "findings/F2.md", "scope_item": "10.0.0.9"})
    s.apply({"kind": "cred.set", "cred": "ref:adm-hash", "type": "hash", "username": "corp/admin",
             "found_on": "10.0.0.5", "suspected_on": ["10.0.0.20"]})
    s.apply(came_of("ref:adm-hash", "10.0.0.9"))
    s.apply({"kind": "chainlink", "from": "internet", "to": "10.0.0.5", "via": "exploit F1 web"})
    s.apply({"kind": "chainlink", "from": "10.0.0.5", "to": "ref:adm-hash", "via": "lsass dump"})
    s.apply({"kind": "chainlink", "from": "ref:adm-hash", "to": "10.0.0.9", "via": "pass-the-hash"})
    s.close()


def _eng(tmp_path):
    root = tmp_path / "engagements"
    d = new_engagement(root / "labs" / "chainbox", "chainbox", "lab")
    set_scope(d, "10.0.0.5", "10.0.0.9")
    _ledger(d)
    return root, d


def _fragment(tmp_path):
    """(web client, engagement directory, the chain fragment's URL) over `_eng`'s engagement."""
    from fixtures.web import signed_in
    root, d = _eng(tmp_path)
    return signed_in(root), d, "/api/e/labs/chainbox/frags/chain"


def _graph(root, show=()):
    d = next(p.parent for p in root.rglob(DB_NAME))
    st = EventStore(d)
    try:
        return CG.build(st.state, st.map, show)
    finally:
        st.close()


def _hosts(root) -> list[tuple[str, str, dict]]:
    """Each host that holds a finding, with the title of its worst and how many of each severity."""
    with EventStore(next(p.parent for p in root.rglob(DB_NAME)), readonly=True) as st:
        return [(h["host"], h["worst"], {k: n for k, n in h["counts"].items() if n}) for h in CG.finding_hosts(st.state, st.map)]


def test_edge_labels_never_overlap_nodes_or_each_other(tmp_path):
    root, _ = _eng(tmp_path)
    g = _graph(root)
    assert not g["empty"]
    pos = {n["id"]: n for n in g["nodes"]}
    cols = {n["id"]: n["x"] for n in g["nodes"]}
    layers = sorted({n["x"] for n in g["nodes"]})
    boxes = []
    for e in g["edges"]:
        if not e["label"]:
            continue
        w = e["lw"]
        b = (e["lx"] - w / 2, e["ly"] - CG.LBL_ASC, e["lx"] + w / 2, e["ly"] + CG.LBL_DESC)
        boxes.append(b)
        for n in g["nodes"]:
            r = (n["x"], n["y"], n["x"] + n["w"], n["y"] + n["h"])
            assert not (b[0] < r[2] and r[0] < b[2] and b[1] < r[3] and r[1] < b[3]), (e["label"], n["id"])
        if "gap" in e:                      # gap labels sit inside the gap after the source column
            assert cols[e["from"]] == pos[e["from"]]["x"]
            right = max(r["x"] + r["w"] for r in g["nodes"] if r["x"] == cols[e["from"]])
            assert b[0] > right, (e["label"], right)
    for i, b1 in enumerate(boxes):          # label boxes never overlap each other
        for b2 in boxes[i + 1:]:
            assert not (b1[0] < b2[2] and b2[0] < b1[2] and b1[1] < b2[3] and b2[1] < b1[3]), (b1, b2)
    assert len(layers) >= 2                  # left-to-right layering survives the label-driven gaps


def test_layout_is_deterministic(tmp_path):
    root, _ = _eng(tmp_path)
    a, b = _graph(root), _graph(root)
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    assert not a["empty"] and len(a["nodes"]) == 5 and len(a["edges"]) == 6
    # left-to-right layering: an edge never goes backwards except loops, and nothing overlaps
    pos = {n["id"]: n for n in a["nodes"]}
    for e in a["edges"]:
        if e["path"].startswith("M") and "C" not in e["path"]:
            assert pos[e["to"]]["x"] >= pos[e["from"]]["x"]
    rects = [(n["x"], n["y"], n["x"] + n["w"], n["y"] + n["h"]) for n in a["nodes"]]
    for i, r1 in enumerate(rects):
        for r2 in rects[i + 1:]:
            assert r1[2] <= r2[0] or r2[2] <= r1[0] or r1[3] <= r2[1] or r2[3] <= r1[1], (r1, r2)
    # every node sits inside the viewBox, every edge endpoint is a known node
    assert all(n["x"] >= 0 and n["y"] >= 0 and n["x"] + n["w"] <= a["width"] and n["y"] + n["h"] <= a["height"]
               for n in a["nodes"])
    for e in a["edges"]:
        assert e["from"] in pos and e["to"] in pos


def test_credential_edges_read_as_words(tmp_path):
    root, _d = _eng(tmp_path)
    g = _graph(root)
    cred = {(e["from"], e["to"], e["label"]) for e in g["edges"] if "cred:ref:adm-hash" in (e["from"], e["to"])}
    assert {("host:10.0.0.5", "cred:ref:adm-hash"), ("cred:ref:adm-hash", "host:10.0.0.9"),
            ("cred:ref:adm-hash", "host:10.0.0.20")} <= {(f, t) for f, t, _ in cred}
    assert all(label and "_" not in label for *_, label in cred)                  # words, not raw field names


def _many_findings(d, n=70):
    sevs = ("critical", "high", "medium", "low", "info")
    with EventStore(d) as st:
        for i in range(n):
            st.apply({"kind": "finding.add", "id": f"M{i}", "title": f"issue {i} in the " + "long " * (i % 5) + "thing",
                      "severity": sevs[i % 5], "artifact": f"findings/M{i}.md",
                      "scope_item": "10.0.0.5" if i % 2 else "10.0.0.9"})


def test_the_default_drawing_is_the_attack_path_with_each_hosts_findings_folded_into_a_badge(tmp_path):
    root, d = _eng(tmp_path)
    _many_findings(d)
    g = _graph(root)
    assert {n["kind"] for n in g["nodes"]} == {"entry", "host", "cred"}       # no finding leaf
    assert g["findings"] == {"total": 72, "counts": {"critical": 15, "high": 15, "medium": 14, "low": 14, "info": 14},
                             "shown": [], "off_path": 0}
    web = next(n for n in g["nodes"] if n["id"] == "host:10.0.0.5")
    assert web["badge"]["total"] == 36 and web["badge"]["text"] == "36 findings"
    assert [p["k"] for p in web["badge"]["sev"]] == ["critical", "high", "medium", "low", "info"]
    assert web["h"] == CG.NODE_H + CG.BADGE_H and web["by"] > web["y"] + CG.NODE_H
    assert all(web["w"] >= p["dx"] + 22 for p in web["badge"]["sev"])


def test_the_severities_asked_for_are_drawn_as_leaves_of_their_hosts_and_nothing_overlaps(tmp_path):
    root, d = _eng(tmp_path)
    _many_findings(d)
    g = _graph(root, ("critical", "high", "nonsense"))
    assert g["findings"]["shown"] == ["critical", "high"]
    leaves = [n for n in g["nodes"] if n["kind"] == "finding"]
    assert {n["cls"] for n in leaves} == {"cg-sev-critical", "cg-sev-high"} and len(leaves) == 30     # 15 critical, 15 high
    pos = {n["id"]: n for n in g["nodes"]}
    for n in leaves:
        [e] = [e for e in g["edges"] if e["to"] == n["id"]]
        assert e["from"] in ("host:10.0.0.5", "host:10.0.0.9") and e["label"] == "" and pos[e["from"]]["x"] < n["x"]
    rects = [(n["x"], n["y"], n["x"] + n["w"], n["y"] + n["h"]) for n in g["nodes"]]
    for i, r1 in enumerate(rects):
        for r2 in rects[i + 1:]:
            assert r1[2] <= r2[0] or r2[2] <= r1[0] or r1[3] <= r2[1] or r2[3] <= r1[1], (r1, r2)
    assert all(n["y"] + n["h"] <= g["height"] for n in g["nodes"])


def test_a_finding_on_a_host_off_the_path_is_counted_and_not_drawn(tmp_path):
    root, d = _eng(tmp_path)
    with EventStore(d) as st:
        st.apply({"kind": "map.upsert_host", "host": "10.0.0.30"})
        st.apply({"kind": "finding.add", "id": "F9", "title": "elsewhere", "severity": "high",
                  "artifact": "findings/F9.md", "scope_item": "10.0.0.30"})
    g = _graph(root, CG.SEVERITIES)
    assert g["findings"]["off_path"] == 1 and "finding:F9" not in {n["id"] for n in g["nodes"]}


def test_a_ledger_without_a_chainlink_has_no_graph_but_lists_the_hosts_that_hold_a_finding(tmp_path):
    root = tmp_path / "engagements"
    d = new_engagement(root / "labs" / "flat", "flat", "lab")
    set_scope(d, "10.0.0.5", "10.0.0.9")
    with EventStore(d) as st:
        seed(st, "10.0.0.5", "10.0.0.9")
        st.apply({"kind": "finding.add", "id": "F1", "title": "low one", "severity": "low", "artifact": "findings/F1.md",
                  "scope_item": "10.0.0.5"})
        st.apply({"kind": "finding.add", "id": "F2", "title": "bad one", "severity": "critical",
                  "artifact": "findings/F2.md", "scope_item": "10.0.0.5"})
        st.apply({"kind": "finding.add", "id": "F3", "title": "loose", "severity": "info", "artifact": "findings/F3.md"})
    g = _graph(root, CG.SEVERITIES)
    assert (g["empty"], g["linked"], g["nodes"], g["edges"]) == (False, False, [], [])
    assert _hosts(root) == [("10.0.0.5", "bad one", {"critical": 1, "low": 1}), ("", "loose", {"info": 1})]      # the worst first


def test_an_empty_ledger_has_nothing_to_draw_or_list(tmp_path):
    root = tmp_path / "engagements"
    new_engagement(root / "labs" / "none", "none", "lab")
    g = _graph(root)
    assert (g["empty"], g["linked"], _hosts(root)) == (True, False, [])


def test_the_chain_fragment_draws_the_severities_it_is_asked_for_and_versions_them_apart(tmp_path):
    c, d, url = _fragment(tmp_path)
    _many_findings(d)
    plain, asked = c.get(url).json(), c.get(url, params={"findings": "critical,nope"}).json()
    assert {n["kind"] for n in plain["chain"]["nodes"]} == {"entry", "host", "cred"}
    assert {n["cls"] for n in asked["chain"]["nodes"] if n["kind"] == "finding"} == {"cg-sev-critical"}
    assert plain["version"] != asked["version"] and asked["chain"]["findings"]["shown"] == ["critical"]
    assert c.get(url, params={"v": asked["version"], "findings": "critical"}).status_code == 204
    assert c.get(url, params={"v": asked["version"]}).status_code == 200
    tab = c.get("/api/e/labs/chainbox/tabs/intel", params={"sub": "chain"}).json()
    assert tab["chain"]["findings"]["shown"] == [] and tab["chain"]["linked"] and tab["hops"] == 3


# ---------------------------------------------------------------- a whitebox chain: free-text states, no hosts

def _hop(a, b, via="by hand", status="confirmed", finding=None):
    return {"from": a, "to": b, "via": via, "status": status, "finding": finding}


def _audit_chain():
    """Four spellings of one state, three goals and a lattice of states between three starts: about forty node
    strings."""
    links = [
        _hop("anonymous caller", "Team Admin", finding="F-001"),
        _hop("any virtual key", "team-admin", finding="F-002"),
        _hop("internal_user session", "team_admin   (F-003, F-004 precondition)", status="hypothesis"),
        _hop("TEAM ADMIN", "proxy_admin session", finding="F-005"),
        _hop("team admin", "Proxy-Admin Session", via="a second route", status="hypothesis"),
        _hop("team admin (internal_user) on litellm proxy", "deployment provider credentials"),
        _hop("proxy_admin session", "host code execution", finding="F-006"),
    ]
    for i in range(6):
        links.append(_hop("any virtual key", f"capability {i}"))
        for j in range(6):
            links.append(_hop(f"capability {i}", f"state {j}", status="hypothesis" if j == 5 else "confirmed"))
    for j in range(6):
        links.append(_hop(f"state {j}", "deployment provider credentials", via=f"route {j}"))
    previous = "internal_user session"
    for k in range(14):
        links.append(_hop(previous, f"step {k}", status="failed" if k == 3 else "confirmed"))
        previous = f"step {k}"
    links.append(_hop(previous, "leaked spend logs"))
    return links


def _audit_state(links=None):
    findings = [{"id": f"F-00{i}", "title": f"finding {i}", "severity": sev, "review": "accept"}
                for i, sev in enumerate(("high", "critical", "medium", "low", "high", "critical"), 1)]
    return {"attack_chain": links if links is not None else _audit_chain(), "findings": findings}


def _goals(g):
    ids = {n["id"]: n for n in g["nodes"]}
    return {ids[r["node"]]["text"]: r for r in g["paths"]["goals"]}


def _texts(g, path):
    ids = {n["id"]: n["text"] for n in g["nodes"]}
    return [ids[n] for n in path["nodes"]]


def test_spellings_of_one_state_are_one_node_with_the_first_spelling_as_its_label():
    assert CG.node_key("Team_Admin  (F-003, F-004 precondition)") == CG.node_key("team-admin") == "team admin"
    assert CG.node_key("(only a note)") == "(only a note)"
    links = _audit_chain()
    g = CG.build(_audit_state(links), {})
    raw = {s for ln in links for s in (ln["from"], ln["to"])}
    assert (len(raw), len(g["nodes"])) == (40, 35) and {n["kind"] for n in g["nodes"]} == {"entry"}
    nodes = {n["id"]: n for n in g["nodes"]}
    team = nodes["entry:team admin"]
    assert (team["label"], team["text"]) == ("Team Admin", "Team Admin")
    assert team["aliases"] == ["team-admin", "team_admin   (F-003, F-004 precondition)", "TEAM ADMIN", "team admin"]
    assert nodes["entry:proxy admin session"]["aliases"] == ["Proxy-Admin Session"]
    assert "entry:team admin (internal user) on litellm proxy" in nodes          # only a trailing annotation is dropped
    assert g["nodes_total"] == 35 and g["focus"] is None


def test_a_goal_is_a_state_no_link_leaves_and_goals_come_most_reached_first():
    goals = _goals(CG.build(_audit_state(), {}))
    assert list(goals) == ["host code execution", "deployment provider credentials", "leaked spend logs"]
    assert [(r["starts"], r["total"]) for r in goals.values()] == [(3, 6), (2, 37), (1, 0)]


def test_a_goals_paths_are_simple_capped_and_ordered_confirmed_first_then_shorter_then_by_text():
    g = CG.build(_audit_state(), {})
    goals = _goals(g)
    reach = goals["host code execution"]["paths"]
    assert [(_texts(g, p)[0], [h["status"] for h in p["hops"]]) for p in reach] == [
        ("anonymous caller", ["confirmed"] * 3), ("any virtual key", ["confirmed"] * 3),
        ("anonymous caller", ["confirmed", "hypothesis", "confirmed"]),
        ("any virtual key", ["confirmed", "hypothesis", "confirmed"]),
        ("internal_user session", ["hypothesis", "hypothesis", "confirmed"]),
        ("internal_user session", ["hypothesis", "confirmed", "confirmed"])]
    assert reach[0]["hops"][0] == {"finding": "F-001", "sev": "high", "status": "confirmed", "via": "by hand",
                                   "credential": None}
    credentials = goals["deployment provider credentials"]
    assert (credentials["total"], len(credentials["paths"]), credentials["capped"]) == (37, 25, False)
    assert _texts(g, credentials["paths"][0]) == ["team admin (internal_user) on litellm proxy",
                                                  "deployment provider credentials"]
    assert all(h["status"] == "confirmed" for p in credentials["paths"] for h in p["hops"])
    assert _texts(g, credentials["paths"][1])[1:3] == ["capability 0", "state 0"]
    assert all(len(set(p["nodes"])) == len(p["nodes"]) for gl in g["paths"]["goals"] for p in gl["paths"])
    assert goals["leaked spend logs"]["paths"] == []                          # fifteen links: past the depth cap


def test_paths_do_not_depend_on_the_order_the_links_were_recorded_in():
    one = CG.build(_audit_state(), {})["paths"]
    other = CG.build(_audit_state(list(reversed(_audit_chain()))), {})["paths"]
    assert one == other


def _layers(widths):
    """Links of fully connected layers (`widths` nodes each, every node of one layer linked to every node of the
    next)."""
    names = [[f"s{k}-{j}" for j in range(w)] for k, w in enumerate(widths)]
    links = [_hop(a, b) for upper, lower in itertools.pairwise(names) for a in upper for b in lower]
    return links, {n: n for layer in names for n in layer}


def test_a_branch_no_start_can_finish_within_the_depth_is_never_entered(monkeypatch):
    """The starts are 19 links from the goal, past `MAX_DEPTH`; a search that only counted finished paths would try
    some 6^8 branches."""
    from magi.web import chain_paths as CP
    monkeypatch.setattr(CP, "WORK_LIMIT", 50)
    links, text = _layers([6] * 19 + [1])
    [goal] = CP.goals(links, text)["goals"]
    assert (goal["total"], goal["capped"], goal["starts"]) == (0, False, 6)


def test_the_work_limit_cuts_a_search_that_has_paths_and_says_so(monkeypatch):
    from magi.web import chain_paths as CP
    links, text = _layers([6] * 4 + [1])
    whole = CP.goals(links, text)["goals"][0]
    assert (whole["total"], whole["capped"]) == (6 ** 4, False)
    monkeypatch.setattr(CP, "WORK_LIMIT", 300)
    cut = CP.goals(links, text)["goals"][0]
    assert cut["capped"] and 0 < cut["total"] < whole["total"] and len(cut["paths"]) == CP.MAX_PATHS


def test_only_the_most_reached_goals_are_searched_and_the_rest_are_counted(monkeypatch):
    from magi.web import chain_paths as CP
    links = [_hop(f"start{i}", f"goal{i}") for i in range(60)] + [_hop("start0", f"goal{i}") for i in range(1, 30)]
    text = {n: n for ln in links for n in (ln["from"], ln["to"])}
    searched = []
    real = CP._walk
    monkeypatch.setattr(CP, "_walk", lambda *a: (searched.append(a[2]), real(*a))[1])
    paths = CP.goals(links, text)
    assert len(searched) == CP.MAX_GOALS == len(paths["goals"]) and paths["more"] == 60 - CP.MAX_GOALS
    assert all(f"goal{i}" in searched for i in range(1, 30))          # the two-start goals come first


def test_a_chain_with_no_state_it_ends_at_takes_its_most_reached_states_as_goals():
    ring = [_hop("a", "b"), _hop("b", "c"), _hop("c", "a")]
    paths = CG.build(_audit_state(ring), {})["paths"]
    assert len(paths["goals"]) == 3
    assert all(len(set(p["nodes"])) == len(p["nodes"]) and len(p["nodes"]) <= 3 for r in paths["goals"] for p in r["paths"])


def test_a_node_focus_draws_the_links_before_and_after_it_within_three_and_nothing_else():
    state = _audit_state()
    whole = CG.build(state, {})
    team = CG.build(state, {}, focus="entry:team admin")
    assert {n["text"] for n in team["nodes"]} == {
        "Team Admin", "anonymous caller", "any virtual key", "internal_user session", "proxy_admin session",
        "host code execution"}
    assert {(e["from"], e["to"]) for e in team["edges"]} == {
        ("entry:anonymous caller", "entry:team admin"), ("entry:any virtual key", "entry:team admin"),
        ("entry:internal user session", "entry:team admin"), ("entry:team admin", "entry:proxy admin session"),
        ("entry:proxy admin session", "entry:host code execution")}
    assert (team["focus"], team["nodes_total"], team["paths"]) == ("entry:team admin", 35, whole["paths"])
    assert team["width"] < whole["width"] and all(n["x"] + n["w"] <= team["width"] for n in team["nodes"])
    mid = CG.build(state, {}, focus="entry:step 7")
    assert {n["text"] for n in mid["nodes"]} == {f"step {k}" for k in range(4, 11)}
    cap = CG.build(state, {}, focus="entry:state 0")
    assert {n["text"] for n in cap["nodes"]} == {"any virtual key", "state 0", "deployment provider credentials",
                                                 *(f"capability {i}" for i in range(6))}
    unknown = CG.build(state, {}, focus="entry:nowhere")
    assert unknown["focus"] is None and len(unknown["nodes"]) == len(whole["nodes"])


def test_no_label_ever_becomes_markup_and_a_hostile_node_id_is_only_a_focus_that_names_nothing():
    evil = '<img src=x onerror=alert(1)>'
    state = _audit_state([_hop(evil, '"><script>alert(2)</script>', via="<b>bold</b> & more", finding="F-001"),
                          _hop('"><script>alert(2)</script>', "javascript:alert(3)")])
    g = CG.build(state, {}, focus='"/../x?y')
    assert g["focus"] is None
    texts = {n["text"] for n in g["nodes"]}
    assert texts == {evil, '"><script>alert(2)</script>', "javascript:alert(3)"}
    assert "<b>bold</b> & more" in {h["via"] for r in g["paths"]["goals"] for p in r["paths"] for h in p["hops"]}
    assert "<b>bold</b> & more" in json.dumps([e["label"] for e in g["edges"]]).replace("\\u0026", "&")
    assert not {"html", "href", "markup"} & {k for n in g["nodes"] for k in n}
    assert not {"html", "href", "markup"} & {k for e in g["edges"] for k in e}


def test_the_chain_fragment_draws_the_neighbourhood_of_the_node_it_is_asked_for_and_versions_it_apart(tmp_path):
    c, _d, url = _fragment(tmp_path)
    whole, near = c.get(url).json(), c.get(url, params={"focus": "cred:ref:adm-hash"}).json()
    assert near["chain"]["focus"] == "cred:ref:adm-hash" and whole["chain"]["focus"] is None
    assert {n["id"] for n in near["chain"]["nodes"]} == {"host:10.0.0.5", "entry:internet", "cred:ref:adm-hash", "host:10.0.0.9",
                                                      "host:10.0.0.20"}
    assert near["chain"]["nodes_total"] == whole["chain"]["nodes_total"] == len(whole["chain"]["nodes"])
    assert near["version"] != whole["version"]
    assert c.get(url, params={"v": near["version"], "focus": "cred:ref:adm-hash"}).status_code == 204
    goals = c.get("/api/e/labs/chainbox/tabs/intel", params={"sub": "chain"}).json()["chain"]["paths"]["goals"]
    assert [(g["node"], g["starts"], g["total"]) for g in goals] == [("host:10.0.0.9", 1, 1)]
    assert goals[0]["paths"][0]["nodes"] == ["entry:internet", "host:10.0.0.5", "cred:ref:adm-hash", "host:10.0.0.9"]


def test_an_entrys_long_text_is_drawn_on_two_lines_of_a_bounded_width_and_kept_whole_in_text():
    long = "proxy_admin_viewer / proxy_admin session with a team key rewritten by a member of an organisation"
    g = CG.build(_audit_state([_hop("short", long), _hop(long, "x" * 120)]), {})
    nodes = {n["text"]: n for n in g["nodes"]}
    one, huge = nodes[long], nodes["x" * 120]
    assert one["label"] == "proxy_admin_viewer /" and one["label2"] == "proxy_admin session with a te…"
    assert max(len(one["label"]), len(one["label2"])) <= CG.WRAP_W and one["w"] < CG.NODE_MAX_W
    assert huge["label"] == "x" * CG.WRAP_W and huge["label2"].endswith("…") and nodes["short"]["label2"] == ""
    assert one["ty2"] > one["ty"] and nodes["short"]["ty"] - nodes["short"]["y"] > one["ty"] - one["y"]


# ---------------------------------------------------------------- a large chain: the cap, the focus and the severity floor

SEV = ("critical", "high", "medium", "low", "info")


def _large(spine=10, side=60, off=3):
    """A spine of hosts, `side` leaf hosts hanging off it by a hypothesis, `off` hosts no link touches, each with a
    finding whose severity cycles; the spine's and the side's links name it."""
    hosts = [f"10.0.{i // 200}.{i % 200 + 1}" for i in range(spine + side + off)]
    links = [_hop("internet", hosts[0], finding="F0")]
    links += [_hop(hosts[i], hosts[i + 1], finding=f"F{i + 1}") for i in range(spine - 1)]
    links += [_hop(hosts[k % spine], hosts[spine + k], status="hypothesis", finding=f"F{spine + k}") for k in range(side)]
    findings = [{"id": f"F{i}", "title": f"issue {i}", "severity": SEV[i % 5], "scope_item": h, "review": "accept"}
                for i, h in enumerate(hosts)]
    return {"attack_chain": links, "findings": findings, "coverage": [{"scope_item": h} for h in hosts]}, hosts


def _connected(g):
    ids = {n["id"] for n in g["nodes"]}
    seen, todo = set(), [next(iter(ids))]
    while todo:
        a = todo.pop()
        if a in seen:
            continue
        seen.add(a)
        todo += [x for e in g["edges"] for x, y in ((e["from"], e["to"]), (e["to"], e["from"])) if y == a]
    return seen == ids


def test_a_chain_of_more_nodes_than_the_cap_draws_the_most_relevant_ones_and_counts_what_it_left_out():
    state, _hosts = _large()
    whole = CG.build(state, {})
    assert (len(whole["nodes"]), whole["nodes_total"], whole["scope"]["hidden"]) == (71, 71, {"severity": 0, "cap": 0, "kinds": {}})
    g = CG.build(state, {}, SEV, limit=25)
    assert g["nodes_total"] == CG.build(state, {}, SEV)["nodes_total"] == 141
    assert len(g["nodes"]) == 25 and g["scope"]["limit"] == 25 and g["scope"]["limit_max"] == CG.CS.CAP_MAX
    hidden = g["scope"]["hidden"]
    assert hidden["cap"] == 141 - 25 and sum(hidden["kinds"].values()) == hidden["cap"]
    drawn = {n["id"] for n in g["nodes"]}
    assert all(e["from"] in drawn and e["to"] in drawn for e in g["edges"]) and _connected(g)
    assert g["paths"] == whole["paths"] and g == CG.build(state, {}, SEV, limit=25)
    assert {n for r in g["paths"]["goals"] for p in r["paths"] for n in p["nodes"]} <= set(g["labels"]) > drawn   # a path names nodes the drawing left out
    assert all(n["x"] + n["w"] <= g["width"] for n in g["nodes"])


def test_the_cap_keeps_the_nodes_of_the_worst_findings_before_the_rest():
    state = {"attack_chain": [_hop("internet", "A"), _hop("A", "X", finding="F-1"), _hop("A", "Y", finding="F-2")],
             "findings": [{"id": "F-1", "title": "bad", "severity": "critical", "review": "accept"},
                          {"id": "F-2", "title": "meh", "severity": "info", "review": "accept"}],
             "coverage": [{"scope_item": "A"}, {"scope_item": "X"}, {"scope_item": "Y"}]}
    assert {n["id"] for n in CG.build(state, {}, limit=2)["nodes"]} == {"host:a", "host:x"}        # host keys compare lower-case
    assert {n["id"] for n in CG.build(state, {}, limit=3)["nodes"]} == {"host:a", "host:x", "host:y"}


def test_a_focus_draws_the_neighbourhood_within_the_hops_asked_and_its_own_findings_as_leaves():
    state, hosts = _large()
    h = [f"host:{x}" for x in hosts]
    near = CG.build(state, {}, focus=h[3], hops=1)
    sides = {h[10 + k] for k in range(60) if k % 10 == 3}
    assert {n["id"] for n in near["nodes"] if n["kind"] == "host"} == {h[2], h[3], h[4], *sides}
    assert {n["id"] for n in near["nodes"] if n["kind"] == "finding"} == {"finding:F3"}        # the focus host's, whatever `show`
    wider = CG.build(state, {}, focus=h[3], hops=2)
    assert {n["id"] for n in near["nodes"] if n["kind"] == "host"} < {n["id"] for n in wider["nodes"] if n["kind"] == "host"}
    assert h[1] in {n["id"] for n in wider["nodes"]} and (near["focus"], near["scope"]["hops"], near["nodes_total"]) == (h[3], 1, 71)
    off = CG.build(state, {}, focus=h[-1])                              # a host no link touches
    assert (off["focus"], {n["id"] for n in off["nodes"]}, off["nodes_total"]) == (h[-1], {h[-1], "finding:F72"}, 71)
    one = CG.build(state, {}, focus="finding:F72")
    assert (one["focus"], {n["id"] for n in one["nodes"]}) == ("finding:F72", {h[-1], "finding:F72"})
    on = CG.build(state, {}, focus="finding:F5")                        # a finding of a host on the path: the chain into it
    assert {n["id"] for n in on["nodes"]} == {"finding:F5", h[5], h[4], h[3]}
    assert CG.build(state, {}, focus="host:10.9.9.9")["focus"] is None and CG.build(state, {}, focus="cred:nope")["focus"] is None


def test_the_severity_floor_leaves_out_the_findings_below_it_and_the_links_they_make():
    state, hosts = _large()
    whole = CG.build(state, {}, SEV)
    g = CG.build(state, {}, SEV, min_severity="high")
    leaves = [n for n in g["nodes"] if n["kind"] == "finding"]
    assert leaves and {n["cls"] for n in leaves} <= {"cg-sev-critical", "cg-sev-high"}
    assert not {e["sev"] for e in g["edges"]} & {"medium", "low", "info"}
    sides = {n["id"] for n in g["nodes"] if n["kind"] == "host"} - {f"host:{x}" for x in hosts[:10]}
    assert sides == {f"host:{hosts[10 + k]}" for k in range(60) if SEV[(10 + k) % 5] in ("critical", "high")}
    assert len(g["nodes"]) + g["scope"]["hidden"]["severity"] == g["nodes_total"] and g["scope"]["min_severity"] == "high"
    assert g["paths"] == whole["paths"] and g["findings"] == whole["findings"]
    assert CG.build(state, {}, SEV, min_severity="urgent")["scope"]["min_severity"] is None


def test_a_focus_the_severity_floor_and_the_cap_apply_together():
    state, hosts = _large()
    h5 = f"host:{hosts[5]}"                       # its links name critical and high findings, those further on do not
    plain = CG.build(state, {}, SEV, h5)
    g = CG.build(state, {}, SEV, h5, min_severity="high", limit=6)
    ids = {n["id"] for n in g["nodes"]}
    assert len(ids) == 6 and h5 in ids and _connected(g) and g["focus"] == h5
    assert ids < {n["id"] for n in plain["nodes"]} and not {e["sev"] for e in g["edges"]} & {"medium", "low", "info"}
    hidden = g["scope"]["hidden"]
    assert hidden["severity"] > 0 and hidden["cap"] > 0 and (g["nodes_total"], g["scope"]["limit"]) == (141, 6)


def test_the_chain_fragment_takes_the_cap_the_focus_the_floor_and_the_width_from_its_query(tmp_path):
    c, d, url = _fragment(tmp_path)
    _many_findings(d)
    every = "critical,high,medium,low,info"
    full = c.get(url, params={"findings": every}).json()
    capped = c.get(url, params={"findings": every, "limit": "10"}).json()
    assert len(full["chain"]["nodes"]) == 77 and len(capped["chain"]["nodes"]) == 10
    assert capped["chain"]["scope"]["hidden"]["cap"] == 67 and capped["version"] != full["version"]
    floor = c.get(url, params={"findings": every, "min_severity": "critical"}).json()["chain"]
    assert {n["cls"] for n in floor["nodes"] if n["kind"] == "finding"} == {"cg-sev-critical"}
    assert floor["scope"]["hidden"]["severity"] == 57
    near = c.get(url, params={"focus": "cred:ref:adm-hash", "hops": "1"}).json()
    wide = c.get(url, params={"focus": "cred:ref:adm-hash", "hops": "2"}).json()
    assert near["chain"]["scope"]["hops"] == 1 and near["version"] != wide["version"]
    assert {n["id"] for n in near["chain"]["nodes"]} < {n["id"] for n in wide["chain"]["nodes"]}
    junk = c.get(url, params={"limit": "lots", "hops": "-4", "min_severity": "urgent"}).json()["chain"]["scope"]
    assert (junk["limit"], junk["hops"], junk["min_severity"]) == (150, 1, None)
    assert c.get(url, params={"v": capped["version"], "findings": every, "limit": "10"}).status_code == 204
    assert c.get(url, params={"limit": "99999"}).json()["chain"]["scope"]["limit"] == CG.CS.CAP_MAX


def test_the_chain_nodes_fragment_lists_the_nodes_a_search_names_with_the_path_first(tmp_path):
    c, d, _url = _fragment(tmp_path)
    _many_findings(d, 12)
    url = "/api/e/labs/chainbox/frags/chain_nodes"
    everything = c.get(url).json()["nodes"]
    assert everything["total"] == 19 and [m["kind"] for m in everything["matches"][:5]] == ["host", "host", "entry", "cred", "host"]
    assert [m["id"] for m in c.get(url, params={"find": "linux"}).json()["nodes"]["matches"]] == ["host:10.0.0.5"]
    assert [m["id"] for m in c.get(url, params={"find": "issue 4 "}).json()["nodes"]["matches"]] == ["finding:M4"]
    assert c.get(url, params={"find": "nothing like it"}).json()["nodes"] == {"total": 0, "matches": []}
