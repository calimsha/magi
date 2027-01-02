"""Tracks in the ledger: track rows, how many work a repository at once, its audit surfaces, and what a surface's brief
says of its peers."""


from fixtures.content import SKILLS, skill_names
from fixtures.ledger_seed import (
    REPO,
    as_worker,
    cut,
    knobs,
    mk,
    on_a_line,
    provided,
    refused,
    refused_spawn,
    reopened,
    ret,
    row,
    seed,
    spawn,
)
from fixtures.ledger_seed import audited as _audit
from fixtures.ledger_seed import surfaces as _surfaces

from magi.state import tracks as TR
from magi.state.tracks import hostkey
from magi.state.views import viewed

OTHER_REPO = "git.example/acme/api"


def test_hostkey_maps_a_track_to_its_host():
    from magi.state import tracks as TR
    assert [hostkey(si) for si in ("10.0.0.5#authz", "app.example:8443#injection", "https://app.example/#auth",
                                   "[::1]#infra")] == ["10.0.0.5", "app.example", "app.example", "::1"]
    assert hostkey("https://a.example.com") != hostkey("https://b.example.com")       # URL hosts stay distinct
    assert hostkey("[::1]:8080") == "::1"
    assert hostkey("10.0.0.1:445/share") == "10.0.0.1"
    assert TR.split("10.0.0.5#chain-2") == ("10.0.0.5", "chain-2")
    assert TR.split("git.example/app#ssrf-redirect-bypass") == ("git.example/app", "ssrf-redirect-bypass")  # a free slug
    for not_a_key in ("10.0.0.5#No_pe", "https://app.example/#/admin", "10.0.0.5#" + "x" * 49):
        assert TR.split(not_a_key) == (not_a_key, None)


def test_hostkey_drops_the_userinfo_a_value_carries():
    assert [hostkey(v) for v in ("ssh://root@10.0.0.5:22", "admin:pw@app.example/x", "svc@[::1]:22",
                                 "http://10.0.0.5/a@b")] == ["10.0.0.5", "app.example", "::1", "10.0.0.5"]


def test_a_repositorys_surfaces_run_up_to_the_total_whatever_the_ceiling_of_a_host(tmp_path):
    """`max_handlers_per_host` counts sessions on a real host: a repository's surfaces are held by
    `max_concurrent_handlers` alone."""
    from magi.state.allocation import rank
    s = mk(tmp_path, type_="client", mode="supervised")
    seed(s, "10.0.0.6", "http://10.0.0.6:8080")
    *fitting, over = cut(s, "auth-session", "file-acl", "xml-parser", "path-handling")
    knobs(s, max_handlers_per_host=1, max_concurrent_handlers=1 + len(fitting))
    spawn(s, "10.0.0.6")
    for surface in fitting:
        cands, skipped = rank(s.state, {}, {})
        assert surface in [c["scope_item"] for c in cands] and dict(skipped)["http://10.0.0.6:8080"]
        refused_spawn(s, "http://10.0.0.6:8080", match="host at max_handlers_per_host=1")
        spawn(s, surface)
    refused_spawn(s, over, match=f"max_concurrent_handlers={1 + len(fitting)}")
    assert s.verify()


def test_rank_skips_a_row_cut_into_surfaces_and_goes_breadth_first_across_repositories(tmp_path):
    from magi.state.allocation import rank
    s = mk(tmp_path)
    a = cut(s, "auth-session", "file-acl", "xml-parser", "path-handling")
    cut(s, "auth-session", "file-acl", "xml-parser", repo=OTHER_REPO)
    knobs(s, max_concurrent_handlers=6)
    order = [c["scope_item"] for c in rank(s.state, {}, {})[0]]
    assert REPO not in order and dict(rank(s.state, {}, {})[1])[REPO] == "tracks"
    assert [TR.host_of(si) for si in order[:4]] == [REPO, OTHER_REPO, REPO, OTHER_REPO]
    spawn(s, a[0])                                                     # REPO has one live handler: the other first
    assert TR.host_of(rank(s.state, {}, {})[0][0]["scope_item"]) == OTHER_REPO


def test_the_spawn_brief_names_the_surface_and_leaves_other_work_to_its_surface(tmp_path):
    s = mk(tmp_path)
    _parser, session = cut(s, "xml-parser", "auth-session")
    sb = viewed(s, "spawn-brief", session)
    assert on_a_line(sb, "auth-session", REPO, "code-audit-methodology")
    assert "xml-parser" in sb                                          # the other surface's work is its own
    assert "code-audit-methodology" not in viewed(s, "spawn-brief", REPO)


def test_a_surfaces_spawn_brief_lists_its_peers_credential_by_reference_and_the_repository_row_none(tmp_path):
    s = mk(tmp_path)
    parser, session = cut(s, "xml-parser", "auth-session")
    spawn(s, parser, worker_id="worker:a")
    spawn(s, session, worker_id="worker:b")
    as_worker(s, {"kind": "cred.set", "cred": "evidence/admin.pw", "type": "password", "username": "admin",
                  "found_on": REPO}, "worker:a")
    assert on_a_line(viewed(s, "spawn-brief", session), "evidence/admin.pw", "password", "admin", REPO)
    assert "evidence/admin.pw" not in viewed(s, "spawn-brief", REPO)               # a row that is not a track


def test_a_repository_surfaces_brief_offers_no_account_to_lease(tmp_path):
    """A repository surface is served no `lease_account`: where an account names its repository, the brief of one of its
    surfaces offers no account to lease, as the brief of a live row of an account's host does."""
    from magi.state import leases as LS
    from magi.state.views.lease import lease_brief
    s = mk(tmp_path / "audit", type_="codeaudit", mode="supervised")
    _audit(s)
    (surface,) = _surfaces(s, REPO, "auth-session")
    provided(s, "alice", on=REPO, sharing="exclusive")
    assert TR.row_kind(s.state, surface) == TR.row_kind(s.state, REPO) == TR.REPOSITORY and LS.pool(s.state, surface)
    assert lease_brief(s.state, surface) == []


def test_a_repository_whose_name_holds_a_hash_is_a_repository_surface_and_so_are_its_surfaces():
    """A pod path with a `#` in its name is a repo row by its own name, never a track of the path before the `#`: a
    session on it or on one of its audit surfaces is of the repository kind, and is served that kind's tools."""
    from magi.state import tracks as TR
    st = {"scope": [{"section": "in", "kind": "repo", "value": "/workspace/app#copy"}]}
    assert TR.row_kind(st, "/workspace/app#copy") == TR.REPOSITORY
    assert TR.row_kind(st, "/workspace/app#copy#auth-session") == TR.REPOSITORY
    assert TR.row_kind(st, "/workspace/app") == TR.LIVE


def test_a_repositorys_surfaces_stay_its_own_once_its_entry_left_the_scope(tmp_path):
    """The operator takes a repository out of the scope while its surfaces are open: they are still the rows its work is on
    and not a host's leads, so the repository runs no session of its own and a surface's brief names its class."""
    s = mk(tmp_path)
    parser, session = cut(s, "xml-parser", "auth-session")
    s.apply({"kind": "scope.remove", "section": "in", "entry_kind": "repo", "value": REPO, "source": "operator"})
    assert TR.containers(s.state) == {REPO}
    assert [r["scope_item"] for r in TR.members(s.state, REPO)] == [parser, session]
    assert all(TR.works_host(row(s, si)) for si in (parser, session))
    assert on_a_line(viewed(s, "spawn-brief", session), "auth-session", REPO, "code-audit-methodology")
    refused(s, {"kind": "coverage.tracks", "scope_item": REPO, "tracks": ["Fetch_Bypass"]}, match="unknown track")


def test_a_repo_row_takes_audit_surfaces_and_free_hypotheses_up_to_its_cap_a_host_row_neither(tmp_path):
    from magi.state import tracks as TR
    s = mk(tmp_path / "audit", type_="codeaudit", mode="supervised")
    _audit(s, cap=3)
    for slug in ("Fetch_Bypass", "f-012"):                               # no slug's shape, and a lead row's slug
        refused(s, {"kind": "coverage.tracks", "scope_item": REPO, "tracks": [slug]}, match="unknown track")
    _surfaces(s, REPO, "sql-injection-sinks", "xml-parser")
    refused(s, {"kind": "coverage.tracks", "scope_item": REPO, "tracks": ["crypto", "fetch-allowlist-prefix"]},
            match="a repository holds 3")
    free = _surfaces(s, REPO, "fetch-allowlist-prefix")[0]
    assert [r["track"] for r in TR.track_rows(s.state, REPO)] == ["sql-injection-sinks", "xml-parser",
                                                                   "fetch-allowlist-prefix"]
    assert (row(s, free)["parent"], TR.host_of(free), row(s, REPO)["state"]) == (REPO, REPO, "deferred")
    assert s.verify()
    reopened(s, tmp_path / "audit")
    h = mk(tmp_path / "lab")
    seed(h, "10.0.0.5")
    for slug in ("fetch-allowlist-prefix", "crypto", "injection", "infra"):      # a host row takes no surface and no class
        refused(h, {"kind": "coverage.tracks", "scope_item": "10.0.0.5", "tracks": [slug]}, match="unknown track")
    names = skill_names()
    assert all(TR.families(x, names) == ["code-audit-methodology"] for x in [*TR.SURFACES, "fetch-allowlist-prefix"])


def test_every_audit_surface_names_references_and_every_reference_a_track_names_exists():
    """A bare reference is one of the surface's first skill's, a `<skill>/<name>` one of that skill's; a free
    hypothesis names none."""
    def exists(r: str, owner: str) -> bool:
        skill, slash, name = r.partition("/")
        return (name or r) in {p.stem for p in (SKILLS / (skill if slash else owner) / "references").glob("*.md")}
    assert {slug: [r for r in t.refs if not exists(r, t.families[0])] for slug, t in TR.SURFACES.items()
            if any(not exists(r, t.families[0]) for r in t.refs)} == {}
    assert all(t.refs for t in TR.SURFACES.values())
    free = TR.track_of("a-free-hypothesis")
    assert free is not None and free.refs == ()


def test_equal_audit_surfaces_run_in_the_planners_order_and_precondition_surfaces_last(tmp_path):
    """Allocation breaks a tie by the order the rows were created in (the planner's order of proposal), never by slug;
    a precondition surface follows every other row of its tier, whatever its slug."""
    from magi.state.allocation import rank
    s = mk(tmp_path, type_="codeaudit", mode="supervised")
    _audit(s)
    pre, priv, xml, auth = _surfaces(s, REPO, "precondition-a-mailbox-session", "privilege-escalation", "xml-parser",
                                     "auth-session")
    assert [c["scope_item"] for c in rank(s.state, {}, {})[0]] == [priv, xml, auth, pre]


def test_a_resume_on_one_repository_ranks_before_an_untouched_surface_of_another(tmp_path):
    """Between repositories the resume stands first: a repository's idle surface in progress, and its untouched surface
    before it, rank before another repository's untouched surface."""
    from magi.state.allocation import rank
    s = mk(tmp_path)
    parser, session = cut(s, "xml-parser", "auth-session")
    (other,) = cut(s, "xml-parser", repo=OTHER_REPO)
    spawn(s, parser)
    ret(s, parser)
    assert [c["scope_item"] for c in rank(s.state, {}, {})[0]] == [session, parser, other]


def test_an_operator_lifted_dead_end_is_listed_as_an_open_route_and_never_as_exhausted(tmp_path):
    """A refuted or unknown dead end cannot be lifted, and no session briefed before the lift confirms it."""
    from fixtures.ledger_seed import deadend
    s = mk(tmp_path, type_="client", mode="auto")
    seed(s, "10.0.0.5")
    s.apply(deadend("10.0.0.5", "structural", objective="log in with the provided account"))

    def lines() -> list[str]:
        return [ln for ln in viewed(s, "spawn-brief", "10.0.0.5").splitlines() if "log in with the provided account" in ln]
    assert len(lines()) == 1 and "the pod left over IPv6" not in lines()[0]
    s.apply({"kind": "deadend.lift", "id": "DE-1", "lifted_by": "the pod left over IPv6, outside the VPN"})
    assert len(lines()) == 1 and "the pod left over IPv6" in lines()[0]          # one line, the lifted one
    refused(s, {"kind": "deadend.lift", "id": "DE-9", "lifted_by": "x"}, match="no dead end")
    spawn(s, "10.0.0.5", worker_id="worker:w1")
    refused(s, deadend("10.0.0.5", confirms="DE-1", actor="worker:w1"), match="lifted by the operator")
    assert s.verify()
    s.rebuild()
    assert s.state["dead_ends"][0]["status"] == "lifted" and s.verify()


def test_surface_objective_names_the_giver_of_its_reason():
    """An audit surface's objective says who gave its reason: the census (recorded as the coordinator), the planner or
    the operator."""
    why, givers = "the parser trusts its length field", ("coordinator", "planner", "operator", None)
    said = {by: TR.objective("http-request-parsing", TR.track_key("repo", "http-request-parsing"), why=why, by=by)[0]
            for by in givers}
    assert all(obj.endswith(why) for obj in said.values()) and len(set(said.values())) == len(givers)
    assert "census" in said["coordinator"] and "planner" in said["planner"] and "operator" in said["operator"]
