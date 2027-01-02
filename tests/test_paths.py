"""Which ends a run reached, by which steps, and what is told of the rest (`state/paths.py`)."""
import pytest
from fixtures import ways
from fixtures.ledger_seed import attempt, came_of, mk, seed, spawn

from magi.state import footholds as FH
from magi.state import paths as P

LEAD = {"kind": "lead.add", "claim": "the upload runs code", "saw": "a page that ran"}
HOST, W1 = "10.0.0.5", "worker:w1"
SHOP, TENANT, REPO = "shop.example", "tenant.example", "git.example/shop-app"


def _run(tmp_path, *rows: str):
    s = mk(tmp_path)
    for value in rows:
        s.apply({"kind": "scope.add", "section": "in", "entry_kind": "repo" if "/" in value else "host", "value": value, "source": "operator"})
    seed(s, *rows)
    spawn(s, rows[0], worker_id=W1)
    return s


def _goal(s, text: str) -> str:
    s.apply({"kind": "goal.set", "goal_kind": "result", "text": text}, actor="operator")
    return s.state["goals"][-1]["id"]


def _met(s, gid: str, *results: tuple[str, str], note: str = "read") -> None:
    s.apply({"kind": "goal.met", "id": gid, "note": note, **({"results": [{"row": r, "facet": f} for r, f in results]} if results else {})},
            actor="operator")


def _paths(s) -> P.Paths:
    assert s.verify()
    with s.borrowed() as (st, mp):
        return P.paths(st, mp)


def _told(p: P.Paths) -> list[tuple]:
    """Each step shown, by what it starts at, and who says so."""
    return [(x.step.start and FH.gain_text(x.step.start), x.step.by, FH.gain_text(x.step.at)) for x in p.steps]


def _ends(p: P.Paths) -> list[tuple]:
    return [(e.kind, e.id, [(r.at and FH.gain_text(r.at), r.result, r.worked_out) for r in e.reached]) for e in p.ends]


def test_a_coverage_run_ends_at_its_proven_grave_effects_and_counts_what_is_not_proven_or_not_reviewed(tmp_path):
    s = _run(tmp_path, SHOP, TENANT)
    read = ways.finding(s, "customer-table", on=SHOP)
    hashed = ways.secret(s, "evidence/customer-table.txt", "keller", SHOP)
    plain = ways.secret(s, "loot/keller.txt", "keller", SHOP, derived_from=hashed["credential"])
    s.apply(came_of(plain["credential"], SHOP, answer="admin", accounts=["keller"], service="443/tcp", place="service"))
    shop = ways.at(SHOP, "administers", "443/tcp", "keller")
    export = ways.finding(s, "export", on=SHOP, severity="critical")
    ways.link(s, "the export has no second check", {"finding": export}, shop, finding=export)
    ways.finding(s, "old-library", on=SHOP, grade="reached")
    ways.finding(s, "upload", on=SHOP, verdict=None)
    ways.finding(s, "banner", on=SHOP, severity="low")
    ways.finding(s, "a-mistake", on=SHOP, verdict="reject")
    p = _paths(s)
    assert _ends(p) == [("effect", export, [(f"finding {export}", export, False)]), ("effect", read, [(f"finding {read}", read, False)])]
    place = f"{SHOP} 443/tcp (administers)"
    assert _told(p) == [(None, "", f"finding {read}"), (f"finding {read}", "record", "credential evidence/customer-table.txt"),
                        ("credential evidence/customer-table.txt", "record", "credential loot/keller.txt"),
                        ("credential loot/keller.txt", "record", place), (place, "link", f"finding {export}")]
    assert (p.awaiting, p.undemonstrated, p.open_goals, p.others, p.more_ends) == (1, 1, 0, (), 0)
    assert [x.accounts for x in p.steps if x.step.at[:1] == (SHOP,)] == [("keller",)] and not any(x.claimed for x in p.steps)


def test_goals_come_first_and_each_is_joined_to_the_step_its_result_shows(tmp_path):
    """One by the finding that documents the result, one by a flag that no finding names, one by the operator's word; one is open."""
    s = _run(tmp_path, HOST, SHOP)
    by_finding, by_flag, by_word, _open = (_goal(s, t) for t in ("run commands", "read the flag", "see the plan", "never reached"))
    by_draft = _goal(s, "read the customers")
    shell = ways.finding(s, "upload", verdict=None, on=HOST)
    ways.link(s, "a default login", ways.at(HOST, "administers", "8080/tcp", "admin"), "outside")       # no shell, so no flag was read by it
    ways.link(s, "an upload that runs", ways.at(HOST, "runs", account="svc"), "outside", finding=shell)
    lead, flag = (s.apply(LEAD | {"scope_item": HOST, "claim": c}, actor="operator").split()[1] for c in ("the upload runs code", "the flag is readable"))
    attempt(s, HOST, lead, "achieved", finding=shell)
    attempt(s, HOST, flag, "achieved", goal=by_flag, not_a_finding="a flag read, the lab's milestone")
    ways.link(s, "sudo", ways.at(HOST, "administers", account="root"), ways.at(HOST, "runs"))
    other = ways.finding(s, "traversal", on=SHOP)
    draft = ways.finding(s, "customers", on=SHOP, verdict=None)
    third = s.apply(LEAD | {"scope_item": SHOP, "claim": "the customers can be read"}, actor="operator").split()[1]
    attempt(s, SHOP, third, "achieved", actor=None, finding=draft)
    _met(s, by_draft, (SHOP, third))
    _met(s, by_finding, (HOST, lead))
    _met(s, by_flag, (HOST, flag))
    _met(s, by_word, note="handed over by the client")
    p = _paths(s)
    runs = f"{HOST} (runs commands)"
    assert [(e[0], e[1]) for e in _ends(p)] == [("goal", by_word), ("goal", by_flag), ("goal", by_finding), ("goal", by_draft), ("effect", other)]
    assert _ends(p)[0][2] == [] and p.ends[0].note == "handed over by the client"
    assert _ends(p)[1][2][0][0] == runs and _ends(p)[1][2][0][2] and _ends(p)[2][2] == [(runs, shell, False)]   # root came after the flag
    assert p.open_goals == 1 and {x.step.at: x.claimed for x in p.steps}[FH.Foothold(HOST, "", "runs")]         # its finding awaits the review
    assert {x.step.at: x.claimed for x in p.steps}[FH.Effect(draft)]
    s.apply({"kind": "finding.review", "id": shell, "verdict": "accept"})
    assert not {x.step.at: x.claimed for x in _paths(s).steps}[FH.Foothold(HOST, "", "runs")]
    # the finding is proven and grave now: the goals met at its step are the ends, and name it where they were met there
    deeper = ways.finding(s, "sudo", on=HOST, severity="critical")
    ways.link(s, "a job that root runs", ways.at(HOST, "administers", account="root"), ways.at(HOST, "runs"), finding=deeper)
    _met(s, by_both := _goal(s, "read both of them"), (SHOP, third), (HOST, lead))
    assert [(e.kind, e.id, [r.grave for r in e.reached]) for e in _paths(s).ends] == [
        ("goal", by_both, ["", shell]), ("goal", by_word, []), ("goal", by_flag, [shell]), ("goal", by_finding, [shell]), ("goal", by_draft, [""]),
        ("effect", deeper, [deeper]), ("effect", other, [other])]


def test_a_step_that_several_findings_show_is_one_end_and_a_rejected_one_takes_its_step_with_it(tmp_path):
    s = _run(tmp_path, HOST)
    first, second = ways.finding(s, "debug-port", on=HOST), ways.finding(s, "broker", on=HOST, severity="critical")
    for via, fid in (("the debug port", first), ("the broker", second)):
        ways.link(s, via, ways.at(HOST, "administers", account="root"), "outside", finding=fid)
    p = _paths(s)
    assert _ends(p) == [("effect", second, [(f"{HOST} (administers)", second, False)])]
    assert [(x.finding, [o.link for o in x.others]) for x in p.steps] == [(first, [2])]
    s.apply({"kind": "finding.review", "id": second, "verdict": "reject"})
    s.apply({"kind": "finding.review", "id": first, "verdict": "reject"})
    assert _paths(s).ends == _paths(s).steps == ()


def test_a_way_that_closes_on_itself_ends_there(tmp_path):
    s = _run(tmp_path, HOST, SHOP)
    a, b = ways.at(HOST, "runs", account="svc"), ways.at(SHOP, "runs", account="web")
    ways.link(s, "a key", b, None)
    ways.link(s, "a second key", a, b)
    ways.link(s, "back again", b, a)
    assert sorted(_told(_paths(s)), key=str) in (
        [(f"{HOST} (runs commands)", "link", f"{SHOP} (runs commands)"), (None, "", f"{HOST} (runs commands)")],
        [(f"{SHOP} (runs commands)", "link", f"{HOST} (runs commands)"), (None, "", f"{SHOP} (runs commands)")])


def test_a_way_that_closes_through_a_stronger_access_at_the_same_place_ends_there(tmp_path):
    """The password of root was read as the service's user, whose access was recorded after root's: root's stands for it."""
    s = _run(tmp_path, HOST)
    root = ways.secret(s, "loot/root.txt", "root", HOST)
    s.apply(came_of(root["credential"], HOST, answer="admin", accounts=["root"]))
    ways.link(s, "read in a file of the service", root, ways.at(HOST, "runs"))
    assert _told(_paths(s)) == [(None, "", "credential loot/root.txt"), ("credential loot/root.txt", "record", f"{HOST} (administers)")]


def test_a_secret_from_a_repository_leads_to_a_tenant_and_its_start_is_unknown(tmp_path):
    s = _run(tmp_path, REPO, TENANT)
    token = ways.secret(s, "loot/build-token.txt", "ci", REPO)
    ways.link(s, "the token of the build file", ways.at(TENANT, "reads"), token)
    p = _paths(s)
    assert _told(p) == [(None, "", "credential loot/build-token.txt"), ("credential loot/build-token.txt", "link", f"{TENANT} (reads data)")]
    assert p.ends == () and p.steps[-1].claimed


@pytest.mark.parametrize("met", [False, True])
def test_a_large_run_shows_the_ways_to_its_ends_and_tells_the_other_accesses_apart(tmp_path, met):
    hosts = [f"10.0.1.{n + 1}" for n in range(40)]
    s = _run(tmp_path, *hosts)
    goal = _goal(s, "run commands on the last host")
    for n, host in enumerate(hosts):
        ways.link(s, f"step {n}", ways.at(host, "runs", account="svc"), ways.at(hosts[n - 1], "runs") if 0 < n < 30 else "outside")
    if met:
        lead = s.apply(LEAD | {"scope_item": hosts[29]}, actor="operator").split()[1]
        attempt(s, hosts[29], lead, "achieved", actor=None, goal=goal, not_a_finding="the marker is there")
        _met(s, goal, (hosts[29], lead))
    p = _paths(s)
    on = [x.step.at[0] for x in p.steps]
    assert len(on) == len({*on}) == P.STEPS_MAX and {*on} | {x.at[0] for x in (*p.others, *p.folded)} == {*hosts}
    if met:             # the one way is longer than the page: its middle is folded, and the accesses beside it are told apart
        assert on == hosts[:12] + hosts[18:30] and [x.at[0] for x in p.folded] == hosts[12:18] and [x.skipped for x in p.steps if x.skipped] == [6]
        assert [x.at[0] for x in p.others] == hosts[:29:-1] and p.ends[0].reached[0].at == p.steps[-1].step.at
    else:               # no end yet: the newest accesses, each with its whole way
        assert on[:10] == hosts[:29:-1] and not p.folded and p.open_goals == 1


def test_a_hundred_findings_on_a_hundred_hosts_show_twelve_ends(tmp_path):
    hosts = [f"10.0.1.{n + 1}" for n in range(100)]
    s = _run(tmp_path, *hosts)
    found = [ways.finding(s, f"flaw{n}", on=h, severity="critical" if n % 10 == 0 else "high") for n, h in enumerate(hosts)]
    p = _paths(s)
    assert [e.id for e in p.ends] == [*found[90::-10], found[99], found[98]] and p.more_ends == 88 and len(p.steps) == 12


def test_a_lost_access_keeps_its_step_and_says_why(tmp_path):
    s = _run(tmp_path, HOST)
    ref = ways.secret(s, "loot/ana.txt", "ana", HOST)
    s.apply(came_of(ref["credential"], HOST, accounts=["ana"]))
    s.apply({"kind": "account.set", "cred": ref["credential"], "status": "denied"}, actor="operator")
    [_, step] = _paths(s).steps
    assert (step.accounts, step.claimed, step.lost) == (("ana",), False, "credential loot/ana.txt is denied")
