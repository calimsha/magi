"""The client's targets resources: the list of targets with their rows, its filters and counts, one target's pane, and
the commands run from it through the registry."""
from pathlib import Path

from fixtures.coordinator import admitted
from fixtures.heartbeat import live_heartbeat, worker_status
from fixtures.ledger_seed import (
    REPO,
    attempt,
    cut,
    on_one_host,
    provided,
    ret,
    row_of,
    seed,
    session_opened,
    spawn,
)
from fixtures.web import (
    ENG,
    actions,
    archived,
    command,
    empty_client,
    live_handler,
    seeded_client,
    target_pane,
)
from typer.testing import CliRunner

from magi.cli.main import app as cli
from magi.config.paths import content_dir
from magi.coordinator import gate_kinds as GK
from magi.pods import provisioning as PV
from magi.skills.service import Open, SkillsService
from magi.state import EventStore
from magi.web.viewmodels import STALE


def _lines(c, base: str = ENG, **q) -> list[dict]:
    return [x for g in c.get(f"{base}/targets", params=q).json()["groups"] for x in g["rows"]]


def _ids(rows: list[dict]) -> list[str]:
    return [r["id"] for r in rows]


def test_a_held_target_is_found_by_its_state_and_counted(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    _two_targets(d)
    assert command(c, "hold", target="10.0.0.5").json()["ok"] is True
    [held] = _lines(c, state="held")
    assert (held["id"], held["status"]) == ("10.0.0.5", "held") and c.get(f"{ENG}/targets").json()["held"] == 1


def test_a_target_the_stuck_rule_marked_is_found_as_stuck_and_its_pane_says_why(tmp_path):
    """The mark leaves the row's state as it is, and goes when the row ends."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    _two_targets(d)
    assert c.get(f"{ENG}/targets").json()["states"] == ["idle", "untouched"] and _lines(c, state="stuck") == []
    with EventStore(d) as s:
        s.apply({"kind": "target.memory", "scope_item": "app.box1.htb", "stuck": "two sessions gained nothing"}, actor="coordinator")
    [found] = _lines(c, state="stuck")
    assert (found["id"], found["status"], found["marked"]) == ("app.box1.htb", "untouched", True)
    assert "stuck" in c.get(f"{ENG}/targets").json()["states"]
    assert target_pane(c, "app.box1.htb")["marked"] == "two sessions gained nothing"
    assert command(c, "defer", target="app.box1.htb").json()["ok"] is True
    assert _lines(c, state="stuck") == [] and target_pane(c, "app.box1.htb")["marked"] is None


def test_a_target_that_owes_a_facet_is_found_by_it_whatever_its_state(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    _two_targets(d)
    with EventStore(d) as s:
        s.apply({"kind": "facet.open", "scope_item": "app.box1.htb", "declared": "ad-methodology/path",
                 "subject": {"per": "identity", "key": "svc", "label": "svc"}, "closes": {"record": "chain-link"},
                 "title": "the way to svc", "phase": "recon", "do": "find the path", "skill": "ad-methodology", "digest": "d" * 8})
    owes = {x["id"]: x["owes"] for x in _lines(c)}
    assert owes["app.box1.htb"] == 1 and _ids(_lines(c, state="owes")) == [si for si, n in owes.items() if n]


def test_the_list_opens_with_ten_targets_of_those_the_filter_matches_while_the_counts_cover_them_all(tmp_path):
    """A further page under a filter is a page of what matches."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as s:
        seed(s, *(f"10.0.2.{n}" for n in range(1, 61)))
    first = c.get(f"{ENG}/targets").json()
    assert (first["targets"], first["total"], first["of"]) == (61, 61, 61)
    assert [(g["key"], g["total"], g["left"], len(g["rows"])) for g in first["groups"]] == [("targets", 61, 51, 10)]
    assert _ids(_lines(c, group="targets", page=2)) == [f"10.0.2.{n}" for n in range(10, 60)]
    assert _ids(_lines(c, group="targets", page=3)) == ["10.0.2.60"]
    found = c.get(f"{ENG}/targets", params={"q": "10.0.2.5", "group": "targets", "page": "2"}).json()
    assert (found["total"], found["of"], _ids(found["groups"][0]["rows"])) == (11, 61, ["10.0.2.59"])
    assert len(_lines(c, q="10.0.2.0/28")) == 10 and c.get(f"{ENG}/targets", params={"q": "10.0.2.0/28"}).json()["total"] == 15


def test_a_targets_rows_follow_it_in_the_list_and_one_that_matches_alone_brings_its_target(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as s:
        parser, session = cut(s, "xml-parser", "auth-session")
    page = c.get(f"{ENG}/targets").json()
    assert _ids(page["groups"][0]["rows"]) == ["10.0.0.5", REPO, parser, session] and (page["targets"], page["under"]) == (2, 2)
    assert [(x["name"], x["parent"]) for x in _lines(c, q="xml-pars")] == [(REPO, None), ("xml-parser", REPO)]


def test_the_run_metrics_are_stated_in_counts_beside_the_sessions_and_the_row_commands_carry_their_availability(tmp_path):
    c, _root, _d = seeded_client(tmp_path, browser=True)
    out = c.get(f"{ENG}/targets").json()
    m = c.get(f"{ENG}/frags/sessions").json()["metrics"]
    assert m["spawns_total"] == 1 and m["resumes_total"] == 0 and m["handbacks"] == 0
    assert m["fallbacks"] == 0 and m["escalations"] == 0 and m["sessions_retired"] == 0
    assert {"tokens_fresh", "tokens_cache_read", "tokens_cache_write", "tokens_out", "tokens_thought"} <= set(m)
    assert out["a"]["steer"]["available"] and "*" in out["a"]["steer"]["choices"]["target"]
    a = c.get(f"{ENG}/targets/10.0.0.5").json()["a"]
    assert a["hold"]["available"] and "10.0.0.5" in a["hold"]["choices"]["target"]
    assert a["reopen"]["available"] is False and a["reopen"]["reason"]


def test_a_row_that_waits_for_a_test_account_says_so_with_since_when_and_who_holds_it_and_is_not_on_the_operator(tmp_path):
    """Unlike a row that waits on the operator, it has no gate and no hold."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    s = EventStore(d)
    waits, holds = on_one_host(s, "10.0.0.6")
    provided(s, "alice", on="10.0.0.6", sharing="exclusive")
    spawn(s, holds)
    s.apply({"kind": "account.lease", "cred": "evidence/provided/alice.password", "scope_item": holds})
    ret(s, holds, ending="parked")                            # its lease outlives its session, parked on a gate
    spawn(s, waits)
    ret(s, waits, summary="the cart needs a login", waiting_for="account")
    since = next(h for h in s.state["handlers"] if h["scope_item"] == waits)["last_handback_ts"]
    s.close()
    out = c.get(f"{ENG}/targets").json()
    row = next(r for r in _lines(c) if r["id"] == waits)
    assert (row["status"], row["gate"]) == ("account", None)
    assert "account" in out["states"]
    card = c.get(f"{ENG}/targets/{waits}").json()["card"]
    assert card["status"] == "account" and card["gates"] == []
    sentence = card["sentence"]
    assert all(t in sentence for t in (waits, since, "evidence/provided/alice.password", holds))      # since when, the account, who holds it


# ---------------------------------------------------------------- the Targets tab's behaviours, through the API

def _two_targets(d: Path) -> None:
    s = EventStore(d)
    seed(s, "app.box1.htb")
    s.close()


def _offered(a: dict, slug: str, value: str, arg: str = "target") -> bool:
    c = a.get(slug)
    return bool(c and c["available"] and value in c["choices"].get(arg, []))


def test_every_target_is_listed_with_its_gate_and_has_a_detail_and_an_unknown_one_is_not_found(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    _two_targets(d)
    rows = _lines(c)
    assert _ids(rows) == ["10.0.0.5", "app.box1.htb"]
    assert rows[0]["gate"]["kind"] == "state-change" and rows[1]["gate"] is None
    assert c.get(f"{ENG}/targets/app.box1.htb").json()["x"]["si"] == "app.box1.htb"


def test_the_filter_matches_any_case_and_sorts_by_tries_and_a_state_nothing_is_in_shows_nothing(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    _two_targets(d)
    with EventStore(d) as s:
        attempt(s, "app.box1.htb", "ssh", "failed", actor=None)

    def shown(**params) -> list[str]:
        return _ids(_lines(c, **params))

    assert shown(q="APP") == ["app.box1.htb"] and shown(q=" 10.0.0 ") == ["10.0.0.5"]
    assert shown(sort="attempts") == ["app.box1.htb", "10.0.0.5"] and shown(sort="target") == ["10.0.0.5", "app.box1.htb"]
    assert shown(state="covered") == []
    out = c.get(f"{ENG}/targets", params={"q": "app"}).json()
    assert (out["total"], out["of"], out["targets"]) == (1, 2, 2)                       # the counts are of every target, not the filter


def test_a_working_session_without_a_live_coordinator_is_stale_and_a_live_one_is_not(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)               # heartbeat: paused; session sess-1: working
    [row] = _lines(c)
    x = c.get(f"{ENG}/targets/10.0.0.5").json()["x"]
    assert row["stale"] and x["session_stale"] and STALE in x["session_label"] and x["session_label"].startswith("working")
    live_handler(d, **worker_status())
    [row] = _lines(c)
    x = c.get(f"{ENG}/targets/10.0.0.5").json()["x"]
    assert not row["stale"] and not x["session_stale"] and x["session_label"] == "working"


def test_the_detail_and_the_palette_offer_the_same_worker_commands(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    live_handler(d, **worker_status())
    detail = c.get(f"{ENG}/targets/10.0.0.5").json()
    acts = actions(c)
    for slug, value in (("steer", "10.0.0.5"), ("handback", "10.0.0.5"),
                        ("budget", "handler:10.0.0.5"), ("retire", "10.0.0.5"), ("cancel", "handler:10.0.0.5"),
                        ("hold", "10.0.0.5")):
        assert _offered(detail["a"], slug, value) and _offered(acts, slug, value), slug
        assert detail["a"][slug]["choices"] == acts[slug]["choices"] and detail["a"][slug]["confirm"] == acts[slug]["confirm"]
    assert acts["cancel"]["confirm"] == "confirm"                                   # cancel asks first
    key = detail["x"]["workers"][0]["key"]
    assert key == "handler:10.0.0.5" and _lines(c)[0]["live"] == 1


def _candidates(c, slug: str, base: str = ENG, **given: str) -> dict[str, list[dict]]:
    return c.get(f"{base}/actions/{slug}", params=given).json()


def test_a_form_reads_the_facets_of_the_target_asked_and_of_none_other_and_an_archive_gives_none(tmp_path):
    c, root, d = seeded_client(tmp_path, browser=True)
    _two_targets(d)
    with EventStore(d) as s:
        for si, claim in (("10.0.0.5", "the backup job runs a script anyone may write"), ("app.box1.htb", "the login takes any case")):
            s.apply({"kind": "lead.add", "scope_item": si, "claim": claim, "saw": "read in the source"}, actor="operator")
    ids = {si: [f["value"] for f in _candidates(c, "facet-rule-out", target=si)["id"]] for si in ("10.0.0.5", "app.box1.htb")}
    assert ids == {"10.0.0.5": ["F-001"], "app.box1.htb": ["F-002"]} and _candidates(c, "facet-rule-out")["id"] == []
    [lead] = _candidates(c, "facet-reopen", target="10.0.0.5")["id"]
    assert lead["label"] == "The backup job runs a script anyone may write" and lead["why"] == "it is open"
    a = c.get(f"{ENG}/targets/10.0.0.5").json()["a"]
    assert {slug: a[slug]["choices"].get("id", []) for slug in a if "facet" in a[slug]["on"]} == {
        "facet-accept": [], "facet-refuse": [], "facet-rule-out": ["F-001"], "facet-reopen": []}
    arc = archived(root, d)
    assert _candidates(c, "facet-rule-out", f"/api/e/labs/{arc.name}", target="10.0.0.5") == {}


def test_a_form_offers_the_pages_of_the_skill_picked_first_then_every_other_skill_and_its_pages(tmp_path):
    """A page the form offers and the skills do not open would be refused at the button, or dropped from the stage."""
    c, _root, _d = seeded_client(tmp_path, browser=True)
    skill, corpus = "code-audit-methodology", SkillsService(content_dir() / "skills")
    offered = [x["value"] for x in _candidates(c, "stage", target="10.0.0.5", skill=skill)["refs"]]
    ordered = sorted(corpus.index(), key=lambda m: m.name != skill)
    assert corpus.select(skill, offered) == [
        o for m in ordered for o in (Open(m.name), *(Open(m.name, r) for r in m.references))]
    assert _candidates(c, "stage", target="10.0.0.5")["refs"] == []


def test_one_steer_reaches_every_handler_and_the_list_counts_the_live_ones(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    out = c.get(f"{ENG}/targets").json()
    assert out["live_handlers"] == 0 and _offered(out["a"], "steer", "*")
    live_handler(d, **worker_status())
    assert c.get(f"{ENG}/targets").json()["live_handlers"] == 1
    r = command(c, "steer", target="*", text="wrap up and report")
    assert r.status_code == 200 and r.json()["ok"] is True
    assert [(e["scope_item"], e["text"]) for e in EventStore(d).state["steers"]] == [("*", "wrap up and report")]


def test_defer_and_reopen_move_the_row(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    assert command(c, "defer", target="10.0.0.5").status_code == 200
    assert row_of(d)["state"] == "deferred"
    assert command(c, "reopen", target="10.0.0.5").status_code == 200
    assert row_of(d)["state"] == "untouched"
    assert command(c, "maybe", target="x").status_code == 404


def test_steers_from_the_api_and_the_cli_are_typed_and_the_detail_lists_them_with_delivery(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    assert command(c, "steer", target="*", text="keep the noise down").status_code == 200
    res = CliRunner().invoke(cli, ["steer", "10.0.0.5", "read the source first", "-d", str(d)])
    assert res.exit_code == 0, res.output
    st = EventStore(d)
    assert [(x["n"], x["scope_item"], x["text"], x["actor"]) for x in st.state["steers"]] == [
        (1, "*", "keep the noise down", "operator"), (2, "10.0.0.5", "read the source first", "operator")]
    st.apply({"kind": "session.read", "scope_item": "10.0.0.5", "worker_id": "w1", "upto": st.state["steers"][0]["at"]})
    st.close()
    lines = c.get(f"{ENG}/targets/10.0.0.5").json()["x"]["steers"]
    assert any("keep the noise down" in ln and "delivered" in ln for ln in lines)
    assert any("read the source first" in ln and "waiting" in ln for ln in lines)
    feed = "\n".join(e["text"] for e in c.get(f"{ENG}/tabs/console").json()["lines"])
    assert feed.count("keep the noise down") == 1 and feed.count("read the source first") == 1     # every steer is one timeline line
    r = command(c, "steer", target="10.0.0.5", text="")
    assert r.status_code >= 400 and len(EventStore(d).state["steers"]) == 2             # an empty steer is refused


# ---------------------------------------------------------------- what a target's pane says of it now


def test_a_repository_held_on_its_toolchain_gate_shows_the_hold_in_its_pane_and_on_its_line(tmp_path):
    """The coordinator opens that gate on `coordinator` and names the repository in its `for` fact."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    repo = "git.example/acme/shop"
    with EventStore(d) as s:
        seed(s, repo)
        s.apply(GK.toolchain_gate(repo, PV.manifest()["toolchain-dotnet"]), actor="coordinator")
    card = target_pane(c, repo)
    assert card["status"] == "waiting" and [g["facts"]["tool"] for g in card["gates"]] == ["toolchain-dotnet"]
    row = {r["id"]: r for r in _lines(c)}[repo]
    assert row["status"] == "waiting" and row["gate"] == {"kind": "operator", "ask": "tool"}


def test_a_repository_with_surfaces_is_a_line_followed_by_a_line_per_surface(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as s:
        parser, session = cut(s, "xml-parser", "auth-session")
    assert _ids(_lines(c)) == ["10.0.0.5", REPO, parser, session]                   # a repository's surfaces follow it
    repo, surface = target_pane(c, REPO), target_pane(c, parser)
    assert (repo["track"], surface["track"], surface["parent"]) == (None, "xml-parser", REPO)
    assert _offered(actions(c), "hold", REPO)                                       # its commands fan out to its surfaces
    live_handler(d, parser, **worker_status())
    assert [target_pane(c, k)["status"] for k in (REPO, parser, session)] == ["working", "working", "untouched"]
    assert [w["key"] for w in target_pane(c, parser)["workers"]] == [f"handler:{parser}"]


def test_a_row_whose_worker_is_a_scout_takes_its_budget_and_cancel_and_no_session_command(tmp_path):
    """A scout is no handler session, whose events the session commands are (`live_commands.WorkerCommand.asks`)."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    live_heartbeat(d, "running", workers=["scout:10.0.0.5"], worker_status={"scout:10.0.0.5": worker_status()})
    assert [w["key"] for w in target_pane(c, "10.0.0.5")["workers"]] == ["scout:10.0.0.5"]
    acts = actions(c)
    assert _offered(acts, "budget", "scout:10.0.0.5") and _offered(acts, "cancel", "scout:10.0.0.5")
    assert not any(_offered(acts, s, "scout:10.0.0.5") for s in ("steer!", "handback", "retire"))
    assert not any(_offered(acts, s, "10.0.0.5") for s in ("handback", "retire"))


def test_a_row_with_several_non_handler_workers_lists_each_and_the_handler_with_them(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    keys = ["scout:10.0.0.5", "screen:10.0.0.5"]
    live_heartbeat(d, "running", workers=keys, worker_status={k: worker_status() for k in keys})
    assert [w["key"] for w in target_pane(c, "10.0.0.5")["workers"]] == keys
    assert all(_offered(actions(c), "cancel", k) for k in keys)                     # each worker is reached, none dropped
    both = ["handler:10.0.0.5", *keys]
    live_heartbeat(d, "running", running=("10.0.0.5",), workers=both, worker_status={k: worker_status() for k in both})
    pane = target_pane(c, "10.0.0.5")
    assert {w["key"] for w in pane["workers"]} == set(both)
    assert {w["key"] for w in c.get(f"{ENG}/tabs/console").json()["workers"]} == set(both)


def test_a_gate_is_decided_by_its_exact_step_and_never_another_of_its_target(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    step = "which test account may I log in with?"
    s = EventStore(d)
    seed(s, "10.0.0.6")
    s.apply({"kind": "gate.open", "scope_item": "10.0.0.6", "gate_kind": "state-change", "next_step": "write marker"})
    s.apply({"kind": "gate.open", "scope_item": "10.0.0.6", "gate_kind": "operator", "next_step": step})
    s.close()
    card = target_pane(c, "10.0.0.6")
    assert card["status"] == "waiting" and len(card["gates"]) == 2
    r = c.post(f"{ENG}/commands/approve", json={"target": "10.0.0.6"})
    assert r.status_code == 409 and {g["status"] for g in EventStore(d).state["gates"]["open"]} == {"pending"}
    r = c.post(f"{ENG}/commands/approve", json={"target": "10.0.0.6", "step": step, "note": "use the jdoe account"})
    assert r.json()["ok"] is True
    admitted(d)                                         # the next run's admit step writes it
    open_ = {(g["handler"], g["next_step"]): (g["status"], g.get("note")) for g in EventStore(d).state["gates"]["open"]}
    assert open_ == {("10.0.0.5", "write marker"): ("pending", None), ("10.0.0.6", "write marker"): ("pending", None),
                     ("10.0.0.6", step): ("approved", "use the jdoe account")}
    r = c.post(f"{ENG}/commands/deny", json={"target": "10.0.0.5", "step": "write marker", "note": "too noisy"})
    assert r.json()["ok"] is True
    admitted(d)
    assert EventStore(d).state["gates"]["open"][0]["status"] == "denied"
    left = {g["next_step"]: g["status"] for g in EventStore(d).state["gates"]["open"] if g["handler"] == "10.0.0.6"}
    assert left == {"write marker": "pending", step: "approved"}                    # the other gate of its target is kept


def test_a_started_row_with_no_worker_says_whether_its_start_waits_or_its_session_was_lost(tmp_path):
    """A start recorded while the runner is down waits for it; a recorded session with no worker is given back."""
    c, _root, d = seeded_client(tmp_path, browser=True)

    def said() -> str:
        return target_pane(c, "10.0.0.7")["sentence"]
    with EventStore(d) as s:
        seed(s, "10.0.0.7")
        s.apply({"kind": "handler.spawn", "scope_item": "10.0.0.7", "objective": "o", "stop_condition": "s",
                 "worker_id": "worker:w7"})
        live_heartbeat(d, "running")
        assert "once the runner answers" in said()
        session_opened(s, "10.0.0.7", "worker:w7")
        assert "gives it back" in said()


def test_a_target_that_has_no_row_yet_leaves_the_list_empty(tmp_path):
    c, _d, base = empty_client(tmp_path)
    assert _lines(c, base) == [] and c.get(f"{base}/targets").json()["of"] == 0


def test_the_run_view_and_the_header_show_the_goals_and_the_live_runs_phase_else_the_ledgers(tmp_path):
    """The ledger's phase is `goals.phase`; a withdrawn goal is still listed, to be reopened."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    s = EventStore(d)
    for text in ("the admin panel is reached as an administrator", "the database is read through the panel"):
        s.apply({"kind": "goal.set", "goal_kind": "result", "text": text}, actor="operator")
    s.apply({"kind": "goal.set", "id": "G-2", "status": "withdrawn", "reason": "out of the brief"}, actor="operator")
    s.apply({"kind": "goal.met", "id": "G-1", "note": "logged in as admin"}, actor="operator")
    model = c.get(f"{ENG}/tabs/console").json()
    assert [(g["id"], g["standing"], g.get("met", {}).get("note"), g.get("met", {}).get("results")) for g in model["goals"]] == [
        ("G-1", "met", "logged in as admin", []), ("G-2", "withdrawn", None, None)]
    assert (model["phase"], model["phase_why"]) == ("settling", None)
    assert c.get(ENG).json()["status"]["phase"] == "settling"
    live_heartbeat(d, "running", phase="closing", phase_why="goals met")
    model = c.get(f"{ENG}/tabs/console").json()
    assert (model["phase"], model["phase_why"]) == ("closing", "goals met")
    assert c.get(ENG).json()["status"]["phase"] == "closing"
    live_heartbeat(d, "stopped", phase="closing", phase_why="goals met")              # no run live: the ledger's
    assert c.get(f"{ENG}/tabs/console").json()["phase"] == "settling" and c.get(ENG).json()["status"]["phase"] == "settling"
