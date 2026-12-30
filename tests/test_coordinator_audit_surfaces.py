"""A repository audit ordered before its live target: the source is audited first and nothing touches the target."""

import pytest
from fixtures.coordinator import (
    CFG,
    FakeRuntime,
    handback,
    handler_script,
    run_coordinator,
    run_to_end,
    scout_script,
)
from fixtures.engyaml import amend_engagement, new_engagement

from magi.state import EventStore
from magi.state import tracks as TR
from magi.state.views.spawn import spawn_brief

REPO, INSTANCE = "git.example/acme/app", "http://127.0.0.1:8080"


POD_REPO, LIVE = "/workspace/app", "https://app.example/demo/"


def test_a_client_audits_the_source_it_handed_over_before_anything_touches_the_live_target_ordered_after_it(tmp_path):
    """A URL ordered `after` the repo gets no handler until every repo row is closed."""
    scope = {"in": [{"kind": "repo", "value": POD_REPO}, {"kind": "url", "value": LIVE, "after": [POD_REPO]}]}
    d = amend_engagement(new_engagement(tmp_path / "e", "e", "client", mode="auto", cfg=CFG), scope=scope,
                         checklists=[])

    def scout(call):
        comp = {"kind": "map.upsert_component", "component": "src", "scope_item": POD_REPO, "language": "asp"}
        return handback("inventoried", emit=[comp] if call["scope_item"] == POD_REPO else [])

    rt = FakeRuntime(scout_script(scout)[0])
    assert run_to_end(d, rt) == "done"
    calls = [(x["role"], x["scope_item"], x["objective"]) for x in rt.calls if x["role"] in ("scout", "handler")]
    live = next(i for i, (_, si, _) in enumerate(calls) if si == LIVE)
    assert calls[0][:2] == ("scout", POD_REPO) and calls[0][2].startswith("Inventory")
    assert any(role == "handler" and TR.host_of(si) == POD_REPO for role, si, _ in calls[:live])
    assert calls[live][0] == "handler" and all(TR.host_of(si) == LIVE for _, si, _ in calls[live:])   # none on the repo
    assert EventStore(d).verify()


def test_an_audit_whose_next_stage_needs_the_held_live_target_is_done_and_not_run_again(tmp_path):
    """The repo row closes after one session, and the live target's first handler session is given the stage."""
    probe = "send the order with no token"
    scope = {"in": [{"kind": "repo", "value": POD_REPO},
                    {"kind": "url", "value": LIVE, "after": [POD_REPO], "code": POD_REPO}]}
    d = amend_engagement(new_engagement(tmp_path / "e", "e", "client", mode="auto", cfg=CFG), scope=scope,
                         checklists=[])

    worked: list[tuple[str, bool]] = []            # each handler session's row, and whether its brief lists the stage

    def work(call):
        si = call["scope_item"]
        with EventStore(d, readonly=True) as s:
            worked.append((si, probe in spawn_brief(*s.snapshot(), si)))
        if si == POD_REPO:
            return handback("audited", coverage_verdict="clean", next_objective=probe, next_stop_condition="answered",
                            next_live=True)
        return handback("tested", coverage_verdict="clean")

    assert run_to_end(d, FakeRuntime(handler_script(work)[0])) == "done"
    assert [si for si, _ in worked].count(POD_REPO) == 1
    assert next(told for si, told in worked if TR.host_of(si) == LIVE)
    assert EventStore(d).verify()


@pytest.mark.parametrize(("type_", "kind", "live"), [("client", "url", "https://app.example/"),
                                                     ("codeaudit", "local_instance", "127.0.0.1:8080/")])
def test_no_session_starts_on_a_live_url_written_with_a_fragment_while_its_source_audit_is_open(tmp_path, type_, kind,
                                                                                               live):
    """The entry is admitted without the fragment, so its row is the one the order holds; `#login` would read as a
    track's slug."""
    scope = {"in": [{"kind": "repo", "value": POD_REPO}, {"kind": kind, "value": f"{live}#login", "after": [POD_REPO]}]}
    d = amend_engagement(new_engagement(tmp_path / "e", "e", type_, mode="auto", cfg=CFG), scope=scope, checklists=[])
    rt = FakeRuntime(scout_script()[0])
    run_coordinator(d, rt, once=True)
    assert [(x["role"], x["scope_item"]) for x in rt.calls] == [("scout", POD_REPO)]
    assert {r["value"] for r in EventStore(d).state["scope"]} == {POD_REPO, live}
