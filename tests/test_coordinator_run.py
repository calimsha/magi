"""The tick loop end to end: a lab run to close-out, harness.yaml hot reload, the rules of engagement in the
reporter's assignment, and an operator's budget edit."""
import asyncio

from fixtures.coordinator import (
    CFG,
    CLEAN,
    DELIV,
    FakeRuntime,
    _closing,
    calls_of,
    coordinator,
    drive_ticks,
    handback,
    handler_script,
    lab,
    own_cfg,
    reviewer_script,
    roles_of,
    run_coordinator,
    run_to_end,
    verdicts,
)
from fixtures.engyaml import amend_engagement, doc_of

from magi.state import EventStore


def test_full_lab_run_to_closeout(tmp_path):
    d = lab(tmp_path)
    draft = "/workspace/findings/10.0.0.5-weak-config.md"
    handler, _ = handler_script(handback("mapped", drafts_pending=[draft], coverage_verdict="clean",
                                         next_objective=None))
    script, _ = reviewer_script(verdicts((draft, "accept", "repro ok")), base=handler)
    rt = FakeRuntime(script)
    files = {"/workspace/findings/10.0.0.5-weak-config.md": "# weak config\nevidence: evidence/x.txt\n",
             "/workspace/analysis.md": "# analysis\n", "/workspace/writeup.md": "# writeup\n"}
    assert run_to_end(d, rt, files) == "done"
    st = EventStore(d).state
    assert st["coverage"][0]["state"] == "covered" and st["coverage"][0]["verdict"] == "finding"
    f = next(x for x in st["findings"] if x["container_artifact"] == "/workspace/findings/10.0.0.5-weak-config.md")
    assert f["review"] == "accept" and f["promoted"] is True
    assert (f["id"], f["title"], f["severity"], f["affected"]) == ("F-001", "10.0.0.5-weak-config", "unrated", "10.0.0.5")
    assert (d / "findings" / "10.0.0.5-weak-config.md").exists()
    assert calls_of(rt, "reporter") and (d / "writeup.md").exists() and (d / "analysis.md").exists() and (d / "debrief.md").exists()
    roles = roles_of(rt)
    assert roles.count("handler") == 1 and roles.count("reviewer") == 3 and roles.count("reporter") == 2   # a session per document
    h = calls_of(rt, "handler")[0]
    assert h["skill"] == "web-recon" and h["skill_refs"] == ["discovery-fingerprinting"]     # default objective → spine + refs
    rev = calls_of(rt, "reviewer")[0]
    assert CFG["bindings"][rev["binding"]].get("family") != CFG["bindings"]["glm"]["family"]   # reviewer ≠ author family
    assert EventStore(d).verify()


def test_engagement_role_override_and_hot_reload(tmp_path):
    d = amend_engagement(lab(tmp_path), roles={"handler": {"binding": "opus"}})   # this engagement's handler runs on opus
    script, _ = handler_script(CLEAN)
    rt = FakeRuntime(script)
    own_cfg(rt)
    reloaded = {"n": 0}

    def reload_if_changed():
        reloaded["n"] += 1
        if reloaded["n"] == 1:                                          # simulate an edit: the global default moves
            rt.cfg["roles"]["scout"]["binding"] = "glm"
            return True
        return False
    rt.reload_if_changed = reload_if_changed
    c = coordinator(d, rt, DELIV)
    assert c.cfg["roles"]["handler"]["binding"] == "opus" and "opus" not in c.cfg["roles"]["handler"]["fallback"]
    assert run_coordinator(c) == "done"
    assert calls_of(rt, "handler", "binding") == ["opus"]
    assert c.cfg["roles"]["scout"]["binding"] == "glm" and c.cfg["roles"]["handler"]["binding"] == "opus"   # reload kept the override


def test_an_operator_budget_edit_survives_ticks(tmp_path):
    from magi.engagement.settings import change_settings
    hosts = [f"10.0.0.{i}" for i in range(1, 4)]
    d = lab(tmp_path, hosts=hosts, mode="supervised", budgets={"max_handlers_per_host": 8})
    c = coordinator(d, FakeRuntime(_closing), DELIV, wait_for_operator=True)
    change_settings(d, EventStore(d), {"budgets.max_handlers_per_host": "5"}, source="web", cfg=CFG)
    asyncio.run(drive_ticks(c, 4))
    assert EventStore(d).state["control"]["max_handlers_per_host"] == 5 and c.settings.value("budgets.max_handlers_per_host") == 5
    assert doc_of(d)["budgets"] == {"max_handlers_per_host": 5}
    recs = [(e["value"], e["source"]) for e in EventStore(d).log.events() if e["kind"] == "setting.set" and e["key"] == "budgets.max_handlers_per_host"]
    assert recs == [(8, "engagement.yaml"), (5, "web")] and EventStore(d).verify()
