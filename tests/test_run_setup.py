"""What runs a run, as its `run.start` records it (`coordinator/setup.py`): each part by name, once per run, so that
what changed between two runs is named."""
import json
import shutil

import pytest
from fixtures.content import CONTENT
from fixtures.coordinator import CLEAN, FakeRuntime, handler_script, lab, own_cfg, run_to_end
from fixtures.engyaml import amend_engagement

from magi.state import EventStore


def _run(d, *, content=CONTENT, change=lambda cfg: None) -> list[dict]:
    """A run of `d` on `content` and the configuration `change` made; the `run.start` records its ledger holds."""
    rt = FakeRuntime(handler_script(CLEAN)[0])
    rt.content_dir = content
    change(own_cfg(rt))
    run_to_end(d, rt, wait_for_operator=False)
    with EventStore(d) as s:
        assert s.verify()
        return s.log.events(kinds=("run.start",))


def test_two_runs_differ_in_the_names_of_what_changed_between_them_and_in_no_other(tmp_path):
    """A changed chain, model, harness key, setting and role text are the five names whose digests differ."""
    before, after = lab(tmp_path / "a"), lab(tmp_path / "b", budgets={"max_handlers_per_host": 5})
    content = tmp_path / "content"
    shutil.copytree(CONTENT, content)
    with (content / "roles" / "handler.md").open("a") as f:
        f.write("\nWork the way in first.\n")

    def change(cfg):
        cfg["roles"]["handler"]["fallback"] = ["opus"]
        cfg["bindings"]["opus"]["model"] = "anthropic/other"
        cfg["coordinator"]["magi_idle_cancel_seconds"] = 10
    [a], [b] = _run(before), _run(after, content=content, change=change)
    assert {n for n in a["digests"].keys() | b["digests"].keys() if a["digests"].get(n) != b["digests"].get(n)} == {
        "content/roles", "role handler", "binding opus", "harness coordinator.magi_idle_cancel_seconds",
        "setting budgets.max_handlers_per_host"}
    shown = ("role handler", "binding opus", "setting budgets.max_handlers_per_host")
    assert [b["names"][n] for n in shown] == ["glm > opus", "anthropic/other high", "5"]
    assert len(_run(before)) == 2


@pytest.mark.parametrize("type_, mode", [("lab", "ctf"), ("client", "supervised")])
def test_the_record_holds_no_path_of_the_machine_and_no_secret_and_comes_before_what_the_run_does(tmp_path, type_, mode):
    """A runner's environment and the rules' free text never appear,
    and a model id that reads as a secret or a local file has its digest alone."""
    d = lab(tmp_path, type_=type_, mode=mode)
    amend_engagement(d, roe=lambda was: {**(was or {}), "prohibited": ["never touch the vault host"]})

    def change(cfg):
        cfg["runtime"]["runners"]["pi"]["env"] = {"API_TOKEN": "tok-51f0c2", "HOME_OF": "/home/operator/keys"}
        cfg["bindings"]["opus"]["model"] = "qwen/qwen3-235b-a22b-instruct-2507"
        cfg["bindings"]["glm"]["model"] = "local//home/operator/models/m.gguf"
    [start] = _run(d, change=change)
    assert {"binding opus", "binding glm"} <= start["digests"].keys() - start["names"].keys()
    said = json.dumps(start)
    assert not [w for w in ("tok-51f0c2", "API_TOKEN", "/home/", "vault", str(tmp_path), str(CONTENT)) if w in said]
    with EventStore(d) as s:
        kinds = [e["kind"] for e in s.log.events()]
    assert not {"handler.spawn", "coverage.seed", "pipeline.run"} & set(kinds[:kinds.index("run.start")])
