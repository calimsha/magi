"""The client's harness.yaml section pages (`web/api/settings.py`): every section as JSON with its form and version, a
section's validated write, the collection entries, the raw editor, the pinned file and its changes on disk, and the
roles matrix."""
import os
import threading

from fixtures.audit import audit_lines
from fixtures.engyaml import dump_yaml, load_yaml
from fixtures.fake_docker import FakeDocker
from fixtures.web import ENG, answered_while_stuck, login, seeded_client
from fixtures.web_settings import (
    no_docker,  # noqa: F401  (autouse)
    rows_of,
)

from magi.config import edit as E
from magi.config import schema
from magi.config.schema import HarnessConfig
from magi.runtime.health import Health
from magi.web import harness_forms as H
from magi.web import harness_settings as HS
from magi.web import viewmodels


def write(c, path: str, data: dict):
    """Post `data` to the settings write `path` as the client does, with the version the file is read at now unless it
    names one."""
    return c.post(f"/api/settings/{path}", json={"version": c.get("/api/settings/raw").json()["version"], **data})


def save(c, section: str, fields: dict | None = None, **extra):
    """Save `section` as the client does: the inputs that changed, None for a key to remove."""
    return write(c, section, {"fields": fields or {}, **extra})


# ---------------------------------------------------------------- the harness.yaml section pages
def test_every_section_reads_as_data_with_its_form_its_version_and_the_section_list(tmp_path, harness_yaml):
    c, _root, _d = seeded_client(tmp_path, browser=True, harness=harness_yaml)
    cfg = load_yaml(harness_yaml)
    version = HS.file_version(harness_yaml.read_text())
    for section, title in H.TITLES.items():
        r = c.get(f"/api/settings/{section}")
        assert r.status_code == 200, section
        m = r.json()
        assert (m["section"], m["title"], m["version"]) == (section, title, version), section
        assert [g["title"] for g in m["groups"]] == [t for t, _keys in H.GROUPS], section
        assert [i["key"] for g in m["groups"] for i in g["items"]] == [k for _t, keys in H.GROUPS for k in keys], section
        assert (m["page"] is not None) == (section in H.SECTIONS), section                      # appearance and raw have no form
        assert (m["text"] == harness_yaml.read_text()) == (section == H.RAW), section
        assert m["unreadable"] is None and m["shape"] is None, section
    items = {i["key"]: i for g in c.get("/api/settings/roles").json()["groups"] for i in g["items"]}
    assert (items["bindings"]["count"], items["runners"]["count"]) == (len(cfg["bindings"]), len(cfg["runtime"]["runners"]))
    assert c.get("/api/settings/nope").status_code == 404

    (top,) = c.get("/api/settings/roles").json()["page"]["children"]
    assert [n["path"][-1] for n in top["children"]] == list(schema.roles("chain"))         # one node per role, in the schema's order
    roles = fields_of(c, "roles")
    planner = roles["roles.planner.binding"]
    assert (planner["value"], planner["set"], planner["control"]["required"]) == ("opus", True, True)
    assert [x["value"] for x in planner["candidates"]] == list(cfg["bindings"])                      # picked among those that exist
    chain = roles["roles.planner.fallback"]
    assert (chain["control"]["kind"], chain["control"]["ordered"], chain["value"]) == ("list", True, ["mistral-large"])
    assert roles["roles.planner.max_tool_calls"]["set"] is False
    assert roles["roles.handler.stuck_escalation"]["value"] == ["opus"]                               # one name is a chain of one
    classes = top["children"][0]["colls"][0]["name"]["control"]                                       # a class is picked from its six
    assert (classes["kind"], classes["choices"]) == ("choice", list(schema.STAGE_CLASSES))

    assert write(c, "roles/add", {"in": ["roles", "planner", "by_class"], "name": "cve", "fields": {"fallback": []}}).status_code == 200
    own = fields_of(c, "roles")                                                                       # unset, a class runs on the role's
    assert [(own[k]["set"], own[k]["default"]) for k in ("roles.planner.by_class.cve.binding", "roles.planner.by_class.cve.fallback")] == [
        (False, "opus"), (True, ["mistral-large"])]

    coll = c.get("/api/settings/bindings").json()["page"]["colls"][0]
    entries = {e["path"][-1]: e for e in coll["entries"]}
    assert coll["label"] == "binding" and list(entries) == list(cfg["bindings"])
    assert "planner" in entries["opus"]["users"] and entries["mythos"]["users"] == ["screen stuck"]
    assert entries["opus"]["entry"] is True and [x["path"][-1] for x in entries["opus"]["children"]] == ["price"]
    new = {f["key"]: f for n in [coll["new"], *coll["new"]["children"]] for f in n["fields"]}         # named inside the entry
    assert ([x["value"] for x in new["runner"]["candidates"]], new["runner"]["control"]["required"]) == (["pi"], True)
    assert new["thinking"]["control"]["choices"] == list(schema.THINKING) and "price.input" in new

    runners, providers = c.get("/api/settings/runners").json()["page"]["children"][0]["colls"]
    assert [e["path"][-1] for e in runners["entries"]] == ["pi"] and runners["label"] == "runner"
    assert sorted(runners["entries"][0]["users"]) == sorted(cfg["bindings"])
    limit, most = providers["new"]["fields"]
    assert (providers["label"], providers["entries"]) == ("provider", [])                             # none declared in the frozen file
    assert (limit["key"], limit["control"]["choices"], limit["default"]) == ("rate_limit", ["account", "model"], "account")
    assert (most["key"], most["control"]["label"], most["control"]["kind"], most["control"]["min"], most["default"]) == (
        "max_sessions", "Most sessions at once", "int", 1, None)


def test_a_page_opens_on_what_the_whole_file_sets_away_from_its_defaults(tmp_path, harness_yaml):
    c, _root, _d = seeded_client(tmp_path, browser=True, harness=harness_yaml)
    assert save(c, "budgets", {"budgets.target_budget": 7, "budgets.max_cost_usd": 0}).status_code == 200
    for section in ("budgets", "roles"):                                                              # the same on every section
        found = {r["key"]: (r["section"], r["value"], r["default"]) for r in c.get(f"/api/settings/{section}").json()["differs"]}
        assert found["budgets.target_budget"] == ("budgets", 7, 120)
        assert "budgets.max_cost_usd" not in found                                                    # set to its default
        assert not [k for k in found if k.startswith("bindings.") or k.endswith(".binding")]          # these have none


def test_each_binding_carries_its_last_conform_result_and_a_role_naming_a_failed_one_warns(tmp_path, harness_yaml, monkeypatch):
    monkeypatch.setattr(viewmodels, "binding_conform", lambda cfg, client: [
        {"name": n, "runner": b["runner"], "model": b["model"], "conform": Health.FAILED if n == "mythos" else Health.OK}
        for n, b in sorted(cfg["bindings"].items())])
    c, _root, _d = seeded_client(tmp_path, browser=True, harness=harness_yaml, docker_client=FakeDocker())
    m = c.get("/api/settings/roles").json()
    assert m["conform_note"] is None and m["conform_help"]["failed"]
    esc = fields_of(c, "roles")["roles.screen.stuck_escalation"]
    assert "mythos" in esc["warn"] and [x["value"] for x in esc["candidates"] if "failed" in x["hint"]] == ["mythos"]   # the pick list marks it
    bindings = c.get("/api/settings/bindings").json()["page"]["colls"][0]["entries"]
    assert {e["path"][-1]: e["conform"] for e in bindings if e["path"][-1] in ("mythos", "opus")} == {"mythos": "failed", "opus": "ok"}

    def unreachable(cfg, client):
        raise ConnectionError("no docker")
    monkeypatch.setattr(viewmodels, "binding_conform", unreachable)                               # Docker down: the page still edits
    m = c.get("/api/settings/bindings").json()
    assert m["conform_note"] and not any(e["conform"] for e in m["page"]["colls"][0]["entries"])


def test_a_section_save_is_one_validated_write_that_keeps_the_comments_and_reports_every_problem_of_the_card(tmp_path, harness_yaml):
    c, root, _d = seeded_client(tmp_path, browser=True, harness=harness_yaml)
    comments = {ln.strip() for ln in harness_yaml.read_text().splitlines() if ln.lstrip().startswith("#")}
    old = load_yaml(harness_yaml)["roles"]["handler"]["max_tool_calls"]
    r = save(c, "roles", {"roles.handler.max_tool_calls": 120, "roles.scout.fallback": ["glm", "opus"]})
    assert r.status_code == 200 and r.json()["ok"] is True and r.json()["changed"] is True
    assert r.json()["version"] == HS.file_version(harness_yaml.read_text())
    assert any("roles.handler.max_tool_calls" in ln and str(old) in ln and "120" in ln for ln in r.json()["lines"])
    roles = load_yaml(harness_yaml)["roles"]
    assert (roles["handler"]["max_tool_calls"], roles["scout"]["fallback"]) == (120, ["glm", "opus"])     # both in one write
    assert comments <= {ln.strip() for ln in harness_yaml.read_text().splitlines() if ln.lstrip().startswith("#")}
    # one submit reports every problem of the card: a value of another type and one out of bounds
    r = save(c, "coordinator", {"coordinator.magi_idle_cancel_seconds": "lots", "coordinator.wrapup_timeout_seconds": -1})
    assert r.status_code == 422
    assert all(any(p.startswith(k) for p in r.json()["problems"]) for k in ("coordinator.magi_idle_cancel_seconds", "coordinator.wrapup_timeout_seconds"))
    # an empty list of advisory hosts would lift the refusal of every other role
    assert save(c, "pods", {"pods.advisory_hosts": [], "pods.advisory_read_hosts": []}).status_code == 422
    # nothing changed: nothing written; an input the section does not have, and a section that is none, are refused
    before = harness_yaml.read_text()
    r = save(c, "budgets", {"budgets.max_cost_usd": 0})
    assert r.status_code == 200 and r.json()["changed"] is False and harness_yaml.read_text() == before
    assert save(c, "budgets", {"roles.planner.max_tool_calls": 1}).status_code == 400
    assert save(c, "budgets", {"_v": "forged"}).status_code == 400
    assert save(c, "nope").status_code == 404 and save(c, "appearance").status_code == 404
    assert write(c, "budgets", {"fields": ["not", "an", "object"]}).status_code == 400
    assert harness_yaml.read_text() == before
    trail = audit_lines(root, "settings.harness")
    assert {a["outcome"] for a in trail} == {"ok", "refused"}
    assert any(a["outcome"] == "ok" and "roles.handler.max_tool_calls" in a["detail"] and "120" in a["detail"] for a in trail)


def test_a_key_is_removed_by_a_null_and_a_required_key_has_nothing_to_return_to(tmp_path, harness_yaml):
    c, _root, _d = seeded_client(tmp_path, browser=True, harness=harness_yaml)
    comments = {ln.strip() for ln in harness_yaml.read_text().splitlines() if ln.lstrip().startswith("#")}
    r = save(c, "budgets", {"budgets.max_handlers_per_host": None})
    assert r.status_code == 200 and "max_handlers_per_host" not in load_yaml(harness_yaml)["budgets"]
    assert comments <= {ln.strip() for ln in harness_yaml.read_text().splitlines() if ln.lstrip().startswith("#")}
    r = save(c, "roles", {"roles.scout.max_tool_calls": None, "roles.cve.max_tool_calls": None})
    roles = load_yaml(harness_yaml)["roles"]
    assert r.status_code == 200 and "max_tool_calls" not in roles["scout"] and "max_tool_calls" not in roles["cve"]
    before = harness_yaml.read_text()
    r = save(c, "roles", {"roles.planner.binding": None})
    assert r.status_code == 422 and any(p.startswith("roles.planner.binding") for p in r.json()["problems"])
    assert harness_yaml.read_text() == before


def test_a_save_against_a_file_changed_since_it_was_read_is_refused_once_with_the_version_now(tmp_path, harness_yaml):
    """Holds for every kind of save; one that names no version is refused too."""
    c, root, _d = seeded_client(tmp_path, browser=True, harness=harness_yaml)
    v = c.get("/api/settings/budgets").json()["version"]
    saves = {"budgets": {"fields": {"budgets.max_cost_usd": 5}},
             "bindings/add": {"in": ["bindings"], "name": "extra", "fields": {"runner": "pi", "model": "m"}},
             "bindings/delete": {"path": ["bindings", "mythos"], "confirm": "yes"}, "raw": {"text": harness_yaml.read_text()}}
    harness_yaml.write_text(harness_yaml.read_text() + "\n# changed elsewhere\n")
    before = harness_yaml.read_text()
    for path, data in saves.items():
        r = write(c, path, {**data, "version": v})
        assert (r.status_code, r.json()["stale"], r.json()["error"]) == (409, True, HS.STALE), path
        assert c.post(f"/api/settings/{path}", json=data).status_code == 400, path
    assert harness_yaml.read_text() == before
    assert [a["outcome"] for a in audit_lines(root) if a["action"].startswith("settings.")] == ["refused"] * 4
    now = c.get("/api/settings/budgets").json()["version"]
    assert now == HS.file_version(before) and now != v
    r = save(c, "budgets", {"budgets.max_cost_usd": 5}, version=now)
    assert r.status_code == 200 and load_yaml(harness_yaml)["budgets"]["max_cost_usd"] == 5


def test_a_section_of_another_shape_is_refused_on_every_write_as_its_page_says_and_the_file_is_left(tmp_path, harness_yaml):
    c, _root, _d = seeded_client(tmp_path, browser=True, harness=harness_yaml)
    doc = load_yaml(harness_yaml)
    doc["bindings"] = ["opus"]
    dump_yaml(harness_yaml, doc)
    was, why = harness_yaml.read_text(), c.get("/api/settings/bindings").json()["shape"]
    for path, data in (("bindings", {"fields": {}}), ("bindings/add", {"in": ["bindings"], "name": "new", "fields": {}}),
                       ("bindings/delete", {"path": ["bindings", "opus"], "confirm": "yes"})):
        r = write(c, path, data)
        assert r.status_code == 422 and why and why in r.json()["error"], (path, r.text)
    assert harness_yaml.read_text() == was


def test_collection_entries_are_added_by_name_and_deleted_only_when_confirmed_and_unused(tmp_path, harness_yaml):
    c, _root, _d = seeded_client(tmp_path, browser=True, harness=harness_yaml)

    def add(path, name, **fields):
        return write(c, "bindings/add" if path == ["bindings"] else "pods/add",
                     {"in": path, "name": name, "fields": fields})
    before = harness_yaml.read_text()
    assert add(["bindings"], "bad name", runner="pi", model="m").status_code == 422
    r = add(["bindings"], "opus", runner="pi", model="m")
    assert r.status_code == 422 and any(p.startswith("bindings.opus") for p in r.json()["problems"])      # it exists
    r = add(["bindings"], "glm-fast", runner="pi", model="mistral/zai-glm-5-3-flash", **{"price.input": "lots"})
    assert r.status_code == 422 and any(p.startswith("bindings.glm-fast.price.input") for p in r.json()["problems"])
    assert harness_yaml.read_text() == before
    r = add(["bindings"], "glm-fast", runner="pi", model="mistral/zai-glm-5-3-flash", thinking="off", **{"price.input": 1.4})
    assert r.status_code == 200 and r.json()["ok"] is True and "glm-fast" in r.json()["message"]
    assert load_yaml(harness_yaml)["bindings"]["glm-fast"] == {"runner": "pi", "model": "mistral/zai-glm-5-3-flash", "thinking": "off",
                                                              "price": {"input": 1.4}}
    r = add(["pods", "egress_profiles"], "htb", extras=["package_mirrors", "registries"])                     # another collection
    assert r.status_code == 200
    assert load_yaml(harness_yaml)["pods"]["egress_profiles"]["htb"] == {"extras": ["package_mirrors", "registries"]}
    r = write(c, "runners/add", {"in": ["runtime", "providers"], "name": "opencode-go",
                                 "fields": {"rate_limit": "model", "max_sessions": 6}})              # the file's first provider
    assert r.status_code == 200 and load_yaml(harness_yaml)["runtime"]["providers"] == {
        "opencode-go": {"rate_limit": "model", "max_sessions": 6}}
    assert write(c, "exec/add", {"in": ["exec"], "name": "x"}).status_code == 404       # no such collection
    assert write(c, "bindings/add", {"in": [], "name": "x"}).status_code == 400
    assert write(c, "bindings/add", {"in": ["bindings"], "name": "x", "fields": {"_v": "1"}}).status_code == 400

    def delete(path, **extra):
        return write(c, "bindings/delete", {"path": path, **extra})
    before = harness_yaml.read_text()
    assert delete(["bindings", "glm-fast"]).status_code == 428 and harness_yaml.read_text() == before    # not confirmed
    assert delete(["bindings", "glm-fast"], confirm="no").status_code == 428
    r = delete(["bindings", "opus"], confirm="yes")                                                      # a role runs on it
    assert r.status_code == 422 and any("opus" in p for p in r.json()["problems"]) and harness_yaml.read_text() == before
    r = delete(["bindings", "glm-fast"], confirm="yes")
    assert r.status_code == 200 and "glm-fast" not in load_yaml(harness_yaml)["bindings"]
    assert delete(["bindings", "glm-fast"], confirm="yes").status_code == 404                           # already gone
    assert write(c, "exec/delete", {"path": ["exec"], "confirm": "yes"}).status_code == 404
    runner = write(c, "runners/delete", {"path": ["runtime", "runners", "pi"], "confirm": "yes"})
    assert runner.status_code == 422 and "pi" in " ".join(runner.json()["problems"])                    # bindings run on it
    assert "pi" in load_yaml(harness_yaml)["runtime"]["runners"]


def test_the_raw_editor_replaces_the_file_whole_refuses_an_invalid_one_and_is_the_way_out_of_a_broken_one(tmp_path, harness_yaml):
    c, root, _d = seeded_client(tmp_path, browser=True, harness=harness_yaml)
    text = harness_yaml.read_text()
    r = write(c, "raw", {"text": text.replace("cli_version:", "cli_verison:", 1)})
    assert r.status_code == 422 and r.json()["ok"] is False
    assert any("runtime.runners.pi.cli_verison" in p for p in r.json()["problems"]) and harness_yaml.read_text() == text
    r = write(c, "raw", {"text": "bindings: ["})
    assert r.status_code == 422 and r.json()["problems"] and harness_yaml.read_text() == text
    r = write(c, "raw", {"text": text + "\n# pinned-edit\n"})
    assert r.status_code == 200 and r.json()["ok"] is True and "# pinned-edit" in harness_yaml.read_text()
    assert c.get("/api/settings/raw").json()["text"] == harness_yaml.read_text() and r.json()["version"] == HS.file_version(harness_yaml.read_text())
    assert write(c, "raw", {"nope": 1}).status_code == 400
    # a file that does not parse: its forms are unavailable, the raw editor still shows it and replaces it
    harness_yaml.write_text("bindings: [")
    m = c.get("/api/settings/roles").json()
    assert m["page"] is None and m["unreadable"]
    assert c.get("/api/settings/raw").json()["text"] == "bindings: ["
    r = save(c, "roles", {"roles.handler.max_tool_calls": 1})
    assert r.status_code == 422 and r.json()["problems"] == [m["unreadable"]] and harness_yaml.read_text() == "bindings: ["
    r = write(c, "raw", {"text": text})
    assert r.status_code == 200 and harness_yaml.read_text() == text
    assert c.get("/api/settings/roles").json()["unreadable"] is None
    assert [a["outcome"] for a in audit_lines(root, "settings.raw")] == ["refused", "refused", "ok", "ok"]


def fields_of(c, section: str) -> dict[str, dict]:
    """Every input of a section's model by its name (`roles.planner.binding`), the entries of its collections included."""
    out: dict[str, dict] = {}

    def walk(node: dict) -> None:
        out.update({f["key"]: f for f in node["fields"]})
        for child in node["children"]:
            walk(child)
        for coll in node["colls"]:
            for entry in coll["entries"]:
                walk(entry)
    walk(c.get(f"/api/settings/{section}").json()["page"])
    return out


def comments_of(text: str) -> set[str]:
    return {ln.strip() for ln in text.splitlines() if ln.lstrip().startswith("#")}


def test_the_pinned_harness_yaml_is_what_the_api_reads_and_writes_and_the_default_stays_untouched(tmp_path, harness_yaml):
    default_before = harness_yaml.read_text()
    pinned = tmp_path / "harness.yaml"
    pinned.write_text(default_before)
    c, _root, _d = seeded_client(tmp_path, browser=True, token="s3cret", harness=pinned)
    with c:
        login(c)
        r = write(c, "raw", {"text": default_before + "\n# pinned-edit\n"})
        assert r.status_code == 200
        assert "# pinned-edit" in c.get("/api/settings/raw").json()["text"]                    # reads agree with writes
        assert save(c, "exec", {"exec.soft_limit_seconds": 77}).status_code == 200
        assert fields_of(c, "exec")["exec.soft_limit_seconds"]["value"] == 77
    assert "# pinned-edit" in pinned.read_text() and load_yaml(pinned)["exec"]["soft_limit_seconds"] == 77
    assert harness_yaml.read_text() == default_before, "the default harness.yaml must not change"


def test_with_no_live_file_the_pages_read_the_default_and_a_save_writes_the_live_file_made_from_it(tmp_path):
    """A read creates nothing; the first save makes the live file from a copy of the default, comments kept, and leaves
    the default as it was."""
    from magi.config.paths import harness_default_path
    default = harness_default_path()
    before = default.read_text()
    (tmp_path / "live").mkdir()
    live = tmp_path / "live" / "harness.yaml"
    c, _root, _d = seeded_client(tmp_path, browser=True, harness=live)
    assert c.get("/api/settings/budgets").json()["version"] == HS.file_version(before) and not live.exists()
    r = save(c, "budgets", {"budgets.max_cost_usd": 25})
    assert r.status_code == 200 and r.json()["changed"] is True
    assert r.json()["version"] == HS.file_version(live.read_text())
    assert load_yaml(live)["budgets"]["max_cost_usd"] == 25 and comments_of(before) <= comments_of(live.read_text())
    assert fields_of(c, "budgets")["budgets.max_cost_usd"]["value"] == 25
    assert default.read_text() == before


def test_a_config_change_on_disk_is_seen_by_the_next_request_and_an_invalid_one_keeps_the_last_good_config(tmp_path, harness_yaml):
    c, _root, _d = seeded_client(tmp_path, browser=True, harness=harness_yaml)
    good = load_yaml(harness_yaml)
    was = good["roles"]["planner"]["binding"]
    other = next(b for b in good["bindings"] if b != was)

    def inherited() -> str:
        """The binding the engagement's Settings tab says the planner role inherits from harness.yaml now."""
        return rows_of(c)["roles.planner.binding"]["value"]
    assert inherited() == was

    def rewrite(binding: str) -> None:
        st = harness_yaml.stat()
        roles = {**good["roles"], "planner": {**good["roles"]["planner"], "binding": binding}}
        dump_yaml(harness_yaml, {**good, "roles": roles})
        os.utime(harness_yaml, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))   # a distinct mtime on coarse clocks
    rewrite(other)
    assert inherited() == other
    rewrite("no-such-binding")
    assert inherited() == other                                                    # an invalid edit keeps the last good config
    assert fields_of(c, "roles")["roles.planner.binding"]["value"] == "no-such-binding"        # the file's own page shows what is on disk


def test_every_top_level_key_is_on_a_section_and_every_input_of_a_section_is_in_its_model(tmp_path, harness_yaml):
    c, _root, _d = seeded_client(tmp_path, browser=True, harness=harness_yaml)
    on_forms = [k for _t, keys in H.SECTIONS.values() for k in keys]
    assert len(on_forms) == len(set(on_forms)) and set(on_forms) | set(H.RAW_ONLY) == set(HarnessConfig.model_fields)
    assert not set(on_forms) & set(H.RAW_ONLY) and c.get("/api/settings/general").status_code == 404     # `version`: Raw YAML only
    doc = E.parse(harness_yaml.read_text())
    cfg = E.plain(doc)
    for section in H.SECTIONS:
        assert set(fields_of(c, section)) == set(H.page(section, cfg, doc).fields), section
    roles = fields_of(c, "roles")                                                      # a row per role, every binding on offer
    for role in cfg["roles"]:
        assert f"roles.{role}.fallback" in roles, role
        assert {x["value"] for x in roles[f"roles.{role}.binding"]["candidates"]} == set(cfg["bindings"]), role


def test_every_section_input_saves_a_valid_value_and_refuses_an_invalid_one_naming_its_key_path(tmp_path, harness_yaml):
    c, root, _d = seeded_client(tmp_path, browser=True, harness=harness_yaml)
    # (section, input, a valid value, an invalid input and its value, the key path its problem names)
    cases = [
        ("roles", "roles.handler.max_tool_calls", 120, ("roles.handler.binding", "ghost"), "roles.handler.binding"),
        ("bindings", "bindings.opus.thinking", "low", ("bindings.opus.billing", "free"), "bindings.opus.billing"),
        ("bindings", "bindings.opus.price.input", 4.5, ("bindings.opus.thinking", "loud"), "bindings.opus.thinking"),
        ("runners", "runtime.runners.pi.cli_version", "1.2.0", ("runtime.runners.pi.driver", "telepathy"), "runtime.runners.pi.driver"),
        ("coordinator", "coordinator.wrapup_timeout_seconds", 200, ("coordinator.wrapup_timeout_seconds", 0),
         "coordinator.wrapup_timeout_seconds"),
        ("coordinator", "coordinator.planner_directs", ["queue", "lead"], ("coordinator.planner_directs", ["fly"]), "coordinator.planner_directs"),
        ("coordinator", "coordinator.planner_directs", [], None, None),                     # none of them, and not the default
        ("coordinator", "coordinator.inline_wall_seconds", {"reporter": 600}, ("coordinator.inline_wall_seconds", {"reporter": -1}),
         "coordinator.inline_wall_seconds.reporter"),
        ("coordinator", "coordinator.listener_ports.http", [8000], ("coordinator.listener_ports.c2", [70000]),
         "coordinator.listener_ports.c2"),
        ("coordinator", "coordinator.default_objectives.host.skill", "web-auth", ("coordinator.default_objectives.host.skill", "ghost"),
         "coordinator.default_objectives.host.skill"),
        ("budgets", "budgets.max_cost_usd", 12.5, ("budgets.max_concurrent_handlers", 0), "budgets.max_concurrent_handlers"),
        ("exec", "exec.soft_limit_seconds", 90, ("exec.soft_limit_seconds", None), "exec.soft_limit_seconds"),
        ("pods", "pods.egress_extras", {"lab": ["a.example", "b.example"]}, ("pods.egress_extras", ["a.example"]), "pods.egress_extras"),
        # the default args reach every pod: a flag or a capability that reaches the host is refused naming the key
        *(("pods", "pods.wrapper_default_args", good, ("pods.wrapper_default_args", bad), f"pods.wrapper_default_args: not allowed: {bad}")
          for good, bad in ((["--cap", "NET_ADMIN"], ["--privileged"]), (["-e", "FOO=1"], ["-V", "/:/host"]),
                            (["--no-gui"], ["--device", "/dev/sda"]), (["--cap", "SYS_PTRACE"], ["--cap", "SYS_ADMIN"]),
                            (["--cap", "NET_RAW"], ["--network", "host"]))),
        ("exec", "web.theme", "eva02", ("web.theme", "neon"), "web.theme"),
    ]
    comments = comments_of(harness_yaml.read_text())
    for section, name, good, bad, where in cases:
        before = harness_yaml.read_text()
        if bad is not None:
            r = save(c, section, {bad[0]: bad[1]})
            assert r.status_code == 422 and r.json()["ok"] is False, (name, r.status_code)
            assert any(p.startswith(where) for p in r.json()["problems"]), (name, r.json()["problems"])   # the refusal names the key path
            problems = r.json()["problems"]                              # the client's one error path carries them in `error`
            assert r.json()["error"].splitlines() == [f"{H.TITLES[section]} not saved: {len(problems)} problem(s)",
                                                      *(" ".join(p.split()) for p in problems)], name
            assert harness_yaml.read_text() == before, name                                               # nothing written
        r = save(c, section, {name: good})
        assert r.status_code == 200 and r.json()["changed"] is True, (name, r.text)
        node = load_yaml(harness_yaml)
        for k in name.split("."):
            node = node[k]
        shown = fields_of(c, section)[name]
        assert (node, shown["value"], shown["set"]) == (good, good, True), name                          # the next read shows it set
    text = harness_yaml.read_text()
    assert comments <= comments_of(text)                                                                  # comments kept
    # a page posted untouched changes nothing: every input at the value the model gave
    for section in ("budgets", "runners", "pods"):
        page = {n: f["value"] for n, f in fields_of(c, section).items() if f["set"]}
        r = save(c, section, page)
        assert r.status_code == 200 and r.json()["changed"] is False, (section, r.text)
        assert harness_yaml.read_text() == text, section
    trail = audit_lines(root, "settings.harness")
    assert any(a["outcome"] == "ok" and "pods.wrapper_default_args" in a["detail"] for a in trail)
    assert any(a["outcome"] == "refused" and "pods.egress_extras" in a["detail"] for a in trail)
    assert sum(a["outcome"] == "refused" and "pods.wrapper_default_args: not allowed" in a["detail"] for a in trail) == 5


def test_a_list_item_holding_a_comma_stays_one_item_and_a_roles_save_appends_to_a_fallback_chain(tmp_path, harness_yaml):
    c, _root, _d = seeded_client(tmp_path, browser=True, harness=harness_yaml)
    r = save(c, "runners", {"runtime.runners.pi.command": ["pi", "--x=a,b"]})
    assert r.status_code == 200
    assert load_yaml(harness_yaml)["runtime"]["runners"]["pi"]["command"] == ["pi", "--x=a,b"]
    assert fields_of(c, "runners")["runtime.runners.pi.command"]["value"] == ["pi", "--x=a,b"]        # read back as the one item
    saved = harness_yaml.read_text()
    page = {n: f["value"] for n, f in fields_of(c, "runners").items() if f["set"]}
    assert save(c, "runners", page).json()["changed"] is False and harness_yaml.read_text() == saved
    cfg = load_yaml(harness_yaml)
    screen = cfg["roles"]["screen"]
    chain = screen["fallback"]
    extra = next(b for b in cfg["bindings"] if b not in (*chain, screen["binding"]))
    assert fields_of(c, "roles")["roles.screen.fallback"]["value"] == chain
    r = save(c, "roles", {"roles.screen.fallback": [*chain, extra]})
    assert r.status_code == 200
    assert load_yaml(harness_yaml)["roles"]["screen"]["fallback"] == [*chain, extra]               # appended, in order


def test_the_roles_matrix_saves_every_edited_role_in_one_write_or_none(tmp_path, harness_yaml, monkeypatch):
    c, _root, _d = seeded_client(tmp_path, browser=True, harness=harness_yaml)
    writes = []
    real = E.HarnessEditor._commit
    monkeypatch.setattr(E.HarnessEditor, "_commit", lambda self: (real(self), writes.append(1))[0])   # counts written files
    untouched = load_yaml(harness_yaml)["roles"]
    r = save(c, "roles", {"roles.planner.max_tool_calls": 25, "roles.handler.turn_timeout_seconds": 900,
                          "roles.scout.binding": "glm-oc", "roles.generator.fallback": ["opus", "glm"]})
    assert r.status_code == 200 and len(writes) == 1
    roles = load_yaml(harness_yaml)["roles"]
    assert (roles["planner"]["max_tool_calls"], roles["handler"]["turn_timeout_seconds"], roles["scout"]["binding"],
            roles["generator"]["fallback"]) == (25, 900, "glm-oc", ["opus", "glm"])
    assert roles["handler"]["max_tool_calls"] == untouched["handler"]["max_tool_calls"] and roles["screen"] == untouched["screen"]
    before = harness_yaml.read_text()                                            # one refused value: none of the edits is written
    r = save(c, "roles", {"roles.planner.max_tool_calls": 30, "roles.reviewer.max_tool_calls": -5, "roles.scout.fallback": ["glm", "ghost"]})
    assert r.status_code == 422 and any(p.startswith("roles.reviewer.max_tool_calls") for p in r.json()["problems"])
    assert harness_yaml.read_text() == before and len(writes) == 1


def test_an_unset_key_shows_what_applies_and_one_is_unset_beside_another_edit(tmp_path, harness_yaml):
    c, _root, _d = seeded_client(tmp_path, browser=True, harness=harness_yaml)
    unset = fields_of(c, "roles")["roles.planner.turn_timeout_seconds"]
    assert (unset["set"], unset["value"], unset["default"], unset["origin"]) == (False, 1800, 1800, "default")
    session = fields_of(c, "coordinator")["coordinator.planner_session"]                      # its default hangs on the planner's binding
    assert (session["value"], session["default"]) == ("off", "direct")
    limits = ("max_tool_calls", "context_keep_results", "context_evict_every")               # the planner's own go before every role's
    assert {role: [fields_of(c, "roles")[f"roles.{role}.{k}"]["default"] for k in limits] for role in ("planner", "handler")} == {
        "planner": [24, 10, 20], "handler": [None, 0, 0]}
    assert save(c, "roles", {"roles.planner.context_keep_results": 0}).status_code == 200
    kept = fields_of(c, "roles")["roles.planner.context_keep_results"]
    assert (kept["set"], kept["value"], kept["default"]) == (True, 0, 10)
    r = save(c, "roles", {"roles.scout.max_tool_calls": 61, "roles.cve.max_tool_calls": None})
    roles = load_yaml(harness_yaml)["roles"]
    assert r.status_code == 200 and "max_tool_calls" not in roles["cve"] and roles["scout"]["max_tool_calls"] == 61
    assert fields_of(c, "roles")["roles.cve.max_tool_calls"]["set"] is False


def test_every_built_in_default_shown_comes_from_the_defaults_table_the_code_reads(tmp_path, harness_yaml, monkeypatch):
    """A default changed in `config.defaults` changes both what the model shows and what the code uses."""
    from types import SimpleNamespace
    from typing import Any, cast

    from magi.config import defaults as CD
    from magi.coordinator.loop import Coordinator
    from magi.state.listeners import pools_from
    partial = cast(Any, SimpleNamespace(cfg={"coordinator": {"inline_wall_seconds": {"reporter": 10}}}))
    assert [Coordinator.wall_cap(partial, r) for r in ("reporter", "reviewer", "planner")] == [10, 900, None]
    monkeypatch.setitem(CD.LISTENER_PORTS, "shell", [9443])
    assert pools_from({"coordinator": {}})["shell"] == [9443]
    c, _root, _d = seeded_client(tmp_path, browser=True, harness=harness_yaml)
    assert fields_of(c, "coordinator")["coordinator.listener_ports.shell"]["default"] == [9443]     # what pools_from reads


def test_a_section_read_with_its_conform_records_does_not_block_other_requests(tmp_path, monkeypatch):
    entered, release = threading.Event(), threading.Event()

    def stuck(cfg, client):
        entered.set()
        release.wait(10)
        return []
    monkeypatch.setattr(viewmodels, "binding_conform", stuck)
    c, _root, _d = seeded_client(tmp_path, browser=True, docker_client=FakeDocker())
    with c:
        status = answered_while_stuck(c, lambda: c.get("/api/settings/bindings").status_code, entered, release, other=f"{ENG}/edit/brief")
    assert status == 200
