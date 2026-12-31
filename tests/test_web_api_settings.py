"""The client's settings API (`web/api/settings.py`): an engagement's Settings tab as one model, its settings, scope,
provided credentials, VPN upload and danger zone as registry commands, and its two raw editors. A refused value changes
nothing and is audited; the engagement-directory rule and the session and same-origin checks apply to every mutation."""
import json
import re
from typing import get_args

import pytest
import yaml
from fixtures.agent import FakeAgent, pod_job
from fixtures.audit import audit_lines
from fixtures.engyaml import doc_of, new_engagement, text_of, with_provided_credential
from fixtures.frozen import frozen_cfg
from fixtures.gateway_says import standing
from fixtures.heartbeat import live_heartbeat
from fixtures.ledger_seed import last_seq
from fixtures.perms import mode_of
from fixtures.web import (
    ENG,
    bounty_client,
    command,
    index_lines,
    login,
    pod_status_is,
    seed_engagement,
    seeded_client,
    setting_events,
    signed_in,
)
from fixtures.web_settings import (
    no_docker,  # noqa: F401  (autouse)
    rows_of,
)

from magi.config.schema import roles
from magi.engagement import intake as IN
from magi.engagement.loader import load_engagement, load_work
from magi.engagement.models import Platform
from magi.engagement.settings import SETTING_KEYS, get_effective
from magi.exec.pipelines import load_pipelines
from magi.state import EventStore
from magi.state.models import SEVERITIES, ScopeKind
from magi.state.modes import MODES
from magi.web.settings_view import VPN_KEYS, setting_row
from magi.web.tabs import settings as settings_tab


# ---------------------------------------------------------------- an engagement's Settings tab
def test_the_settings_tab_reads_as_one_model_of_every_section(tmp_path):
    c, _root, _d = seeded_client(tmp_path, browser=True)
    r = c.get(f"{ENG}/settings")
    assert r.status_code == 200
    m = r.json()
    ids = [g["id"] for g in m["groups"]]
    assert ids[:6] == ["mode", "scope", "roe", "models", "budgets", "pod"] and "deliverable" not in ids   # a lab: no per-finding reports
    assert list(m["subs"]) == [*ids, "files", "danger"]
    assert [i["key"] for g in m["nav"] for i in g["items"]] == list(m["subs"])
    scope_item = m["nav"][0]["items"][1]
    assert (scope_item["key"], scope_item["count"]) == ("scope", 1)                                # how many entries it lists
    assert set(m["a"]) == set(settings_tab.COMMANDS)                                               # only the commands the tab runs
    assert m["scope_in"] == [{"id": "host:10.0.0.5", "kind": "host", "value": "10.0.0.5", "note": "", "commit": None,
                              "first": False}]
    assert m["scope_out"] == []
    assert [v["key"] for v in m["vpn"]] == ["pod.vpn", "pod.vpn_auth"] and not any(v["set"] for v in m["vpn"])
    mode = rows_of(c)["mode"]
    assert (mode["value"], mode["origin"], mode["set"], mode["confirm"]) == ("ctf", "owner", False, True)
    assert mode["control"]["choices"] == list(MODES)
    models = next(g for g in m["groups"] if g["id"] == "models")
    assert [(x["title"], len(x["rows"])) for x in models["cards"]] == [(r, 2) for r in roles("chain")]     # its binding and fallbacks


def test_a_card_s_edits_are_one_registry_set_and_a_refused_value_changes_nothing(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    after = last_seq(d)
    r = command(c, "set", key="budgets.max_concurrent_handlers=4", value="budgets.target_budget=5")
    assert r.status_code == 200 and r.json()["ok"] is True
    assert doc_of(d)["budgets"] == {"max_concurrent_handlers": 4, "target_budget": 5}
    assert {"budgets.max_concurrent_handlers", "budgets.target_budget"} <= set(setting_events(d, after))
    row = rows_of(c)["budgets.max_concurrent_handlers"]
    assert (row["value"], row["set"], row["default"]) == (4, True, 2)                               # the frozen harness.yaml's
    assert [(x["key"], x["section"]) for x in c.get(f"{ENG}/settings").json()["differs"]] == [
        ("budgets.max_concurrent_handlers", "budgets"), ("budgets.target_budget", "budgets")]
    r = command(c, "reset", key="budgets.max_concurrent_handlers")
    assert r.status_code == 200 and doc_of(d)["budgets"] == {"target_budget": 5}
    row = rows_of(c)["budgets.max_concurrent_handlers"]
    assert (row["value"], row["origin"], row["set"]) == (2, "harness", False)
    assert rows_of(c)["budgets.target_budget"]["set"] and rows_of(c)["budgets.cost_unit_usd"]["origin"] == "default"   # no file states it
    # a set and a reset in the same write, then a reset alone (an empty key)
    r = command(c, "set", key="budgets.max_handlers_per_host=3", value="", reset="budgets.target_budget")
    assert r.status_code == 200 and doc_of(d)["budgets"] == {"max_handlers_per_host": 3}
    r = command(c, "set", key="", value="", reset="budgets.max_handlers_per_host")
    assert r.status_code == 200 and "budgets" not in doc_of(d)
    # one refused value refuses the whole card: all or none
    before = text_of(d)
    r = command(c, "set", key="budgets.max_concurrent_handlers=6", value="budgets.target_budget=many")
    assert r.status_code == 409 and r.json()["ok"] is False and "target_budget" in r.json()["error"]
    assert text_of(d) == before
    r = command(c, "set", key="deliverable.platform", value="hackerone")       # a key this type does not take
    assert r.status_code == 409 and text_of(d) == before


def test_scope_entries_and_rules_go_through_the_registry_and_the_model_says_which_entry_a_rule_leaves(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    r = command(c, "scope-add", section="in", kind="host", entry="10.0.0.6", note="second box")
    assert r.status_code == 200 and r.json()["ok"] is True
    assert command(c, "scope-rule", action="deny", host="EVIL.example", note="program FAQ").status_code == 200
    assert command(c, "scope-rule", action="allow", host="api.example.net").status_code == 200
    with EventStore(d) as st:                                    # a ctf auto-scope rule is a rule only, no entry lists it
        st.apply({"kind": "scope.rule", "host": "10.10.10.7", "action": "allow", "note": "ctf auto-scope: reached by worker:w1"},
                 actor="coordinator")
        for h in ("a.example", "b.example"):                     # a group closed when a.example began to refuse us
            st.apply({"kind": "scope.rule", "host": h, "action": "deny", "group": "a.example"}, actor="coordinator")
    m = c.get(f"{ENG}/settings").json()
    assert [(x["host"], x["group"]) for x in m["scope_rules"] if x["group"]] == [
        (h, ["a.example", "b.example"]) for h in ("a.example", "b.example")]
    assert [(e["id"], e["note"]) for e in m["scope_in"]][:2] == [("host:10.0.0.5", ""), ("host:10.0.0.6", "second box")]
    assert "host:evil.example" in [e["id"] for e in m["scope_out"]]
    rules = {x["host"]: x for x in m["scope_rules"]}
    assert (rules["evil.example"]["action"], rules["evil.example"]["note"]) == ("deny", "program FAQ")      # lower-cased, noted
    assert (rules["evil.example"]["listed"], rules["evil.example"]["entry"]) == ("out", "host:evil.example")
    assert (rules["api.example.net"]["listed"], rules["api.example.net"]["entry"]) == ("in", "host:api.example.net")
    assert (rules["10.10.10.7"]["listed"], rules["10.10.10.7"]["entry"]) == (None, None)
    r = command(c, "scope-rule", action="remove", host="evil.example")
    assert r.status_code == 200 and "evil.example" not in {x["host"] for x in c.get(f"{ENG}/settings").json()["scope_rules"]}
    assert "host:evil.example" in [e["id"] for e in c.get(f"{ENG}/settings").json()["scope_out"]]     # removing a rule leaves its entry
    assert command(c, "scope-rule", host="x", action="maybe").status_code == 400   # an unknown action
    # taking an entry out of scope.in needs the confirmation; scope.out does not
    r = command(c, "scope-remove", section="in", entry="host:10.0.0.6")
    assert r.status_code == 428 and "host:10.0.0.6" in [e["id"] for e in c.get(f"{ENG}/settings").json()["scope_in"]]
    r = command(c, "scope-remove", section="in", entry="host:10.0.0.6", confirm="yes")
    assert r.status_code == 200 and "host:10.0.0.6" not in [e["id"] for e in c.get(f"{ENG}/settings").json()["scope_in"]]
    r = command(c, "scope-remove", section="out", entry="host:evil.example")
    assert r.status_code == 200 and c.get(f"{ENG}/settings").json()["scope_out"] == []


def test_a_list_of_hosts_is_imported_from_the_page_and_the_form_of_an_entry_says_which_kinds_scope_in_takes(tmp_path):
    c, root, d = seeded_client(tmp_path, browser=True)

    def post(**fields):
        return c.post(f"{ENG}/commands/scope-import", data=fields, files={"file": ("hosts.txt", b"10.0.0.7\nnot a host\n10.0.0.8\n")})
    r = post(out="no", first="true")
    assert r.status_code == 200 and r.json()["incomplete"] is True and "line 2" in r.json()["message"]     # one line refused, by number
    scope = c.get(f"{ENG}/settings").json()["scope_in"]
    assert [(e["value"], e["first"]) for e in scope] == [("10.0.0.5", False), ("10.0.0.7", True), ("10.0.0.8", True)]
    assert post(out="yes", first="no").status_code in (200, 400) and "10.0.0.7" in [x["value"] for x in doc_of(d)["scope"]["in"]]
    line = audit_lines(root, "cmd.scope-import")[0]
    assert line["form"]["file"] == "<file hosts.txt>" and "10.0.0.7" not in json.dumps(line)               # the list's name alone

    def kinds(section: str) -> dict[str, str]:
        return {k["value"]: k["why"] for k in c.get(f"{ENG}/actions/scope-add", params={"section": section}).json()["kind"]}
    assert set(kinds("in")) == set(get_args(ScopeKind)) == set(kinds("out")) and not any(kinds("out").values())
    taken = load_work(doc_of(d)["work"]).scope_kinds
    assert [k for k, why in kinds("in").items() if not why] == [k for k in get_args(ScopeKind) if k in taken]


@pytest.mark.security
def test_c1_a_form_offers_a_credential_by_its_user_name_and_its_reference_and_never_its_value(tmp_path):
    c, _root, _d = seeded_client(tmp_path, browser=True)
    c.post(f"{ENG}/commands/cred-add", json={"creds": "jdoe:Zr0-hunter2-live\ntoken bearer-admin:eyJ-live-token"})
    r = c.get(f"{ENG}/actions/cred-remove")
    assert [(x["value"], x["label"]) for x in r.json()["label"]] == [("jdoe", "jdoe"), ("bearer-admin", "bearer-admin")]
    assert all("creds/" in x["hint"] for x in r.json()["label"])
    assert not any(secret in r.text for secret in ("hunter2", "eyJ-live"))


def test_provided_credentials_are_added_and_removed_through_the_registry_and_no_secret_reaches_the_settings_tab_or_the_audit(tmp_path):
    c, root, d = seeded_client(tmp_path, browser=True)
    r = c.post(f"{ENG}/commands/cred-add", json={"creds": "jdoe:Zr0-hunter2-live\ntoken bearer-admin:eyJ-live-token"})
    assert r.status_code == 200 and r.json()["ok"] is True
    m = c.get(f"{ENG}/settings").json()
    assert sorted((x["label"], x["type"], x["ref"]) for x in m["provided"]) == [
        ("bearer-admin", "token", "evidence/provided/bearer-admin.token"), ("jdoe", "password", "evidence/provided/jdoe.password")]
    files = {(e.get("name") or e["username"]): d / e["secret_file"] for e in doc_of(d)["roe"]["provided_credentials"]}
    assert files["jdoe"].read_text() == "Zr0-hunter2-live" and mode_of(files["jdoe"]) == 0o600
    seen = json.dumps(m) + (root / ".audit.jsonl").read_text()
    assert "hunter2" not in seen and "eyJ-live-token" not in seen and all("secret_file" not in x for x in m["provided"])
    r = c.post(f"{ENG}/commands/cred-add", json={"creds": "ssh-key root:-----BEGIN"})                   # a multi-line secret goes in the file
    assert r.status_code == 400 and "engagement.yaml" in r.json()["error"]
    r = c.post(f"{ENG}/commands/cred-remove", json={"label": "jdoe", "type": "password"})
    assert r.status_code == 428 and files["jdoe"].exists()
    r = c.post(f"{ENG}/commands/cred-remove", json={"label": "jdoe", "type": "password", "confirm": "yes"})
    assert r.status_code == 200 and not files["jdoe"].exists()                                          # its secret file goes with it
    assert [x["label"] for x in c.get(f"{ENG}/settings").json()["provided"]] == ["bearer-admin"]


@pytest.mark.security
def test_an_account_added_by_its_fields_keeps_its_secret_in_its_file_alone(tmp_path):
    c, root, d = seeded_client(tmp_path, browser=True)
    account = {"username": "jdoe", "secret": "Zr0-hunter2-live", "role": "buyer", "sharing": "exclusive", "targets": ["10.0.0.5"]}
    r = c.post(f"{ENG}/commands/cred-add", json=account)
    assert r.status_code == 200, r.text
    (entry,) = doc_of(d)["roe"]["provided_credentials"]
    assert entry == {"username": "jdoe", "type": "password", "secret_file": "creds/jdoe.password", "role": "buyer",
                     "sharing": "exclusive", "targets": ["10.0.0.5"]}
    held = d / entry["secret_file"]
    assert held.read_text() == "Zr0-hunter2-live" and mode_of(held) == 0o600
    refused = [c.post(f"{ENG}/commands/cred-add", json=x) for x in (
        {"username": "", "secret": "Zr0-hunter2-live"}, {**account, "role": "No role"}, {**account, "type": "ssh-key"})]
    assert [x.status_code for x in refused] == [400, 400, 400]
    m = c.get(f"{ENG}/settings")
    assert [(x["label"], x["role"], x["sharing"]) for x in m.json()["provided"]] == [("jdoe", "buyer", "exclusive")]
    # what is no target is not offered, and a save that names it writes neither the file nor the secret
    assert command(c, "scope-add", section="in", entry="ad_domain:corp.example.com").status_code == 200
    offered = [x["value"] for x in c.get(f"{ENG}/actions/cred-add").json()["targets"]]
    assert "10.0.0.5" in offered and "corp.example.com" not in offered
    before = text_of(d)
    stray = command(c, "cred-add", **{**account, "secret": "Zr0-hunter2-other", "targets": ["corp.example.com"]})
    assert stray.status_code == 409 and "corp.example.com" in stray.json()["error"]
    assert text_of(d) == before and held.read_text() == "Zr0-hunter2-live"
    # a field given empty is taken away, one not given stays
    kept = command(c, "cred-add", username="jdoe", secret="Zr0-hunter2-live")
    assert "jdoe (password), role buyer, sharing exclusive, targets 10.0.0.5" in kept.json()["message"]
    assert doc_of(d)["roe"]["provided_credentials"] == [entry]
    assert command(c, "cred-add", username="jdoe", secret="Zr0-hunter2-live", sharing="", targets=[]).status_code == 200
    assert doc_of(d)["roe"]["provided_credentials"] == [
        {"username": "jdoe", "type": "password", "secret_file": "creds/jdoe.password", "role": "buyer"}]
    pages = [r, *refused, stray, m, c.get(f"{ENG}/actions/cred-add"), c.get(f"{ENG}/edit/engagement")]
    assert "hunter2" not in "".join(x.text for x in pages) + (root / ".audit.jsonl").read_text()


def test_the_brief_is_read_sentence_by_sentence_with_where_each_went(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    rate, shop = "At most 5 requests per second.", "The shop sells shoes."
    assert c.post(f"{ENG}/edit/brief", json={"text": f"# Rules\n{rate} {shop}\n"}).status_code == 200
    never = c.get(f"{ENG}/settings/brief").json()
    assert (never["state"], [x["text"] for x in never["lines"]]) == ("never", ["Rules", rate, shop])
    texts = IN.to_read(d, load_engagement(d))
    IN.mark(d, brief=IN.sha256_of(texts.brief), read=texts.stamp)
    with EventStore(d) as st:
        st.apply({"kind": "setting.set", "key": "roe.rate_limit_rps", "value": 5, "source": "intake", "sentences": {rate: []}})
    at = last_seq(d)
    shown = c.get(f"{ENG}/settings/brief").json()
    assert shown.pop("count").startswith("1 of 2 ")
    assert shown == {"state": "read", "due": False, "lines": [
        {"level": 1, "text": "Rules", "marks": [], "alone": False, "names": False},
        {"level": 0, "text": rate, "alone": False, "names": False, "marks": [
            {"kind": "setting", "id": "roe.rate_limit_rps", "value": 5, "readers": "every", "rows": [], "lapsed": None, "held": "code"}]},
        {"level": 0, "text": shop, "marks": [], "alone": True, "names": False}]}
    assert last_seq(d) == at and c.post(f"{ENG}/settings/brief", json={}).status_code == 405             # it only reads


def test_the_model_lists_what_keeps_the_engagement_from_running(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    with_provided_credential(d)
    problems = c.get(f"{ENG}/settings").json()["problems"]
    assert any("jdoe" in p and "creds/jdoe.password" in p for p in problems)


def test_the_vpn_is_uploaded_through_the_registry_as_multipart_and_stays_private(tmp_path):
    c, root, d = seeded_client(tmp_path, browser=True)
    r = c.post(f"{ENG}/commands/pod-vpn", files={"config": ("lab.ovpn", b"client\nremote 10.10.10.10 1194\n"),
                                                  "auth": ("lab.auth", b"user\nhunter2\n")})
    assert r.status_code == 200 and r.json()["ok"] is True
    vpn = d / "vpn"
    assert mode_of(vpn) == 0o700 and mode_of(vpn / "lab.ovpn") == 0o600 and mode_of(vpn / "lab.auth") == 0o600
    assert (doc_of(d)["pod"]["vpn"], doc_of(d)["pod"]["vpn_auth"]) == ("vpn/lab.ovpn", "vpn/lab.auth")
    rows = {v["key"]: v for v in c.get(f"{ENG}/settings").json()["vpn"]}
    assert (rows["pod.vpn"]["value"], rows["pod.vpn"]["set"]) == ("vpn/lab.ovpn", True)
    assert "hunter2" not in (root / ".audit.jsonl").read_text() and "10.10.10.10" not in (root / ".audit.jsonl").read_text()
    assert c.post(f"{ENG}/commands/reset", json={"key": "pod.vpn"}).status_code == 200
    assert not {v["key"]: v for v in c.get(f"{ENG}/settings").json()["vpn"]}["pod.vpn"]["set"]
    r = c.post(f"{ENG}/commands/pod-vpn", files={"config": ("notes.txt", b"not a vpn config")})
    assert r.status_code == 400 and ".ovpn or .conf" in r.json()["error"] and not (vpn / "notes.txt").exists()
    assert c.post(f"{ENG}/commands/pod-vpn", json={}).status_code == 400                                 # no file at all


def test_archive_and_delete_wait_on_their_confirmations_and_an_archived_engagement_has_no_settings(tmp_path):
    c, root, d = seeded_client(tmp_path, browser=True)
    live_heartbeat(d, "running")
    m = c.get(f"{ENG}/settings").json()
    assert m["a"]["archive"]["available"] is False and "coordinator" in m["a"]["archive"]["reason"]     # refused while a run is live
    assert m["a"]["delete"]["available"] is False and m["a"]["delete"]["reason"]
    assert command(c, "archive", confirm="yes").status_code == 409 and d.exists()
    r = command(c, "delete", confirm="box1", remove_pod=False)
    assert r.status_code == 409 and r.json()["ok"] is False and d.exists()
    live_heartbeat(d, "stopped")
    m = c.get(f"{ENG}/settings").json()
    assert m["a"]["archive"]["available"] and m["a"]["archive"]["typed"] == "box1" and m["a"]["delete"]["typed"] == "box1"
    assert m["a"]["delete"]["available"] and not m["a"]["archive"]["reason"] and not m["a"]["delete"]["reason"]
    assert command(c, "archive").status_code == 428 and d.exists()
    r = command(c, "archive", confirm="yes")
    assert r.status_code == 200 and r.json()["redirect"] == {"page": "/"} and not d.exists()
    archived = next((root / "_archive" / "labs").iterdir()).name
    assert archived.startswith("box1@")
    assert c.get(f"{ENG}/settings").status_code == c.get(f"{ENG}/settings/brief").status_code == 404
    for url in (f"/api/e/labs/{archived}/settings", f"/api/e/labs/{archived}/edit/brief"):
        assert c.get(url).status_code == 404, url
    assert c.post(f"/api/e/labs/{archived}/edit/brief", json={"text": "changed\n"}).status_code == 404
    assert not (root / "_archive" / "labs" / archived / "brief.md").read_text().startswith("changed")


def test_the_tab_has_a_row_for_every_setting_the_type_takes_with_its_origin_and_none_for_one_it_does_not(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    eff = get_effective(d, cfg=frozen_cfg())
    vpn = {v["key"]: v for v in c.get(f"{ENG}/settings").json()["vpn"]}
    rows = rows_of(c)
    assert set(vpn) == set(VPN_KEYS) and not set(rows) & set(VPN_KEYS)                  # beside the uploader, not a free row
    assert set(rows) | set(vpn) == set(eff.settings)
    for key in eff.settings:
        assert {**rows, **vpn}[key]["set"] == setting_row(eff, key)["set"], key
    not_taken = set(SETTING_KEYS) - set(eff.settings)                                   # the settings a lab does not take
    assert not_taken and not not_taken & (set(rows) | set(vpn))                          # and its tab has no row for them
    assert command(c, "set", key="roe.allowed", value="web, ad").status_code == 200
    row = rows_of(c)["roe.allowed"]
    assert (row["value"], row["origin"], row["set"]) == (["web", "ad"], "engagement", True)
    assert command(c, "reset", key="roe.allowed").status_code == 200
    assert "allowed" not in (doc_of(d).get("roe") or {})
    row = rows_of(c)["roe.allowed"]
    assert (row["value"], row["set"]) == ([], False)


def test_a_bug_bounty_tab_lists_its_deliverable_and_rules_rows_in_order_and_writes_them_as_lists_and_pairs(tmp_path):
    c, _root, d = bounty_client(tmp_path, browser=True)
    eng = "/api/e/bugbounty/prog"
    m = c.get(f"{eng}/settings").json()
    keys = [i["key"] for g in m["nav"] for i in g["items"]]
    assert keys.index("roe") < keys.index("deliverable") < keys.index("models")             # its own group, after the rules
    group = {g["id"]: g for g in m["groups"]}
    assert [r["key"] for r in group["deliverable"]["cards"][0]["rows"]] == ["deliverable.platform", "deliverable.min_severity"]
    terms = [r["key"] for r in group["roe"]["cards"][0]["rows"]]
    assert terms[terms.index("admission") + 1] == "roe.depth" and "roe.ineligible" in terms          # the two are checked together
    rows = rows_of(c, eng)
    login = rows["roe.login_check"]
    assert login["value"] is None and [(f["name"], f["required"]) for f in login["control"]["fields"]] == [
        ("url", True), ("username_field", False), ("password_field", False), ("success", True)]
    assert rows["deliverable.platform"]["control"]["choices"] == list(get_args(Platform))
    assert rows["deliverable.min_severity"]["control"]["choices"] == list(SEVERITIES)
    assert (rows["deliverable.platform"]["default"], rows["deliverable.min_severity"]["default"]) == ("generic", "low")
    after = last_seq(d)
    r = c.post(f"{eng}/commands/set", json={"key": "deliverable.platform=yeswehack", "value": "deliverable.min_severity=medium"})
    assert r.status_code == 200 and doc_of(d)["deliverable"] == {"platform": "yeswehack", "min_severity": "medium"}
    assert sorted(setting_events(d, after)) == ["deliverable.min_severity", "deliverable.platform"]        # one per key
    row = rows_of(c, eng)["deliverable.platform"]
    assert (row["value"], row["set"]) == ("yeswehack", True)
    r = c.post(f"{eng}/commands/set", json={"key": "roe.ineligible", "value": "self-XSS, missing security headers"})
    assert r.status_code == 200 and doc_of(d)["roe"]["ineligible"] == ["self-XSS", "missing security headers"]    # a list
    assert rows_of(c, eng)["roe.ineligible"]["value"] == ["self-XSS", "missing security headers"]
    before = text_of(d)
    r = c.post(f"{eng}/commands/set", json={"key": "deliverable.platform", "value": "intigriti"})           # not a platform
    assert r.status_code == 409 and r.json()["ok"] is False and text_of(d) == before


def test_a_models_edit_is_one_set_with_one_ledger_event_per_changed_key_and_an_unchanged_value_records_nothing(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    rows = rows_of(c)
    chain = rows["roles.handler.fallback"]["value"]                                            # the page starts from the one in force
    assert chain and not rows["roles.handler.fallback"]["set"] and not rows["roles.handler.binding"]["set"]
    assert {x["value"] for x in rows["roles.handler.binding"]["candidates"]} == set(frozen_cfg()["bindings"])
    after = last_seq(d)
    r = command(c, "set", key="roles.handler.binding=opus", value="roles.scout.fallback=glm, sonnet")
    assert r.status_code == 200
    assert sorted(setting_events(d, after)) == ["roles.handler.binding", "roles.scout.fallback"]      # one per changed key
    assert doc_of(d)["roles"] == {"handler": {"binding": "opus"}, "scout": {"fallback": ["glm", "sonnet"]}}
    row = rows_of(c)["roles.handler.binding"]
    assert (row["value"], row["origin"], row["set"]) == ("opus", "engagement", True)
    after = last_seq(d)
    r = command(c, "set", key="", value="", reset="roles.handler.binding")
    assert setting_events(d, after) == ["roles.handler.binding"]
    assert doc_of(d)["roles"] == {"scout": {"fallback": ["glm", "sonnet"]}}
    after = last_seq(d)
    r = command(c, "set", key="roles.scout.fallback=glm, sonnet", value="")
    assert r.status_code == 200 and "unchanged" in r.json()["message"] and setting_events(d, after) == []
    # an inherited chain is extended by appending and the whole ordered list is written; an empty chain is written as such
    after = last_seq(d)
    r = command(c, "set", key=f"roles.handler.fallback={json.dumps([*chain, 'sonnet'])}", value="roles.reporter.fallback=[]")
    assert r.status_code == 200
    assert doc_of(d)["roles"]["handler"] == {"fallback": [*chain, "sonnet"]} and doc_of(d)["roles"]["reporter"] == {"fallback": []}
    assert sorted(setting_events(d, after)) == ["roles.handler.fallback", "roles.reporter.fallback"]


@pytest.mark.parametrize("key, value, held", [
    ("roe.auto_approve", ["noise", "scope"], None), ("roe.auto_approve", [], None), ("pod.caps", ["NET_ADMIN", "SYS_PTRACE"], None),
    ("roe.blackout", [{"start": "2026-10-12T08:00Z", "end": "2026-10-12T18:00Z"}, {"start": "2026-10-13T08:00Z"}],
     [{"start": "2026-10-12T08:00:00Z", "end": "2026-10-12T18:00:00Z"}, {"start": "2026-10-13T08:00:00Z"}]),
    ("roe.allowed", ["No scan, ever.", "web"], None),
    ("roe.refused", [{"step": "crack"}, {"step": "noise", "sentence": "No load."}], [{"step": "crack", "sentence": ""}, {"step": "noise", "sentence": "No load."}]),
    ("roe.login_check", {"url": "http://10.0.0.5/login", "success": "Sign out"},
     {"url": "http://10.0.0.5/login", "success": "Sign out", "username_field": "username", "password_field": "password"}),
])
def test_a_value_picked_on_the_page_reads_back_as_it_was_picked(tmp_path, key, value, held):
    """The page sends a value as JSON; engagement.yaml holds it in its own form and the page reads it back from there."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    r = command(c, "set", key=f"{key}={json.dumps(value)}", value="budgets.target_budget=5")
    assert r.status_code == 200, r.text
    section, name = key.split(".")
    assert doc_of(d)[section][name] == (held or value) and doc_of(d)["budgets"] == {"target_budget": 5}
    assert (rows_of(c)[key]["value"], rows_of(c)[key]["set"]) == (held or value, True)


def test_the_scans_that_never_run_are_picked_from_every_pipeline_by_what_it_does(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    row = rows_of(c)["roe.scan.never"]
    offered = {x["value"]: x["label"] for x in row["candidates"]}
    assert offered == {n: p.words for n, p in load_pipelines().items()}
    assert (row["control"]["kind"], row["control"]["of"], row["value"], row["set"]) == ("list", ["pipeline"], [], False)
    assert command(c, "set", key='roe.scan.never=["ext-ports", "ext-tls"]', value="").status_code == 200
    assert doc_of(d)["roe"]["scan"] == {"never": ["ext-ports", "ext-tls"]} and rows_of(c)["roe.scan.never"]["value"] == ["ext-ports", "ext-tls"]
    bad = command(c, "set", key="roe.scan.never=ext-port", value="")
    assert bad.status_code == 409 and "'ext-port' is no pipeline" in bad.json()["error"] and "ext-ports" in bad.json()["error"]


def test_a_role_override_is_one_locked_write_with_the_header_a_private_mode_and_a_ledger_record(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    (d / "engagement.yaml").chmod(0o644)
    after = last_seq(d)
    r = command(c, "set", key="roles.handler.binding", value="opus")
    assert r.status_code == 200 and r.json()["ok"] is True
    text = text_of(d)
    assert text.startswith("# magi engagement") and mode_of(d / "engagement.yaml") == 0o600
    assert yaml.safe_load(text)["roles"] == {"handler": {"binding": "opus"}}
    with EventStore(d) as st:
        rec = [e for e in st.log.events(after) if e["kind"] == "setting.set"]
    assert [(e["key"], e["value"], e["origin"], e["source"], e["actor"]) for e in rec] == [
        ("roles.handler.binding", "opus", "engagement", "web", "operator")]
    assert rows_of(c)["roles.handler.binding"]["value"] == "opus"
    bad = command(c, "set", key="roles.handler.binding", value="ghost")
    assert bad.status_code == 409 and "roles.handler.binding" in bad.json()["error"] and text_of(d) == text
    assert command(c, "reset", key="roles.handler.binding").status_code == 200       # back to harness.yaml
    assert "roles" not in doc_of(d)


def test_a_set_reaches_engagement_yaml_and_the_ledger_s_control_state_and_a_refused_value_names_its_key(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    for key, value in (("budgets.max_concurrent_handlers", "3"), ("budgets.max_cost_usd", "12.5")):
        r = command(c, "set", key=key, value=value)
        assert r.status_code == 200 and r.json()["ok"] is True
    with EventStore(d) as st:
        ctl = st.state["control"]
    assert (ctl["max_concurrent_handlers"], ctl["max_cost_usd"]) == (3, 12.5)
    assert doc_of(d)["budgets"] == {"max_concurrent_handlers": 3, "max_cost_usd": 12.5}
    before = text_of(d)
    r = command(c, "set", key="budgets.max_handlers_per_host", value="0")
    assert r.status_code == 409 and "budgets.max_handlers_per_host" in r.json()["error"] and text_of(d) == before
    assert command(c, "set", key="nope.setting", value="1").status_code == 409       # no such setting
    assert command(c, "set", key="", value="1").status_code == 400                   # nothing named at all
    assert text_of(d) == before


def test_the_mode_set_in_the_settings_is_what_the_header_the_index_and_the_ledger_show(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)

    def views() -> list[str]:                        # the header's mode and that of box1's line in the index
        return [c.get(ENG).json()["status"]["mode"], index_lines(c)["box1"]["mode"]]
    row = rows_of(c)["mode"]
    assert row["confirm"] is True and row["set"] is False and views() == ["ctf", "ctf"]    # the type default: nothing to reset
    assert command(c, "set", key="mode", value="supervised").status_code == 428     # refused until confirmed
    assert "mode" not in doc_of(d) and views() == ["ctf", "ctf"]
    r = command(c, "set", key="mode", value="supervised", confirm="yes")
    assert r.status_code == 200 and doc_of(d)["mode"] == "supervised"
    with EventStore(d) as st:
        assert st.state["engagement"]["mode"] == "supervised"
    assert views() == ["supervised", "supervised"]
    row = rows_of(c)["mode"]
    assert (row["value"], row["set"]) == ("supervised", True)
    assert command(c, "reset", key="mode").status_code == 428 and doc_of(d)["mode"] == "supervised"
    assert command(c, "reset", key="mode", confirm="yes").status_code == 200
    assert "mode" not in doc_of(d) and views() == ["ctf", "ctf"]                  # back to the lab type's default


def test_a_save_reports_what_it_changed_and_one_with_nothing_to_change_or_a_refused_one_reports_none(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    r = command(c, "set", key="budgets.max_concurrent_handlers", value="4")
    assert r.status_code == 200 and "budgets.max_concurrent_handlers" in r.json()["message"] and "unchanged" not in r.json()["message"]
    text = text_of(d)
    assert "max_concurrent_handlers: 4" in text
    r = command(c, "set", key="budgets.max_concurrent_handlers", value="4")
    assert r.status_code == 200 and "unchanged" in r.json()["message"] and text_of(d) == text         # nothing to save
    r = command(c, "set", key="budgets.target_budget", value="many")
    assert r.status_code == 409 and text_of(d) == text                                                # refused
    r = c.post(f"{ENG}/edit/engagement", json={"base": text_of(d), "text": text.replace("max_concurrent_handlers: 4", "max_concurrent_handlers: 5")})
    assert r.status_code == 200 and r.json()["deltas"] and doc_of(d)["budgets"]["max_concurrent_handlers"] == 5
    saved = text_of(d)
    r = c.post(f"{ENG}/edit/engagement", json={"base": text_of(d), "text": saved})
    assert r.status_code == 200 and r.json()["deltas"] == [] and text_of(d) == saved                  # nothing changed
    doc = doc_of(d)
    doc["mode"] = "supervised"
    r = c.post(f"{ENG}/edit/engagement", json={"base": text_of(d), "text": yaml.safe_dump(doc)})
    assert r.status_code == 200 and doc_of(d)["mode"] == "supervised"


def test_the_pod_card_offers_remove_only_beside_an_existing_pod_and_the_vpn_is_not_a_free_row(tmp_path, monkeypatch):
    c, _root, d = seeded_client(tmp_path, browser=True, agent_factory=FakeAgent())
    pod_status_is(monkeypatch, {"status": "absent"})
    frag = c.get(f"{ENG}/frags/pod").json()
    assert frag["pod"]["status"] == "absent" and frag["a"]["pod-remove"]["available"] is False   # no pod: nothing to remove
    assert frag["a"]["pod-vpn"]["available"] is True and frag["up_cmd"] == f"magi pod up -d {d}"
    pod_status_is(monkeypatch, {"status": "exited", "container": "exegol-box1"})                 # an existing pod: remove and recreate
    frag = c.get(f"{ENG}/frags/pod").json()
    remove = frag["a"]["pod-remove"]
    assert frag["pod"]["container"] == "exegol-box1" and remove["available"] is True and remove["confirm"] == "confirm"
    m = c.get(f"{ENG}/settings").json()
    pod = next(g for g in m["groups"] if g["id"] == "pod")
    assert not {"pod.vpn", "pod.vpn_auth"} & {r["key"] for r in pod["cards"][0]["rows"]} and pod["cards"][0]["rows"][0]["key"] == "pod.network"
    assert [v["key"] for v in m["vpn"]] == ["pod.vpn", "pod.vpn_auth"]                            # set by upload, shown beside it


def test_what_a_standing_gateway_goes_by_is_told_as_its_own_and_every_other_pod_setting_as_the_next_pods(tmp_path, monkeypatch):
    c, _root, d = seeded_client(tmp_path, browser=True, agent_factory=FakeAgent())
    pod_status_is(monkeypatch, {"status": "running", "container": "exegol-box1"})

    def vpn(name: str) -> str:
        r = c.post(f"{ENG}/commands/pod-vpn", files={"config": (name, b"client\nremote 10.10.10.10 1194\n")})
        assert r.status_code == 200, r.text
        return r.json()["message"]

    def told() -> tuple[bool, dict[str, str]]:
        m = c.get(f"{ENG}/settings").json()
        rows = [*(r for g in m["groups"] for card in g["cards"] for r in card["rows"]), *m["vpn"]]
        return c.get(f"{ENG}/frags/pod").json()["gateway_follows"], {
            r["key"]: r["mark"]["taken"] for r in rows if r["mark"] and r["key"].startswith("pod.")}
    for key, value in (("pod.gateway_tls", "all"), ("pod.gateway_unopened", "mtls.example.com"), ("pod.ports", "8080:80"),
                       ("pod.memory", "16g")):
        assert command(c, "set", key=key, value=value).status_code == 200
    assert "when the pod is (re)created" in vpn("lab.ovpn")
    follows, taken = told()
    assert not follows and taken.pop("pod.memory") == "up" and set(taken.values()) == {"pod"}
    assert command(c, "set", key="pod.gateway", value="record").status_code == 200
    assert told() == (False, taken | {"pod.gateway": "pod", "pod.memory": "up"})                     # asked for, and none stands
    standing(d, 0, "record")
    follows, taken = told()
    assert follows and taken == {"pod.ports": "pod", "pod.memory": "up", "pod.gateway": "gateway", "pod.gateway_tls": "gateway",
                                 "pod.gateway_unopened": "gateway", "pod.vpn": "gateway"}
    assert "changes over to it within seconds" in vpn("other.ovpn") and "once that ends" in vpn("other.ovpn")


def test_the_pod_fragment_reads_as_unavailable_with_the_reason_when_docker_is_unreachable(tmp_path, monkeypatch):
    from docker.errors import DockerException

    import docker

    def unreachable(**_kwargs):
        raise DockerException("Error while fetching server API version: connection refused")

    monkeypatch.setattr(docker, "from_env", unreachable)
    c, _root, _d = seeded_client(tmp_path, browser=True)
    r = c.get(f"{ENG}/frags/pod")
    assert r.status_code == 200
    frag = r.json()
    assert frag["pod"]["status"] == "docker unavailable" and "connection refused" in frag["pod"]["error"]
    assert frag["a"]["pod-up"]["slug"] == "pod-up"


def test_the_pod_fragment_carries_only_its_own_engagements_host_agent_job(tmp_path):
    """A job is an engagement's only when its directory is a whole argument of the command: box1 never carries box10's."""
    root, _d = seed_engagement(tmp_path)
    new_engagement(root / "labs" / "box10", "box10", "lab")
    job = pod_job(root / "labs" / "box10", id="j10", output="creating box10")
    c = signed_in(root, agent_factory=FakeAgent(listed=[job]))
    assert c.get(f"{ENG}/frags/pod").json()["job"] is None
    own = c.get("/api/e/labs/box10/frags/pod").json()["job"]
    assert own["id"] == "j10" and "creating box10" in own["output"]


def test_the_audit_line_of_a_set_and_a_reset_keeps_the_setting_key_and_a_secret_is_redacted_wherever_it_is_posted(tmp_path):
    c, root, _d = seeded_client(tmp_path, browser=True, token="s3cret")
    login(c)
    key = "budgets.max_concurrent_handlers"
    c.post(f"{ENG}/commands/set", json={"key": key, "value": "2"})
    c.post(f"{ENG}/commands/reset", json={"key": key})
    c.post(f"{ENG}/commands/cred-add", json={"creds": "admin:hunter2"})
    version = c.get("/api/settings/budgets").json()["version"]
    assert c.post("/api/settings/budgets", json={"fields": {"api_key": "sk-live-abc"}, "version": version}).status_code == 400   # not an input of the page
    assert c.post("/api/settings/budgets", json={"fields": {"budgets.max_cost_usd": "lots"}, "version": version}).status_code == 422
    lines = audit_lines(root)
    for slug in ("set", "reset"):
        assert next(x for x in lines if x["path"] == f"{ENG}/commands/{slug}")["form"]["key"] == key
    assert next(x for x in lines if x["path"] == "/login")["form"]["token"].startswith("[redacted")
    assert next(x for x in lines if x["path"] == f"{ENG}/commands/cred-add")["form"]["creds"].startswith("[redacted")
    saves = [x["form"] for x in lines if x["path"] == "/api/settings/budgets"]
    assert saves[0]["fields.api_key"].startswith("[redacted")                       # a secret-named input, redacted by its own name
    assert saves[1]["fields.budgets.max_cost_usd"] == "lots"                         # a plain one stays readable
    trail = json.dumps(lines)
    assert "s3cret" not in trail and "hunter2" not in trail and "sk-live-abc" not in trail


# ---------------------------------------------------------------- the raw editors
def test_the_engagement_editor_twin_refuses_what_every_reader_of_the_file_refuses_and_writes_nothing(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    before = text_of(d)
    assert c.get(f"{ENG}/edit/engagement").json() == {"which": "engagement", "text": before}

    def refused(doc, *, as_text: str | None = None) -> list[str]:
        r = c.post(f"{ENG}/edit/engagement", json={"base": text_of(d), "text": yaml.safe_dump(doc) if as_text is None else as_text})
        assert r.status_code == 422 and r.json()["ok"] is False and r.json()["problems"], r.text
        assert text_of(d) == before
        problems = r.json()["problems"]                              # the client's one error path carries them in `error`
        assert r.json()["error"].splitlines() == [f"engagement.yaml not saved: {len(problems)} problem(s)",
                                                  *(" ".join(p.split()) for p in problems)]
        return r.json()["problems"]
    doc = doc_of(d)
    doc.setdefault("roe", {})["provided_credentials"] = [{"username": "jdoe", "secret_file": "creds/jdoe.password"}]
    assert any("jdoe" in p and "creds/jdoe.password" in p
              for p in refused(doc))                                                  # a credential whose secret file is missing
    assert not (d / "creds" / "jdoe.password").exists()
    doc = doc_of(d)
    doc["scope"] = {**doc.get("scope", {}), "in": []}
    assert any("scope.in is empty" in p for p in refused(doc))                        # a cross-check with the profiles
    doc = doc_of(d)
    doc["roles"] = {"reviewer": {"binding": "no-such-binding"}}
    assert any("roles.reviewer.binding" in p and "no-such-binding" in p for p in refused(doc))      # an override harness.yaml cannot apply
    assert refused({}, as_text="- not\n- a mapping\n") == ["engagement.yaml: not a mapping"]
    assert refused({}, as_text="slug: [box1\n")                                       # YAML that does not parse
    doc = doc_of(d)
    doc["work"] = "nope"
    assert refused(doc)                                                               # a model that does not validate


def test_the_engagement_editor_twin_writes_through_the_locked_writer_and_the_ledger_records_what_it_changed(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    (d / "engagement.yaml").chmod(0o644)
    doc = doc_of(d)
    doc["budgets"] = {"target_budget": 3}
    doc["scope"]["in"].append({"kind": "host", "value": "10.0.0.9"})
    doc["roles"] = {"reviewer": {"binding": "opus"}}
    r = c.post(f"{ENG}/edit/engagement", json={"base": text_of(d), "text": "# operator note\n" + yaml.safe_dump(doc)})
    assert r.status_code == 200 and r.json()["ok"] is True and r.json()["deltas"]
    assert text_of(d).startswith("# magi engagement") and mode_of(d / "engagement.yaml") == 0o600
    assert r.json()["text"] == text_of(d)                                             # the file as it is now
    with EventStore(d) as st:
        assert st.state["control"]["target_budget"] == 3 and st.verify()
        src = {(e["kind"], e.get("key") or e.get("value"), e["source"]) for e in st.log.events() if e["kind"] in ("setting.set", "scope.add")}
    assert {("setting.set", "budgets.target_budget", "web editor"), ("setting.set", "roles.reviewer.binding", "web editor"),
            ("scope.add", "10.0.0.9", "operator")} <= src
    assert [x["id"] for x in c.get(f"{ENG}/settings").json()["scope_in"]] == ["host:10.0.0.5", "host:10.0.0.9"]


def test_the_brief_editor_twin_replaces_the_file_whole_and_private(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    assert c.get(f"{ENG}/edit/brief").json() == {"which": "brief", "text": (d / "brief.md").read_text()}
    (d / "brief.md").chmod(0o644)
    r = c.post(f"{ENG}/edit/brief", json={"text": "# new brief\n"})
    assert r.status_code == 200 and r.json()["ok"] is True and r.json()["text"] == "# new brief\n"
    assert (d / "brief.md").read_text() == "# new brief\n" and mode_of(d / "brief.md") == 0o600
    assert c.get(f"{ENG}/edit/nope").status_code == 404                               # only the two engagement files
    assert c.post(f"{ENG}/edit/nope", json={"text": "x"}).status_code == 404
    assert c.post(f"{ENG}/edit/brief", json={"nope": 1}).status_code == 400 and (d / "brief.md").read_text() == "# new brief\n"
    assert c.post(f"{ENG}/edit/brief", content=b"not json", headers={"Content-Type": "application/json"}).status_code == 400


def test_an_editor_s_audit_line_records_the_length_of_the_text_and_not_the_text(tmp_path):
    """An editor's text may hold a credential: the audit line of its save records only its length, however short the
    text and whatever the outcome."""
    c, root, d = seeded_client(tmp_path, browser=True)
    brief = "admin / Zr0-hunter2!"                                  # 20 characters, a credential in them
    assert len(brief) == 20 and c.post(f"{ENG}/edit/brief", json={"text": brief}).status_code == 200
    line = next(a for a in audit_lines(root) if a["path"] == f"{ENG}/edit/brief")
    assert line["engagement"] == "labs/box1" and line["outcome"] == "ok"
    assert re.fullmatch(r"\[\d+ chars\]", line["form"]["text"])
    version = c.get("/api/settings/raw").json()["version"]
    for path, read in ((f"{ENG}/edit/engagement", {"base": text_of(d)}), ("/api/settings/raw", {"version": version})):
        assert c.post(path, json={"text": brief, **read}).status_code == 422, path      # not a mapping: refused, audited all the same
    assert {a["path"]: (a["outcome"], a["form"]) for a in audit_lines(root)} == {
        f"{ENG}/edit/brief": ("ok", {"text": "[20 chars]"}),
        f"{ENG}/edit/engagement": ("refused", {"text": "[20 chars]", "base": f"[{len(text_of(d))} chars]"}),
        "/api/settings/raw": ("refused", {"text": "[20 chars]", "version": f"[{len(version)} chars]"})}
    assert "hunter2" not in (root / ".audit.jsonl").read_text()


# ---------------------------------------------------------------- the editor's lock and the audit's secret names
def test_a_write_landing_after_the_editor_s_read_is_not_overwritten_by_its_save(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    read = c.get(f"{ENG}/edit/engagement").json()["text"]
    landed = read + "# hand edit\n"
    (d / "engagement.yaml").write_text(landed)                                         # a hand edit after the read
    mine = read + "# my edit\n"
    r = c.post(f"{ENG}/edit/engagement", json={"text": mine, "base": read})
    assert r.status_code == 409 and r.json()["stale"] is True and text_of(d) == landed
    r = c.post(f"{ENG}/edit/engagement", json={"text": landed + "budgets: {max_concurrent_handlers: 6}\n",
                                               "base": landed})
    assert r.status_code == 200 and doc_of(d)["budgets"]["max_concurrent_handlers"] == 6


def test_the_web_editor_and_the_locked_cli_writer_accept_and_refuse_the_same_documents(tmp_path):
    from magi.engagement.loader import EngagementError, edit_engagement
    c, _root, d = seeded_client(tmp_path, browser=True)
    ok = doc_of(d)
    ok["budgets"] = {"max_concurrent_handlers": 5}
    bad = doc_of(d)
    bad["work"] = "nope"
    for doc, accepted in ((ok, True), (bad, False)):
        before = text_of(d)
        r = c.post(f"{ENG}/edit/engagement", json={"text": yaml.safe_dump(doc), "base": before})
        assert (r.status_code == 200) is accepted
        after_web = text_of(d)
        (d / "engagement.yaml").write_text(before)
        try:
            with edit_engagement(d, cfg=frozen_cfg(), source="operator") as ed:
                ed.doc = doc
            cli = True
        except EngagementError:
            cli = False
        assert cli is accepted and (after_web != before) is accepted
        (d / "engagement.yaml").write_text(before)


def test_a_pwd_field_is_redacted_in_the_audit_and_a_plain_field_is_not():
    from magi.web.audit import redact_form
    out = redact_form([("pwd", "hunter2"), ("PWD", "hunter2"), ("db_pwd", "hunter2"), ("title", "hello")],
                      f"{ENG}/steer")
    assert out == {"pwd": "[redacted 7 chars]", "PWD": "[redacted 7 chars]", "db_pwd": "[redacted 7 chars]", "title": "hello"}


def test_an_engagement_save_without_the_text_it_was_read_from_is_refused_and_writes_nothing(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    before = text_of(d)
    r = c.post(f"{ENG}/edit/engagement", json={"text": before + "# note\n"})
    assert r.status_code == 400 and "base" in r.text and text_of(d) == before
