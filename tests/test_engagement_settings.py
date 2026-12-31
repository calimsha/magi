
import json
import re

import pytest
from fixtures.engyaml import amend_engagement, doc_of, edit_doc, new_engagement, text_of
from fixtures.frozen import frozen_cfg
from fixtures.perms import mode_of as _mode
from fixtures.profiles import profiles, work_doc
from pydantic import ValidationError

from magi.engagement.browsers import pick
from magi.engagement.loader import (
    EngagementError,
    load_engagement,
    load_owner,
    sync_ledger,
    validate_engagement,
)
from magi.engagement.models import ScanPolicy
from magi.engagement.profile import scan_in_force
from magi.engagement.settings import (
    SETTING_KEYS,
    SettingError,
    change_settings,
    get_effective,
    reset_setting,
    spec,
)
from magi.exec.scope import ScopeCheck
from magi.state import EventStore, Refused
from magi.state.fold.control import recorded_settings


# ---------------------------------------------------------------- settings: resolver, API, ledger record
def _client(tmp_path, mode=None):
    """A client engagement on a harness whose budgets set a cost ceiling (the harness layer)."""
    cfg = frozen_cfg()
    cfg["budgets"]["max_cost_usd"] = 30
    d = new_engagement(tmp_path / "acme", "acme", "client", mode=mode, scope=[{"kind": "host", "value": "10.0.0.5"}],
                       cfg=cfg)
    return d, cfg, EventStore(d)


def _setting_events(s, after=0):
    """The settings the ledger recorded after `after`, by key: (key, value, origin, source)."""
    sets = [e for e in s.log.events(after) if e["kind"] == "setting.set"]
    return sorted(((e["key"], e["value"], e["origin"], e["source"]) for e in sets), key=lambda t: t[0])


def test_settings_carry_their_provenance_and_reset_restores_the_default(tmp_path):
    d, cfg, s = _client(tmp_path)
    eff = get_effective(d, cfg)
    assert set(eff.settings) == {k for k in SETTING_KEYS if not spec(k).per_finding}       # bugbounty's only
    assert (eff.get("mode").value, eff.get("mode").origin) == ("supervised", "owner")                  # client default_mode
    assert (eff.get("scope.unknown_hosts").value, eff.get("scope.unknown_hosts").origin) == ("gate", "owner")
    assert (eff.max_cost_usd, eff.get("budgets.max_cost_usd").origin) == (30.0, "harness")
    assert (eff.cost_unit_usd, eff.get("budgets.cost_unit_usd").origin) == (30.0, "harness")         # the ceiling by default
    assert (eff.get("roles.handler.binding").value, eff.get("roles.handler.binding").origin) == (cfg["roles"]["handler"]["binding"], "harness")
    assert s.state["control"]["max_cost_usd"] == 30.0                                                 # recorded at creation
    seq = s.state["last_seq"]
    change_settings(d, s, {"budgets.max_concurrent_handlers": "3"}, source="cli", cfg=cfg)
    assert _setting_events(s, seq) == [("budgets.max_concurrent_handlers", 3, "engagement", "cli")]
    change_settings(d, s, {"mode": "auto"}, source="cli", cfg=cfg)
    change_settings(d, s, {"roles.handler.binding": "opus"}, source="cli", cfg=cfg)
    change_settings(d, s, {"roe.rate_limit_rps": "2.5"}, source="cli", cfg=cfg)
    eff = get_effective(d, cfg)
    for key, value in (("mode", "auto"), ("budgets.max_concurrent_handlers", 3), ("roles.handler.binding", "opus"), ("roe.rate_limit_rps", 2.5)):
        got = eff.get(key)
        assert (got.value, got.origin) == (value, "engagement"), key
    assert eff.get("budgets.max_concurrent_handlers").default == 2 and eff.cfg["roles"]["handler"]["binding"] == "opus"
    assert (s.state["engagement"]["mode"], s.state["control"]["max_concurrent_handlers"]) == ("auto", 3)
    for key in ("mode", "budgets.max_concurrent_handlers", "roles.handler.binding", "roe.rate_limit_rps"):
        reset_setting(d, s, key, source="cli", cfg=cfg)
    eff = get_effective(d, cfg)
    assert [(eff.get(k).value, eff.get(k).origin) for k in ("mode", "budgets.max_concurrent_handlers", "roe.rate_limit_rps")] == [
        ("supervised", "owner"), (2, "harness"), (None, "harness")]
    assert eff.cfg is cfg                                                                            # no role override left
    doc = doc_of(d)
    assert "mode" not in doc and "budgets" not in doc and "roles" not in doc and "roe" not in doc
    assert (s.state["engagement"]["mode"], s.state["control"]["max_concurrent_handlers"]) == ("supervised", 2)
    n = len(s.log.events())
    reset_setting(d, s, "mode", cfg=cfg)  # already the default
    assert len(s.log.events()) == n
    change_settings(d, s, {"roe.proof_floor": "medium"}, cfg=cfg)
    got = get_effective(d, cfg).get("roe.proof_floor")
    assert (got.value, got.origin, got.default) == ("medium", "engagement", "high") and load_engagement(d).roe.proof_floor == "medium"
    change_settings(d, s, {"roe.proof_floor": "off"}, cfg=cfg)                             # an explicit `off` beats the work's `high`
    got = get_effective(d, cfg).get("roe.proof_floor")
    assert (got.value, got.origin, got.default) == ("off", "engagement", "high") and load_engagement(d).roe.proof_floor == "off"
    reset_setting(d, s, "roe.proof_floor", cfg=cfg)
    assert get_effective(d, cfg).get("roe.proof_floor").origin == "work"
    assert s.verify() and s.replay()[0] == s.state


def test_a_null_role_in_harness_yaml_reads_as_a_role_with_nothing_set(tmp_path):
    d, cfg, _ = _client(tmp_path)
    cfg["roles"]["confirmer"] = None
    for own, role in (({"fallback": []}, {"binding": None, "fallback": []}),
                      ({"binding": "opus"}, {"binding": "opus", "fallback": []})):
        amend_engagement(d, roles={"confirmer": own})
        assert get_effective(d, cfg).cfg["roles"]["confirmer"] == role, own


def test_an_engagements_handler_chain_holds_for_every_stage_class_over_harness_class_chains(tmp_path):
    from magi.coordinator.policy import binding_chain
    d, cfg, _ = _client(tmp_path)
    cfg["roles"]["handler"]["by_class"] = {"recon": {"binding": "opus", "fallback": ["sonnet"]}}
    assert binding_chain(get_effective(d, cfg).cfg, "handler", "recon") == ["opus", "sonnet"]
    amend_engagement(d, roles={"handler": {"binding": "mistral-large", "fallback": []}})
    eff = get_effective(d, cfg).cfg
    assert [binding_chain(eff, "handler", cls) for cls in ("recon", "review", None)] == [["mistral-large"]] * 3


def test_invalid_settings_are_refused_with_their_key_path_and_change_nothing(tmp_path):
    d, cfg, s = _client(tmp_path)
    before, n = text_of(d), len(s.log.events())
    for key, value in (("budgets.max_concurrent_handlers", "0"), ("budgets.target_budget", "two"),
                       ("budgets.cost_unit_usd", "0"), ("mode", "ctf"), ("roles.handler.binding", "ghost"),
                       ("roles.handler.fallback", "opus, ghost"), ("roe.window", "2026-10-10/2026-10-09"),
                       ("roe.window", "tomorrow"), ("pod.desktop", "maybe"), ("pod.network", ""),
                       ("scope.in", "10.0.0.6")):
        with pytest.raises(SettingError) as e:
            change_settings(d, s, {key: value}, cfg=cfg)
        assert str(e.value).startswith(key), (key, value, str(e.value))
    with pytest.raises(SettingError, match="budgets.max_concurrent_handlers"):          # one bad key: none of them lands
        change_settings(d, s, {"mode": "auto", "budgets.max_concurrent_handlers": "0"}, cfg=cfg)
    assert text_of(d) == before and len(s.log.events()) == n


def test_the_per_finding_settings_are_a_bug_bountys_and_refused_on_any_other_type(tmp_path):
    """The per-finding settings exist only where a type has per-finding reports: elsewhere a change is refused with nothing
    written, and a hand edit keeps the engagement from running."""
    cfg = frozen_cfg()
    d = new_engagement(tmp_path / "prog", "prog", "bugbounty", scope=[{"kind": "host", "value": "10.0.0.5"}], cfg=cfg)
    s = EventStore(d)
    eff = get_effective(d, cfg)
    assert [(eff.get(k).value, eff.get(k).origin) for k in ("deliverable.platform", "deliverable.min_severity")] == [
        ("generic", "harness"), ("low", "harness")]
    seq = s.state["last_seq"]
    change_settings(d, s, {"deliverable.platform": "yeswehack", "deliverable.min_severity": "medium"}, source="cli",
                    cfg=cfg)
    assert _setting_events(s, seq) == [("deliverable.min_severity", "medium", "engagement", "cli"),
                                       ("deliverable.platform", "yeswehack", "engagement", "cli")]
    assert doc_of(d)["deliverable"] == {"platform": "yeswehack", "min_severity": "medium"}
    assert load_engagement(d).deliverable.platform == "yeswehack"
    for key, value in (("deliverable.platform", "intigriti"), ("deliverable.min_severity", "urgent")):
        with pytest.raises(SettingError, match=key):
            change_settings(d, s, {key: value}, cfg=cfg)
    reset_setting(d, s, "deliverable.platform", cfg=cfg)
    assert get_effective(d, cfg).get("deliverable.platform").value == "generic" and s.verify()
    seq = s.state["last_seq"]
    change_settings(d, s, {"roe.ineligible": "self-XSS, missing security headers"}, source="cli", cfg=cfg)
    assert _setting_events(s, seq) == [("roe.ineligible", ["self-XSS", "missing security headers"], "engagement", "cli")]
    assert load_engagement(d).roe.ineligible == ["self-XSS", "missing security headers"]

    d, cfg, s = _client(tmp_path)
    before, n = text_of(d), len(s.log.events())
    assert "roe" not in doc_of(d)
    with pytest.raises(SettingError, match="deliverable.platform"):
        change_settings(d, s, {"deliverable.platform": "hackerone"}, cfg=cfg)
    with pytest.raises(SettingError, match="roe.ineligible"):
        change_settings(d, s, {"roe.ineligible": "self-XSS"}, cfg=cfg)
    with pytest.raises(SettingError, match="deliverable.platform"):
        get_effective(d, cfg).get("deliverable.platform")
    assert text_of(d) == before and len(s.log.events()) == n
    with edit_doc(d) as doc:                                    # a hand edit
        doc["deliverable"] = {"min_severity": "high", "platform": "generic"}
        doc["roe"]["ineligible"] = ["self-XSS"]
    [problem] = validate_engagement(d, frozen_cfg())[-1]
    assert "roe.ineligible" in problem and "deliverable.min_severity" in problem


def test_pod_values_the_host_agent_refuses_are_refused_when_set(tmp_path):
    """A pod value the host agent refuses (it reaches the host, leaves the engagement or is malformed) is refused when set, with
    nothing written."""
    from typing import Any, cast

    from magi.engagement.settings import SettingError, change_settings
    from magi.pods.manager import PodManager
    d, cfg, s = _client(tmp_path)
    (tmp_path / "elsewhere").mkdir()
    (d / "out").symlink_to(tmp_path / "elsewhere", target_is_directory=True)
    (d / "vpn").mkdir(exist_ok=True)
    (d / "vpn" / "lab.ovpn").write_text("client\n")
    (d / "vpn" / "auth.txt").write_text("user\npass\n")
    (d / "vpn" / "out.ovpn").symlink_to(tmp_path / "elsewhere" / "x.ovpn")
    before, n = (d / "engagement.yaml").read_text(), len(s.log.events())
    vpn_why = "must be a file under <engagement>/vpn/"
    for key, value, msg in (("pod.caps", "NET_ADMIN, SYS_ADMIN", "pod.caps: not allowed: ['SYS_ADMIN']"),
                            ("pod.caps", "[ALL]", "pod.caps: not allowed: ['ALL']"),
                            ("pod.wrapper_args", "[--privileged]", "pod.wrapper_args: not allowed: ['--privileged']"),
                            ("pod.wrapper_args", "[-V, '/:/host']", "pod.wrapper_args: not allowed: ['-V', '/:/host']"),
                            ("pod.wrapper_args", "[-p, '127.0.0.1:80:80']",
                             "pod.wrapper_args: not allowed: ['-p', '127.0.0.1:80:80']"),
                            ("pod.workspace", "/etc", "pod.workspace: '/etc' resolves to /etc, not "),
                            ("pod.workspace", "../..", "pod.workspace: '../..' resolves to"),
                            ("pod.workspace", ".", "pod.workspace: '.' resolves to"),
                            ("pod.workspace", "findings", "pod.workspace: 'findings' resolves to"),
                            ("pod.workspace", "workspace/../vpn", "pod.workspace: 'workspace/../vpn' resolves to"),
                            ("pod.workspace", "out/ws", "pod.workspace: 'out/ws' resolves to"),
                            ("pod.workspace", "engagement.yaml", "pod.workspace: 'engagement.yaml' resolves to"),
                            *(("pod.workspace", ws, f"pod.workspace: {ws!r} resolves to {d.resolve() / ws}, under a dot entry")
                              for ws in ("workspace/.ssh", "workspace/run1/.git")),
                            ("pod.vpn", "../../../.env", f"pod.vpn: {vpn_why}"),
                            ("pod.vpn", "/etc/passwd", f"pod.vpn: {vpn_why}"),
                            ("pod.vpn", str(d / "vpn" / "lab.ovpn"), f"pod.vpn: {vpn_why}"),
                            ("pod.vpn", "vpn/out.ovpn", f"pod.vpn: {vpn_why}"),
                            ("pod.vpn", "vpn", f"pod.vpn: {vpn_why}"),
                            ("pod.vpn", "engagement.yaml", f"pod.vpn: {vpn_why}"),
                            ("pod.vpn_auth", "../x", f"pod.vpn_auth: {vpn_why}"),
                            ("pod.ports", "['0.0.0.0:4444:4444']", "pod.ports: not allowed: ['0.0.0.0:4444:4444']"),
                            ("pod.ports", "4444:4444, 127.0.0.1:8080:80", "pod.ports: not allowed: ['127.0.0.1:8080:80']"),
                            ("pod.ports", "80/tcp, 0, 9002-9000, x", "pod.ports: not allowed: ['80/tcp', '0', '9002-9000', 'x']"),
                            ("pod.image", "x\nrm -rf /", "pod.image: 'x\\nrm -rf /' is not an image reference"),
                            ("pod.image", "full --privileged", "pod.image: 'full --privileged' is not an image reference"),
                            *(("pod.memory", size, f"pod.memory: Value error, {size!r}: expected a size from 512m on, as Docker takes it: ")
                              for size in ("lots", "0", "-1", "16", "511m", "16 gigs", "16x", "4194304t", "9" * 400))):
        with pytest.raises(SettingError) as e:
            change_settings(d, s, {key: value}, cfg=cfg)
        assert str(e.value).startswith(msg), (key, value, str(e.value))
    assert (d / "engagement.yaml").read_text() == before and len(s.log.events()) == n
    change_settings(d, s, {"pod.caps": "NET_ADMIN, cap_net_raw", "pod.workspace": "workspace/run1",
                           "pod.wrapper_args": "[-P, redteam, -e, FOO=1]", "pod.vpn": "vpn/lab.ovpn",
                           "pod.vpn_auth": "vpn/auth.txt", "pod.ports": "4444:4444, 8080-8090:8080-8090, 5353:5353:udp",
                           "pod.image": "nightly"}, cfg=cfg)
    pod = load_engagement(d).pod
    assert (pod.caps, pod.workspace, pod.wrapper_args) == (["NET_ADMIN", "cap_net_raw"], "workspace/run1",
                                                           ["-P", "redteam", "-e", "FOO=1"])
    assert (pod.vpn, pod.vpn_auth, pod.ports, pod.image) == ("vpn/lab.ovpn", "vpn/auth.txt",
                                                             ["4444:4444", "8080-8090:8080-8090", "5353:5353:udp"], "nightly")
    cmd = PodManager(frozen_cfg()["pods"], client=cast(Any, object())).wrapper_command(load_engagement(d), d, {})  # no Docker
    assert cmd[cmd.index("-w") + 1] == str(d.resolve() / "workspace" / "run1")
    assert (cmd[cmd.index("--vpn") + 1], cmd[cmd.index("--vpn-auth") + 1]) == (str(d.resolve() / "vpn" / "lab.ovpn"),
                                                                              str(d.resolve() / "vpn" / "auth.txt"))


def test_every_settings_write_keeps_the_header_and_the_private_mode(tmp_path):
    d, cfg, s = _client(tmp_path)
    (d / "engagement.yaml").chmod(0o644)
    change_settings(d, s, {"roles.reviewer.fallback": "[sonnet, glm]"}, cfg=cfg)
    text = text_of(d)
    assert text.startswith("#") and _mode(d / "engagement.yaml") == 0o600
    assert doc_of(d)["roles"] == {"reviewer": {"fallback": ["sonnet", "glm"]}}
    assert not list(d.glob("*.tmp"))


def test_a_hand_edit_and_a_changed_harness_default_are_recorded_by_the_next_locked_write(tmp_path):
    d, cfg, s = _client(tmp_path)
    with edit_doc(d) as doc:  # the operator edits the file by hand
        doc["mode"], doc["budgets"] = "auto", {"target_budget": 4}
    cfg["budgets"]["max_cost_usd"] = 50                                                     # and harness.yaml moves a default
    seq = s.state["last_seq"]
    sync_ledger(d, s, actor="operator", cfg=cfg)
    assert _setting_events(s, seq) == [("budgets.max_cost_usd", 50.0, "harness", "harness.yaml"),
                                       ("budgets.target_budget", 4, "engagement", "engagement.yaml"),
                                       ("mode", "auto", "engagement", "engagement.yaml")]
    assert sync_ledger(d, s, cfg=cfg) == []
    s.apply({"kind": "setting.set", "key": "budgets.max_concurrent_handlers", "value": 5}, actor="operator")  # a raw ledger write is not a source
    seq = s.state["last_seq"]
    sync_ledger(d, s, cfg=cfg)
    assert _setting_events(s, seq) == [("budgets.max_concurrent_handlers", 2, "harness", "harness.yaml")]
    assert s.state["control"]["max_concurrent_handlers"] == 2 and s.verify()


def test_a_hand_edit_of_a_key_without_a_snapshot_row_is_caught_up_with_the_others(tmp_path):
    """roe, pod and roles have no snapshot row: their value in force is compared with the key's last `setting.set`
    (its default when none), so run start (sync_ledger) and the coordinator's reload check (drift) catch it up."""
    d, cfg, s = _client(tmp_path)
    with edit_doc(d) as doc:  # the operator edits the file by hand
        doc["roe"]["rate_limit_rps"] = 2.5
        doc["pod"]["extra_allow"] = ["mirror.example.org"]
        doc["roles"] = {"handler": {"binding": "opus"}}
    seq = s.state["last_seq"]
    sync_ledger(d, s, cfg=cfg)
    assert _setting_events(s, seq) == [
        ("pod.extra_allow", ["mirror.example.org"], "engagement", "engagement.yaml"),
        ("roe.rate_limit_rps", 2.5, "engagement", "engagement.yaml"),
        ("roles.handler.binding", "opus", "engagement", "engagement.yaml")]
    assert sync_ledger(d, s, cfg=cfg) == [] and get_effective(d, cfg).drift(s.state, recorded_settings(s)) == []
    with edit_doc(d) as doc:  # undone: the default is in force
        del doc["roe"]["rate_limit_rps"]
    assert get_effective(d, cfg).drift(s.state, recorded_settings(s)) == ["roe.rate_limit_rps"]
    seq = s.state["last_seq"]
    sync_ledger(d, s, cfg=cfg)
    assert _setting_events(s, seq) == [("roe.rate_limit_rps", None, "harness", "harness.yaml")]
    assert s.verify() and s.replay()[0] == s.state


def test_the_ledger_refuses_a_setting_record_the_snapshot_cannot_hold(tmp_path):
    _d, _cfg, s = _client(tmp_path)
    for bad in ({"key": "mode", "value": "yolo"}, {"key": "budgets.max_concurrent_handlers", "value": 0},
                {"key": "budgets.max_cost_usd", "value": None}):
        with pytest.raises(Refused):
            s.apply({"kind": "setting.set", **bad}, actor="operator")
    with pytest.raises(Refused, match="coordinator-only"):
        s.apply({"kind": "setting.set", "key": "mode", "value": "auto"}, actor="worker:w1")


def test_tracks_is_the_works_default_and_an_engagement_override(tmp_path):
    d, cfg, s = _client(tmp_path)
    assert (get_effective(d, cfg).get("tracks").value, get_effective(d, cfg).get("tracks").origin) == (True, "work")
    change_settings(d, s, {"tracks": "false"}, cfg=cfg)
    eff = get_effective(d, cfg)
    assert (eff.value("tracks"), eff.get("tracks").origin, eff.get("tracks").default) == (False, "engagement", True)
    assert recorded_settings(s)["tracks"] is False                     # the ledger records the change
    reset_setting(d, s, "tracks", cfg=cfg)
    assert get_effective(d, cfg).get("tracks").origin == "work"
    repo = {"kind": "repo", "value": "https://git.example/app", "commit": "0123456789abcdef0123456789abcdef01234567"}
    ca = new_engagement(tmp_path / "src", "src", "codeaudit", scope=[repo], cfg=cfg)
    change_settings(ca, EventStore(ca), {"tracks": "false"}, cfg=cfg)        # a code audit's audit surfaces are its tracks
    assert get_effective(ca, cfg).value("tracks") is False


def test_a_per_finding_deliverables_entry_names_its_index_among_the_other_entries():
    """A per-finding entry names the set document listing its reports, another entry's file: a profile whose per-finding
    entry names none or a file no other entry is does not load, nor one whose other entry names an index."""
    from magi.engagement.profile import WorkProfile
    raw = work_doc("bugbounty")
    fixed, per, _view = raw["deliverables"]
    for deliverables in ([fixed, {**per, "index": None}], [fixed, {**per, "index": "deliverables/other.md"}],
                         [{**fixed, "index": fixed["file"]}, per]):
        with pytest.raises(ValidationError, match="index"):
            WorkProfile.model_validate({**raw, "deliverables": deliverables})
    assert WorkProfile.model_validate(raw).per_finding == profiles("bugbounty").work.per_finding


def test_a_deliverables_entry_is_written_from_a_template_or_rendered_as_a_view_never_both():
    """A `deliverables` entry names a template or a view, one of the two; a view is one document (never a per-finding
    entry, never a per-finding entry's index) and a profile names each view once."""
    from magi.engagement.profile import DeliverableDoc, WorkProfile
    for bad in ({"file": "report.md"}, {"file": "report.md", "template": "report.md", "view": "report"},
                {"file": "report.md", "view": "summary"}, {"file": "reports", "view": "report", "per": "finding",
                                                          "index": "index.md"}):
        with pytest.raises(ValidationError):
            DeliverableDoc.model_validate(bad)
    client = work_doc("client")
    twice = [*client["deliverables"], {"file": "again.md", "view": "report"}]
    with pytest.raises(ValidationError, match="each view once"):
        WorkProfile.model_validate({**client, "deliverables": twice})
    bounty = work_doc("bugbounty")
    fixed, per, _view = bounty["deliverables"]
    with pytest.raises(ValidationError, match="index"):
        WorkProfile.model_validate({**bounty, "deliverables": [{"file": fixed["file"], "view": "ledger"}, per]})


def test_every_document_of_a_set_has_an_audience_and_only_a_written_entry_names_its_own():
    """A written document says whom it is for and by default reads as a client's; a view's render has its own audience and its
    entry names none."""
    from magi.engagement.deliverables import audience, audience_of, deliverable_set
    from magi.engagement.models import Deliverable
    from magi.engagement.profile import DeliverableDoc
    for bad in ({"file": "report.md", "view": "report", "audience": "client"},
                {"file": "ledger.md", "view": "ledger", "audience": "internal"},
                {"file": "report.md", "template": "report.md", "audience": "platform"}):
        with pytest.raises(ValidationError, match="audience"):
            DeliverableDoc.model_validate(bad)
    unnamed = DeliverableDoc.model_validate({"file": "report.md", "template": "report.md"})
    assert unnamed.audience is None and audience_of(unnamed) == "client"
    whom = {"client": {"analysis.md": "internal", "executive-summary.md": "client", "report.md": "client",
                       "inventory.md": "client", "ledger.md": "internal"},
            "bugbounty": {"analysis.md": "internal", "deliverables/index.md": "internal", "inventory.md": "client"},
            "codeaudit": {"analysis.md": "internal", "report.md": "client", "ledger.md": "internal"},
            "lab": {"analysis.md": "internal", "writeup.md": "internal"},
            "osint": {"analysis.md": "internal", "dossier.md": "client"}}
    for type_, docs in whom.items():
        work = profiles(type_).work
        assert {d.name: d.audience for d in deliverable_set(work, Deliverable(), {"findings": []}).docs} == docs, type_
        assert {name: audience(work, name) for name in docs} == docs, type_
    bounty = profiles("bugbounty").work
    assert audience(bounty, "deliverables/F-001.md") == "client" and audience(bounty, "elsewhere.md") == "client"


def test_every_setting_takes_the_text_a_page_sends_of_its_value():
    """A page sends a value that is no text as its JSON, which `parse_value` reads back for every kind of control."""
    from magi.engagement.settings import SPECS, parse_value
    span = {"start": "2026-10-12T08:00:00Z", "end": "2026-10-12T18:00:00Z"}
    login = {"url": "https://app.example.com/login?next=/a,b", "username_field": "user", "password_field": "pass", "success": "Location: /home"}
    samples = {"bool": [True, False], "int": [3], "float": [2.5], "str": ["x"], "record": [span, {"start": span["start"]}, login],
               "list": [["a", "b"], [], ["No scan, ever.", "b"], ["[secret: x] stays"], [span, {"end": span["end"]}]]}
    for sp in SPECS.values():
        for v in ([sp.choices[0]] if sp.kind == "choice" else samples[sp.kind]):
            assert parse_value(sp.key, v if isinstance(v, str) else json.dumps(v)) == v, (sp.key, v)


def test_the_roe_and_pod_settings_are_the_described_fields_of_their_models():
    """`roe.<field>` and `pod.<field>` settings are the model fields that carry a description; the fields the file owns outright
    are none (`roe.scan` and `roe.sources` are one a leaf)."""
    from magi.engagement.models import Pod, Roe
    from magi.engagement.settings import SPECS
    derived = {k for k in SPECS if k.startswith(("roe.", "pod.")) and not k.startswith(("roe.scan.", "roe.sources."))}
    assert all(sp.help for sp in SPECS.values())
    fields = {f"{section}.{name}" for section, model in (("roe", Roe), ("pod", Pod)) for name in model.model_fields}
    assert derived <= fields and fields - derived == {"roe.provided_credentials", "roe.scan", "roe.sources", "pod.mode"}


def test_the_header_of_a_new_file_names_every_setting_under_its_group_with_what_it_takes_and_its_default(tmp_path):
    from magi.engagement.settings import GROUPS, SPECS
    d, _cfg, _s = _client(tmp_path)
    lines = [ln for ln in (d / "engagement.yaml").read_text().splitlines() if ln.startswith("#")]
    header = " ".join(ln.lstrip("# ") for ln in lines)
    at, missing = [lines.index(f"# {title}") for title in GROUPS.values()], []
    assert at == sorted(at)
    for key, sp in SPECS.items():
        assert sp.group in GROUPS, f"{key} would be on no page and in no header: name its group"
        i = list(GROUPS).index(sp.group)
        assert re.search(rf"(^| ){re.escape(key)}[ ,]", " ".join(ln.lstrip("# ") for ln in lines[at[i]:[*at, None][i + 1]])), key
    for key, sp in SPECS.items():
        if said := re.search(rf"(?<!\S){re.escape(key)} \((.*?; default .+?)\): ", header):
            assert all(c in said[1] for c in sp.choices or ()), key
        elif not key.startswith("roles."):                          # those stand together, a role by its name
            missing.append(key)
    assert missing == []


def test_every_roe_and_pod_setting_defaults_to_its_model_takes_a_text_value_and_resets(tmp_path, monkeypatch):
    """Unset, each `roe` and `pod` key is at its harness default (`pod.image`: MAGI_EXEGOL_IMAGE); it takes a text value as
    the engagement's and resets to the default."""
    d, cfg, s = _client(tmp_path)
    with edit_doc(d) as doc:
        del doc["roe"], doc["pod"]
    window = {"start": "2026-10-12T08:00:00Z", "end": "2026-10-12T09:00:00Z"}
    cases = {  # key: (default, text, value in force)
        "roe.window": (None, "2026-10-12T08:00/2026-10-12T09:00", window),
        "roe.blackout": ([], "2026-10-12T08:00/2026-10-12T09:00", [window]),
        "roe.rate_limit_rps": (None, "2.5", 2.5), "roe.allowed": ([], "web, network", ["web", "network"]),
        "roe.prohibited": ([], "dos", ["dos"]), "roe.contacts": ([], "a@example.com", ["a@example.com"]),
        "roe.login_check": (None, "{url: 'http://10.0.0.5/login', success: Sign out}",
                            {"url": "http://10.0.0.5/login", "username_field": "username", "password_field": "password",
                             "success": "Sign out"}),
        "roe.egress_allow": ([], "203.0.113.7, 2001:db8::/48", ["203.0.113.7", "2001:db8::/48"]),
        "roe.fixtures": ("off", "own", "own"), "roe.crack_lists": ([], "/usr/share/wordlists/rockyou.txt, fasttrack", ["rockyou.txt", "fasttrack"]),
        "roe.logins": (None, "{tries: 4, minutes: 15}", {"tries": 4, "minutes": 15}),
        "roe.reserved_accounts": ([], "CORP\\admin, root", ["CORP\\admin", "root"]),
        "roe.sources.github_orgs": ([], "Acme, ac-me", ["acme", "ac-me"]),
        "pod.network": ("docker", "host", "host"), "pod.image": ("free", "kali:1", "kali:1"),
        "pod.vpn": (None, "vpn/x.ovpn", "vpn/x.ovpn"), "pod.vpn_auth": (None, "vpn/auth.txt", "vpn/auth.txt"),
        "pod.ports": ([], "8080:80, 443", ["8080:80", "443"]), "pod.caps": ([], "NET_ADMIN", ["NET_ADMIN"]),
        "pod.workspace": (None, "workspace/run1", "workspace/run1"),
        "pod.wrapper_args": ([], "[-P, redteam]", ["-P", "redteam"]), "pod.desktop": (False, "true", True),
        "pod.memory": (None, "1.5 GiB", "1.5 GiB"), "pod.extra_allow": ([], "mirror.example.org", ["mirror.example.org"])}
    eff = get_effective(d, cfg)
    assert {k: (eff.get(k).value, eff.get(k).origin) for k in cases} == {k: (c[0], "harness") for k, c in cases.items()}
    monkeypatch.setenv("MAGI_EXEGOL_IMAGE", "custom")
    other = get_effective(d, cfg).get("pod.image")
    assert (other.value, other.origin, other.default) == ("custom", "harness", "custom")
    monkeypatch.setenv("MAGI_EXEGOL_IMAGE", "free")
    for key, (default, text, value) in cases.items():
        change_settings(d, s, {key: text}, cfg=cfg)
        got = get_effective(d, cfg).get(key)
        assert (got.value, got.origin, got.default, got.default_origin) == (value, "engagement", default, "harness"), key
        reset_setting(d, s, key, cfg=cfg)
        got = get_effective(d, cfg).get(key)
        assert (got.value, got.origin, got.default) == (default, "harness", default), key
    recorded = recorded_settings(s)
    assert {k: recorded[k] for k in cases} == {k: default for k, (default, _t, _v) in cases.items()} and s.verify()


# ---------------------------------------------------------------- ADR-0032: admission default and roe.scan
def _scoped_eff(tmp_path, type_, entries, **doc_keys):
    cfg = frozen_cfg()
    d = new_engagement(tmp_path / f"{type_}-x", "x", type_, scope=[{"kind": k, "value": v} for k, v in entries],
                       cfg=cfg)
    if doc_keys:
        with edit_doc(d) as doc:
            doc.update(doc_keys)
    return get_effective(d, cfg)


@pytest.mark.parametrize(("type_", "entries", "doc", "want"), [
    ("client", [("domain", "*.example.com")], {}, "inventory"),
    ("client", [("domain", "*.Example.com")], {}, "inventory"),
    ("client", [("cidr", "10.0.0.0/31")], {}, "inventory"),
    ("client", [("cidr", "fd00::/127")], {}, "inventory"),
    ("client", [("host", "192.0.2.7"), ("cidr", "10.0.0.0/28")], {}, "inventory"),
    ("client", [("cidr", "10.0.0.5/32"), ("cidr", "fd00::5/128")], {}, "map"),
    ("client", [("host", "192.0.2.7"), ("domain", "example.com")], {}, "map"),
    ("client", [("domain", "*.example.com")], {"admission": "map"}, "map"),
    ("client", [("cidr", "10.0.0.0/16")], {"admission": "map"}, "map"),
    ("flag-hunt/client", [("cidr", "10.0.0.0/16")], {}, "map"),
    ("pentest/lab", [("cidr", "10.0.0.0/16")], {}, "map"),
    ("codeaudit", [("domain", "*.example.com")], {}, "map"),
])
def test_admission_stands_at_inventory_for_any_range_in_scope_only_where_nothing_sets_it(tmp_path, type_, entries, doc, want):
    """A wildcard or a network of several addresses starts at `inventory` unless engagement.yaml or the work says otherwise, the
    mode makes its own targets or the work contacts no remote host."""
    eff = _scoped_eff(tmp_path, type_, entries, **doc)
    s = eff.get("admission")
    assert s.value == want and s.origin == ("engagement" if doc else "scope" if want == "inventory" else "work")


@pytest.mark.parametrize(("entries", "want"), [
    ([("host", "dc01.corp.local"), ("host", "10.20.0.5")], "internal"), ([("domain", "*.example.com"), ("cidr", "fd00::/64")], "internal"),
    ([("url", "https://192.168.1.4/app")], "internal"), ([("cidr", "100.64.0.0/10")], "internal"),
    ([("domain", "*.example.com"), ("cidr", "198.51.100.0/24")], "public"), ([("cidr", "0.0.0.0/0")], "public"),
    ([("host", "srv12.example.com")], "public")])
def test_the_names_of_a_scope_are_internal_where_it_holds_a_private_network_and_the_engagement_does_not_say(tmp_path, entries, want):
    """The scope check a session decides by reads the same, before and after a private address joins the scope, and what the
    engagement says wins."""
    d, cfg = new_engagement(tmp_path / "x", "x", "client", scope=[{"kind": k, "value": v} for k, v in entries]), frozen_cfg()
    read = lambda: (get_effective(d, cfg).get("scope.names"), ScopeCheck.from_engagement(load_engagement(d)))
    (s, check) = read()
    assert (s.value, s.origin, check.names) == (want, "scope" if want == "internal" else "harness", want)
    with edit_doc(d) as doc:
        doc["scope"]["in"].append({"kind": "host", "value": "10.9.9.9"})
    assert (read()[0].value, read()[1].names) == ("internal", "internal")
    with edit_doc(d) as doc:
        doc["scope"]["names"] = "public"
    s, check = read()
    assert (s.value, s.origin, check.names, check.internal("a.example.com"), check.internal("dc01.corp.local")) == ("public", "engagement", "public", False, True)


def test_roe_scan_leaves_resolve_engagement_over_owner_over_built_in_and_reset(tmp_path):
    d, cfg, s = _client(tmp_path)
    eff = get_effective(d, cfg)
    got = {k: (eff.get(k).value, eff.get(k).origin) for k in SETTING_KEYS if k.startswith("roe.scan.")}
    assert got == {"roe.scan.tcp_pps": (1000, "owner"), "roe.scan.dns_qps": (150, "owner"),
                   "roe.scan.http_rps": (50.0, "owner"), "roe.scan.login_rps": (5, "owner"),
                   "roe.scan.brute_force": ("off", "owner"),
                   "roe.scan.default_credentials": ("off", "owner"), "roe.scan.probe": ("safe", "owner"),
                   "roe.scan.verify_leaks": (False, "harness"), "roe.scan.never": (["ext-dork"], "owner"),
                   "roe.scan.crawl_depth": (2, "harness"), "roe.scan.crawl_seconds": (180, "harness"),
                   "roe.scan.user_agent": (pick("acme"), "harness"), "roe.scan.headers": ([], "harness")}
    change_settings(d, s, {"roe.scan.tcp_pps": "250", "roe.scan.brute_force": "permutations", "roe.scan.verify_leaks": "true"},
                    cfg=cfg)
    eff = get_effective(d, cfg)
    assert (eff.get("roe.scan.tcp_pps").value, eff.get("roe.scan.tcp_pps").origin) == (250, "engagement")
    assert eff.get("roe.scan.brute_force").value == "permutations" and eff.get("roe.scan.dns_qps").value == 150
    assert (eff.get("roe.scan.verify_leaks").value, eff.get("roe.scan.verify_leaks").origin) == (True, "engagement")
    assert recorded_settings(s)["roe.scan.tcp_pps"] == 250
    reset_setting(d, s, "roe.scan.tcp_pps", cfg=cfg)
    assert get_effective(d, cfg).get("roe.scan.tcp_pps").value == 1000
    refused = {"tcp_pps": [0], "dns_qps": [0], "http_rps": [0], "login_rps": [0], "brute_force": ["everything"],
               "default_credentials": ["on"], "probe": ["some"], "verify_leaks": ["perhaps"], "crawl_depth": [0, 6],
               "crawl_seconds": [9, 3601], "user_agent": ["two\nlines"], "headers": [["X-Bug-Bounty"], ["X-A: one\nX-B: two"], ["cookie: a=b"], ["Authorization: Basic x"], ["Host: a"],
               ["User-Agent: a"], ["X-A: one #two"], ["X-A: one", "x-a: two"]], "never": [["ext-dorks"], ["ext-dork", "nmap"]]}
    assert {f"roe.scan.{name}" for name in refused} == set(got)
    for name, value in ((name, v) for name, values in refused.items() for v in values):       # the bounds of the owner's file
        with pytest.raises(SettingError, match=f"roe.scan.{name}"):
            change_settings(d, s, {f"roe.scan.{name}": value}, cfg=cfg)
        with pytest.raises(ValidationError, match=name):
            ScanPolicy.model_validate({name: value})


def test_a_list_of_the_scans_that_never_run_stands_in_place_of_the_owners_and_a_name_that_is_none_is_refused(tmp_path):
    """An empty list too. A misspelled name is refused where it is set and where the file is read, with the names there are."""
    d, cfg, s = _client(tmp_path)
    change_settings(d, s, {"roe.scan.never": "ext-tls, ext-leaks"}, cfg=cfg)
    assert get_effective(d, cfg).value("roe.scan.never") == ["ext-tls", "ext-leaks"]
    change_settings(d, s, {"roe.scan.never": "[]"}, cfg=cfg)
    eff = get_effective(d, cfg)
    assert (eff.value("roe.scan.never"), eff.get("roe.scan.never").origin, scan_in_force(eff.eng, eff.owner).never) == ([], "engagement", [])
    assert load_owner("client").scan.never                                      # so the empty list above replaced something
    with pytest.raises(SettingError, match="'ext-dorks'.*ext-dork, "):
        change_settings(d, s, {"roe.scan.never": "ext-dorks"}, cfg=cfg)
    assert get_effective(d, cfg).value("roe.scan.never") == []
    with edit_doc(d) as doc:
        doc["roe"]["scan"]["never"] = ["ext-dorks"]
    with pytest.raises(EngagementError, match=r"roe\.scan\.never.*'ext-dorks'"):
        get_effective(d, cfg)
