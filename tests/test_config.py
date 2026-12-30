"""harness.yaml: editing in place, validation, per-engagement role overrides, hot reload, the frozen test
config, the shipped default with its examples, and the live file a write makes from it."""

import os
import shutil

import pytest
import yaml
from fixtures.audit import audit_lines
from fixtures.content import OWNERS, WORK
from fixtures.coordinator import ship_kimi
from fixtures.engyaml import amend_engagement, dump_yaml, edit_doc, edit_yaml, load_yaml, names_key
from fixtures.frozen import DEFAULT_HARNESS, FROZEN_HARNESS, REPO, default_examples_text, frozen_cfg
from fixtures.ledger_seed import on_a_line
from fixtures.runtime import bare_runtime
from fixtures.worker import scaffolded
from typer.testing import CliRunner

from magi.cli.main import app
from magi.config.edit import HarnessEditor
from magi.config.schema import UNREAD, HarnessConfigError, HarnessFile, problems

ROOT = REPO


def set_fields(editor: HarnessEditor, path, values, unset=(), *, create=False) -> dict:
    """One mapping's change, saved."""
    return editor.set_many([(path, values, unset)], create=create)


def test_an_edit_rewrites_the_file_in_place_so_a_bind_mount_of_it_sees_the_change(harness_yaml):
    """compose bind-mounts `harness.yaml` itself, so an edit must land on the same inode, not on a renamed file."""
    inode = harness_yaml.stat().st_ino
    set_fields(HarnessEditor(harness_yaml), ("roles", "handler"), {"context_retire_tokens": 300000})
    assert harness_yaml.stat().st_ino == inode
    assert yaml.safe_load(harness_yaml.read_text())["roles"]["handler"]["context_retire_tokens"] == 300000


def test_round_trip_preserves_comments_and_validates(harness_yaml):
    before = harness_yaml.read_text()
    hc = HarnessEditor(harness_yaml)
    cfg = set_fields(hc, ("roles", "handler"), {"binding": "mistral-large", "fallback": ["glm"], "context_retire_tokens": 300000})
    assert cfg["roles"]["handler"]["binding"] == "mistral-large" and cfg["roles"]["handler"]["fallback"] == ["glm"]
    after = harness_yaml.read_text()
    for kept in ("# name → runner + model", "# Frozen harness configuration", "# handlers in flight at once", "on CLI built-ins"):
        assert kept in before and kept in after, kept                       # comments survive the round trip
    assert yaml.safe_load(after)["roles"]["handler"]["context_retire_tokens"] == 300000
    with pytest.raises(ValueError, match="unknown"):
        set_fields(hc, ("roles", "handler"), {"binding": "nope"})
    assert load_yaml(harness_yaml)["roles"]["handler"]["binding"] == "mistral-large"     # bad edit not written
    with pytest.raises(ValueError, match=r"roles\.\w+\.binding: unknown binding 'opus'"):
        hc.delete_entry(("bindings", "opus"))
    cfg = set_fields(hc, ("bindings", "glm-fast"), {"runner": "pi", "model": "mistral/zai-glm-5-3-flash", "family": "zai",
                                                    "thinking": "off"}, create=True)
    assert cfg["bindings"]["glm-fast"]["model"] == "mistral/zai-glm-5-3-flash"
    cfg = hc.delete_entry(("bindings", "glm-fast"))
    assert "glm-fast" not in cfg["bindings"]
    with pytest.raises(ValueError, match="runner"):
        set_fields(hc, ("bindings", "x"), {"runner": "nope", "model": "m"}, create=True)
    cfg = hc.set_runner("pi", cli_version="9.9.9")
    assert cfg["runtime"]["runners"]["pi"]["cli_version"] == "9.9.9"
    cfg = set_fields(hc, ("budgets",), {"max_cost_usd": 25})
    assert cfg["budgets"]["max_cost_usd"] == 25 and load_yaml(harness_yaml)["budgets"]["max_concurrent_handlers"] == 2
    cfg = set_fields(hc, ("budgets",), {"max_concurrent_handlers": 6})
    assert cfg["budgets"]["max_concurrent_handlers"] == 6


def test_validate_harness():
    bad = frozen_cfg()
    bad["roles"]["handler"]["fallback"] = ["glm"]
    assert any("repeated" in p for p in problems(bad))
    bad = frozen_cfg()
    bad["roles"]["scout"]["max_tool_calls"] = -5
    assert any("roles.scout.max_tool_calls:" in p for p in problems(bad))


def test_every_catalogued_default_is_a_value_its_own_type_accepts():
    """So a key unset and the key set to its default are one value."""
    from magi.config import defaults as D
    for k, key in D.COORDINATOR_KEYS.items():
        cfg = frozen_cfg()
        cfg["coordinator"][k] = key.default
        assert problems(cfg) == [], k
    for k, kn in D.BUDGETS.items():
        cfg = frozen_cfg()
        cfg["budgets"][k] = kn.default
        assert problems(cfg) == [], k


def test_a_stuck_escalation_is_one_known_binding_or_a_chain_of_them_and_the_cooling_knobs_validate():
    cfg = frozen_cfg()
    cfg["roles"]["handler"]["stuck_escalation"] = ["opus", "ds-flash"]
    assert problems(cfg) == []
    cfg["roles"]["handler"]["stuck_escalation"] = ["opus", "nope"]
    assert problems(cfg) == ["roles.handler.stuck_escalation: unknown binding 'nope'"]
    cfg["roles"]["handler"]["stuck_escalation"] = ["opus", "opus"]
    assert problems(cfg) == ["roles.handler.stuck_escalation: a binding repeated in the escalation chain"]
    cfg["roles"]["handler"]["stuck_escalation"] = "nope"
    assert problems(cfg) == ["roles.handler.stuck_escalation: unknown binding 'nope'"]


def test_a_provider_is_declared_by_its_name_with_whose_allowance_its_rate_limit_spends():
    """`runtime.providers.<name>.rate_limit` is `account` while unset; a rate limit counts against a binding's
    model only on a provider declared `model`."""
    from magi.config import defaults as D
    from magi.runtime import health
    cfg = frozen_cfg()
    assert D.table()[("runtime", "providers", "*", "rate_limit")] == "account"
    assert [health.limited_model(cfg, b) for b in ("ds-flash", "glm-oc", "glm")] == ["", "", ""]
    cfg["runtime"]["providers"] = {"opencode-go": {"rate_limit": "model"}, "mistral": {"rate_limit": "account"}, "anthropic": {}}
    assert problems(cfg) == []
    assert [health.limited_model(cfg, b) for b in ("ds-flash", "ds-go", "glm-oc", "glm", "opus")] == [
        "opencode-go/deepseek-v4.1-flash", "opencode-go/deepseek-v4.1-flash", "opencode-go/glm-5.3", "", ""]
    cfg["runtime"]["providers"] = {"opencode-go": {"rate_limit": "per-model"}}
    assert [names_key(p, "runtime.providers.opencode-go.rate_limit", "per-model") for p in problems(cfg)] == [True]
    for refused in (0, 2.5, "6"):
        cfg["runtime"]["providers"] = {"opencode-go": {"max_sessions": refused}}
        assert [p.split(":")[0] for p in problems(cfg)] == ["runtime.providers.opencode-go.max_sessions"], refused
    cfg["runtime"]["providers"] = {"opencode-go": {"max_sessions": 1}, "mistral": {"max_sessions": None}}
    assert problems(cfg) == []
    cfg["runtime"]["providers"] = {"opencode-go/glm-5.3": {"rate_limit": "model"}}
    assert [names_key(p, "runtime.providers", "opencode-go/glm-5.3") for p in problems(cfg)] == [True]


def test_role_overrides_resolve_onto_a_copy_of_the_harness(tmp_path):
    from magi.engagement.settings import get_effective
    cfg = frozen_cfg()
    d = scaffolded(tmp_path / "e", mode=None)
    assert get_effective(d, cfg).cfg is cfg                                                 # no override: the harness itself
    amend_engagement(d, roles={"handler": {"binding": "opus"}, "reviewer": {"binding": "nope"}})
    eff = get_effective(d, cfg)
    assert eff.cfg["roles"]["handler"]["binding"] == "opus" and cfg["roles"]["handler"]["binding"] == "glm"   # copy, not in place
    assert "opus" not in eff.cfg["roles"]["handler"]["fallback"]
    assert eff.cfg["roles"]["reviewer"]["binding"] == cfg["roles"]["reviewer"]["binding"]                     # unknown binding ignored
    assert [names_key(p, "roles.reviewer.binding", "nope") for p in eff.ignored] == [True]


def test_engagement_yamls_role_keys_replace_harness_yamls_and_a_reset_returns_to_them(tmp_path):
    """`magi config show` names the layer of each value; the reset is recorded with that origin."""
    from magi.engagement.settings import get_effective, reset_setting
    from magi.state import EventStore
    cfg = frozen_cfg()
    d = scaffolded(tmp_path / "e", mode=None)
    amend_engagement(d, roles={"reviewer": {"binding": "sonnet"}, "reporter": {"fallback": ["opus"]}})
    roles = get_effective(d, cfg).cfg["roles"]
    assert [roles[r][k] for r, k in (("reviewer", "binding"), ("reviewer", "fallback"), ("reporter", "binding"),
                                     ("reporter", "fallback"))] == ["sonnet", ["mistral-large", "glm"], "sonnet", ["opus"]]
    shown = CliRunner().invoke(app, ["config", "show", "-d", str(d)]).output
    assert on_a_line(shown, "roles.reviewer.binding", "engagement", '"sonnet"', '(default "opus" from harness)'), shown
    assert on_a_line(shown, "roles.handler.binding", "harness", '"glm"'), shown
    with EventStore(d) as s:
        reset_setting(d, s, "roles.reviewer.binding", cfg=cfg)
        recorded = [(e["value"], e["origin"]) for e in s.log.events()
                    if e["kind"] == "setting.set" and e["key"] == "roles.reviewer.binding"]
    assert recorded[-1] == ("opus", "harness")
    assert get_effective(d, cfg).cfg["roles"]["reviewer"]["binding"] == "opus"


def test_binding_billing_is_validated():
    cfg = frozen_cfg()
    cfg["bindings"]["glm"]["billing"] = "free"
    probs = problems(cfg)
    assert len(probs) == 1 and probs[0].startswith("bindings.glm.billing:") and "free" in probs[0], probs


def test_the_frozen_test_config_validates_and_is_what_the_suite_reads(harness_yaml):
    """Every implicit config read in a test resolves to a per-test copy, never the operator's live harness.yaml."""
    from magi.config.paths import harness_cfg, harness_path
    from magi.config.schema import validate_harness

    validate_harness(frozen_cfg())
    assert harness_path() == harness_yaml and harness_path() != REPO / "harness.yaml"
    assert harness_cfg() == frozen_cfg()


def test_yaml_reads_return_and_refuse_exactly_what_safe_load_does():
    """Also for text libyaml alone reads differently: tabs, `?` in a flow scalar, a late byte-order mark, `[x:]`."""
    from magi import yamlio
    shipped = sorted([*WORK.glob("*.yaml"), *OWNERS.glob("*.yaml")])
    texts = [FROZEN_HARNESS.read_text(), *(p.read_text() for p in shipped),
             "a: yes\nb: 0777\nc: 1:20\nd: 2026-10-12\ne: .nan\nf: 1e3\ng: {<<: &x {k: 1}, j: *x}\n", "a: 1\na: 2\n",
             "scope: [10.0.0.1:445, 'http://x.test/?q=1', fe80::1]\n", "a: [x:]\n", "", "a: !!binary aGk=\n",
             "a:\tb\n", "a: [x:\ty]\n", "a: [a?b]\n", "  k: v\n\ufeff j: w\n", "a: \ud800\n", "a: !!python/object:os.system x\n",
             "a: b\n  c: d\n", "- [a, b\n", "---\na: 1\n---\nb: 2\n"]
    for text in texts:
        try:
            want: object = yaml.safe_load(text)
        except yaml.YAMLError as e:
            want = (type(e), str(e))
        try:
            got: object = yamlio.load(text)
        except yaml.YAMLError as e:
            got = (type(e), str(e))
        assert repr(got) == repr(want), text


def test_harness_schema_refuses_unknown_keys_and_wrong_types_naming_the_key_path(tmp_path):
    from magi.config.schema import HarnessConfigError, load_harness
    cfg = frozen_cfg()
    cfg["bindings"]["opus"]["modle"] = "typo"
    cfg["coordinator"]["wrapup_timeout_seconds"] = "slow"
    cfg["pods"]["egress_profiles"]["lab"]["alow"] = ["scope"]
    cfg["runtime"]["runners"]["pi"]["cli_version"] = 2.1               # an unquoted version is a float, not a pin
    cfg["telemetry"] = {}
    p = tmp_path / "harness.yaml"
    dump_yaml(p, cfg)
    with pytest.raises(HarnessConfigError) as ei:
        load_harness(p)
    probs = ei.value.problems
    assert any(x == f"bindings.opus.modle: {UNREAD}" for x in probs), probs
    assert any(x.startswith("coordinator.wrapup_timeout_seconds: ") for x in probs), probs
    assert any(x == f"pods.egress_profiles.lab.alow: {UNREAD}" for x in probs), probs
    assert any(x.startswith("runtime.runners.pi.cli_version: ") for x in probs), probs
    assert any(x == f"telemetry: {UNREAD}" for x in probs), probs
    p.write_text("runtime: [unclosed\n")
    with pytest.raises(HarnessConfigError, match="YAML does not parse"):
        load_harness(p)
    gone = frozen_cfg()
    del gone["exec"]
    assert problems(gone) == ["exec: required key missing"]


def test_a_runner_container_is_named_as_magi_webs_docker_proxy_reaches_a_runner(harness_yaml):
    """`RUNNER_CONTAINER` is `magi-runner-*`, the names web.cfg's proxy lets through."""
    from magi.config.containers import RUNNER_CONTAINER
    from magi.config.schema import HarnessConfigError
    for bad in ("runner-pi", "pi", "magi-core", "magi-runner-", "Magi-runner-pi", "magi-runner-pi/x", "exegol-pi"):
        cfg = frozen_cfg()
        cfg["runtime"]["runners"]["pi"]["container"] = bad
        said = f"runtime.runners.pi.container: String should match pattern '{RUNNER_CONTAINER}' (got {bad!r})"
        assert problems(cfg) == [said], bad
    before, runner = harness_yaml.read_text(), ("runtime", "runners", "pi")
    with pytest.raises(HarnessConfigError, match=r"runtime\.runners\.pi\.container: String should match pattern"):
        set_fields(HarnessEditor(harness_yaml), runner, {"container": "kali"})
    assert harness_yaml.read_text() == before
    set_fields(HarnessEditor(harness_yaml), runner, {"container": "magi-runner-pi2"})
    assert load_yaml(harness_yaml)["runtime"]["runners"]["pi"]["container"] == "magi-runner-pi2"


def test_wrapper_default_args_pass_the_wrapper_flag_allowlist(harness_yaml):
    """These args reach every pod's `exegol exec`: a disallowed flag, `--cap` or host-bound `-p` is refused."""
    from magi.config.schema import HarnessConfigError
    for bad in (["--privileged"], ["-V", "/:/host"], ["--device", "/dev/sda"], ["--cap", "SYS_ADMIN"],
                ["--network", "host"], ["--cap"], ["-p", "127.0.0.1:80:80"], ["exegol-other"]):
        cfg = frozen_cfg()
        cfg["pods"]["wrapper_default_args"] = bad
        assert problems(cfg) == [f"pods.wrapper_default_args: not allowed: {bad}"], bad
    cfg = frozen_cfg()
    cfg["pods"]["wrapper_default_args"] = ["-e", "FOO=1", "--cap", "NET_ADMIN", "--cap=cap_net_raw", "--no-gui", "-l"]
    assert problems(cfg) == []
    before = harness_yaml.read_text()
    with pytest.raises(HarnessConfigError, match=r"pods\.wrapper_default_args: not allowed: \['--privileged'\]"):
        set_fields(HarnessEditor(harness_yaml), ("pods",), {"wrapper_default_args": ["--privileged"]})
    assert harness_yaml.read_text() == before


@pytest.mark.parametrize("key", ["advisory_hosts", "advisory_read_hosts"])
def test_the_advisory_hosts_are_exact_names_the_defaults_hold_and_the_settings_page_shows(key):
    """Unset, the code and the Settings page read `config.defaults.PODS`; harness.default.yaml lists no read-only one."""
    from magi.config import defaults as D
    from magi.config import edit as E
    from magi.web import harness_forms as H
    text = (ROOT / "harness.default.yaml").read_text()
    assert D.PODS[key] == frozen_cfg()["pods"][key] and yaml.safe_load(text)["pods"].get(key) in (None, D.PODS[key])
    for bad in ("10.0.0.5", "10.0.0.0/8", "*.github.com", "GitHub.com", "https://nvd.nist.gov", "msrc.microsoft.com:443",
                "localhost", "::1"):
        cfg = frozen_cfg()
        cfg["pods"][key] = [bad]
        assert [p for p in problems(cfg) if p.startswith(f"pods.{key}.0: ")], bad
    unset = frozen_cfg()
    del unset["pods"][key]
    assert problems(unset) == [] and D.pick(unset["pods"], D.PODS, key) == D.PODS[key]
    doc = E.parse(text)
    field = H.page("pods", E.plain(doc), doc).fields[f"pods.{key}"]
    assert field.control.kind == "list" and field.default == D.PODS[key]


def test_no_read_only_advisory_host_is_also_an_advisory_host_or_an_egress_extra():
    from magi.config import defaults as D
    repo = yaml.safe_load((ROOT / "harness.default.yaml").read_text())["pods"]
    read = set(D.PODS["advisory_read_hosts"])
    assert read and not read & {*D.PODS["advisory_hosts"], *(h for hosts in repo["egress_extras"].values() for h in hosts)}


def test_vendor_hosts_are_the_advisory_read_hosts_plus_the_non_code_hosting_advisory_hosts():
    """The names no role but cve reaches undeclared; a configured list replaces the built-in one, lower-cased."""
    from magi.config import defaults as D
    code = {"github.com", "api.github.com", "raw.githubusercontent.com", "objects.githubusercontent.com",
            "codeload.github.com", "gitlab.com"}
    assert D.CODE_HOSTING_HOSTS == code and code <= set(D.PODS["advisory_hosts"])
    pure = {"nvd.nist.gov", "services.nvd.nist.gov", "www.cisa.gov", "cve.org", "www.cve.org", "www.exploit-db.com",
            "api.osv.dev", "osv.dev"}
    assert set(D.PODS["advisory_hosts"]) - code == pure
    assert D.vendor_hosts(None) == D.vendor_hosts({}) == frozenset(pure | set(D.PODS["advisory_read_hosts"]))
    repo = yaml.safe_load((ROOT / "harness.default.yaml").read_text())["pods"]
    assert D.vendor_hosts(repo) == D.vendor_hosts(frozen_cfg()["pods"]) == D.vendor_hosts(None)
    custom = {"advisory_hosts": ["Example.org", "github.com"], "advisory_read_hosts": ["vendor.example.net"]}
    assert D.vendor_hosts(custom) == frozenset({"example.org", "vendor.example.net"})


def test_runtime_hot_reload_keeps_the_previous_config_when_the_file_is_invalid(harness_yaml):
    import os

    from magi.config.schema import HarnessConfigError
    rt = bare_runtime(harness_yaml)
    before = rt.cfg
    assert rt.take_config_error() is None and rt.reload_if_changed() is False

    def write(text: str, bump: int) -> None:
        harness_yaml.write_text(text)
        st = harness_yaml.stat()
        os.utime(harness_yaml, ns=(st.st_atime_ns, st.st_mtime_ns + bump * 1_000_000_000))

    bad = frozen_cfg()
    bad["roles"]["handler"]["binding"] = "ghost"
    write(yaml.safe_dump(bad), 1)
    assert rt.reload_if_changed() is False and rt.cfg is before               # the previous config stays live
    err = rt.take_config_error()
    assert err is not None and "roles.handler.binding: unknown binding 'ghost'" in err
    assert rt.take_config_error() is None                                     # reported once per rejection
    write("bindings: {\n", 2)                                                 # a half-written file
    assert rt.reload_if_changed() is False and rt.cfg is before
    assert "YAML does not parse" in (rt.take_config_error() or "")
    good = frozen_cfg()
    good["coordinator"]["wrapup_timeout_seconds"] = 900
    write(yaml.safe_dump(good), 3)
    assert rt.reload_if_changed() is True and rt.wrapup_timeout == 900.0 and rt.take_config_error() is None
    write(yaml.safe_dump(bad), 4)
    with pytest.raises(HarnessConfigError, match="roles.handler.binding"):     # an invalid file at start is fatal
        bare_runtime(harness_yaml)


def test_config_edits_refuse_an_invalid_result_and_write_values_pyyaml_reads_back(harness_yaml):
    from magi.config.schema import HarnessConfigError
    hc = HarnessEditor(harness_yaml)
    before = harness_yaml.read_text()
    bad = before.replace("  runners:\n", "  bogus: 1\n  runners:\n", 1)
    assert bad != before
    with pytest.raises(HarnessConfigError, match=rf"runtime\.bogus: {UNREAD}"):
        hc.replace_text(bad)
    with pytest.raises(HarnessConfigError, match="YAML does not parse"):
        hc.replace_text("roles: [\n")
    with pytest.raises(HarnessConfigError, match=r"bindings\.opus\.billing"):
        set_fields(hc, ("bindings", "opus"), {"billing": "free"})
    with pytest.raises(ValueError, match="not editable"):
        hc.set_runner("pi", bogus_version="1.0")
    assert harness_yaml.read_text() == before                                 # nothing written
    cfg = set_fields(hc, ("bindings", "opus"), {"thinking": "off", "family": "yes"})
    assert cfg["bindings"]["opus"]["thinking"] == "off" and cfg["bindings"]["opus"]["family"] == "yes"
    cfg = hc.set_runner("pi", cli_version="2.30")
    on_disk = load_yaml(harness_yaml)
    assert on_disk["bindings"]["opus"]["thinking"] == "off" and on_disk["bindings"]["opus"]["family"] == "yes"
    assert on_disk["runtime"]["runners"]["pi"]["cli_version"] == "2.30"


def test_listener_ports_pools_are_validated_and_listener_range_is_gone():
    cfg = frozen_cfg()
    lp = cfg["coordinator"]["listener_ports"]
    bad = {"http": [], "shell": [0, 443], "c2": [443, 70000], "smb": [445]}
    for key, value in bad.items():
        c = frozen_cfg()
        c["coordinator"]["listener_ports"] = {**lp, key: value}
        assert any(p.startswith(f"coordinator.listener_ports.{key}") for p in problems(c)), (key, problems(c))
    c = frozen_cfg()
    del c["coordinator"]["listener_ports"]["c2"]
    from magi.config.defaults import LISTENER_PORTS
    from magi.state.listeners import pools_from
    assert problems(c) == [] and pools_from(c)["c2"] == LISTENER_PORTS["c2"]      # an unset pool is the default one
    c = frozen_cfg()
    c["coordinator"]["listener_range"] = [4444, 4460]
    assert any(p == f"coordinator.listener_range: {UNREAD}" for p in problems(c))


def test_set_fields_and_delete_entry_validate_by_key_path_and_keep_comments(harness_yaml):
    from magi.config.schema import HarnessConfigError
    hc = HarnessEditor(harness_yaml)
    before = harness_yaml.read_text()
    for path, values, match in ((("coordinator",), {"retyr_errors": 2}, rf"coordinator\.retyr_errors: {UNREAD}"),
                                (("coordinator", "listener_ports"), {"http": "two"}, r"coordinator\.listener_ports\.http: .*list"),
                                (("exec",), {"soft_limit_seconds": None}, r"exec\.soft_limit_seconds: required key missing"),
                                (("roles", "planner"), {"bogus": 1}, rf"roles\.planner\.bogus: {UNREAD}")):
        with pytest.raises(HarnessConfigError, match=match):
            set_fields(hc, path, values)
        assert harness_yaml.read_text() == before, path                        # nothing written on refusal
    with pytest.raises(ValueError, match=r"coordinator\.nope: no such entry"):
        set_fields(hc, ("coordinator", "nope"), {"x": 1})
    with pytest.raises(ValueError, match=r"bindings\.ghost: no such entry"):
        hc.delete_entry(("bindings", "ghost"))
    assert harness_yaml.read_text() == before
    cfg = set_fields(hc, ("coordinator",), {"wrapup_timeout_seconds": 200}, unset=["magi_idle_cancel_seconds"])
    after = harness_yaml.read_text()
    assert cfg["coordinator"]["wrapup_timeout_seconds"] == 200 and "magi_idle_cancel_seconds" not in cfg["coordinator"]
    assert "# handlers in flight at once" in after and "# name → runner + model" in after
    cfg = set_fields(hc, ("web",), {"theme": "eva02"}, create=True)
    assert load_yaml(harness_yaml)["web"] == {"theme": "eva02"}
    cfg = hc.delete_entry(("web",))
    assert "web" not in load_yaml(harness_yaml)


def test_set_many_writes_every_change_in_one_validated_write_or_none(harness_yaml):
    from magi.config.schema import HarnessConfigError
    hc = HarnessEditor(harness_yaml)
    before = harness_yaml.read_text()
    for changes, err in (([(("roles", "planner"), {"max_tool_calls": 25}, []), (("roles", "handler"), {"max_tool_calls": -1}, [])],
                          HarnessConfigError),                                   # the second change is refused: neither lands
                         ([(("roles", "planner"), {"max_tool_calls": 25}, []), (("exec", "soft_limit_seconds"), {"x": 1}, [])],
                          ValueError)):                                          # a path that is not a mapping
        with pytest.raises(err):
            hc.set_many(changes)
        assert harness_yaml.read_text() == before
    cfg = hc.set_many([(("roles", "planner"), {"max_tool_calls": 25}, []), (("roles", "handler"), {}, ["max_tool_calls"]),
                       (("bindings", "opus", "price"), {"input": 4.5}, []), (("coordinator", "listener_ports"), {"c2": [8443]}, [])])
    assert cfg["roles"]["planner"]["max_tool_calls"] == 25 and "max_tool_calls" not in cfg["roles"]["handler"]
    assert cfg["bindings"]["opus"]["price"]["input"] == 4.5 and cfg["coordinator"]["listener_ports"]["c2"] == [8443]
    assert load_yaml(harness_yaml) == cfg and "# name → runner + model" in harness_yaml.read_text()


def test_an_edited_entry_keeps_its_layout_and_comments_byte_for_byte(harness_yaml):
    """A save keeps the file's own text for all it does not change, a flow mapping's line breaks and comments
    included; the raw editor writes the text as typed."""
    glm = ("  glm: {runner: pi, model: mistral/zai-glm-5-3,   # pi runs high\n"
           "    thinking: medium, family: zai, billing: api,\n"
           "    price: {input: 1.40, cached_input: 0.14, output: 4.40}}    # list price\n")
    text = harness_yaml.read_text()
    old = text[text.index("  glm: {"):text.index("  mistral-large: {")]
    harness_yaml.write_text(text := text.replace(old, glm))
    for path, values, unset, want in (
            (("bindings", "glm"), {"thinking": "high"}, [], text.replace("thinking: medium, family: zai", "thinking: high, family: zai", 1)),
            (("bindings", "glm", "price"), {"cache_write": 1.75}, [], text.replace("4.40}}    # list", "4.40, cache_write: 1.75}}    # list")),
            (("bindings", "glm"), {}, ["family"], text.replace("medium, family: zai, billing", "medium, billing", 1)),
            (("coordinator",), {"magi_idle_cancel_seconds": 1200}, [],
             text.replace("magi_idle_cancel_seconds: 300    #", "magi_idle_cancel_seconds: 1200    #"))):
        assert want != text
        harness_yaml.write_text(text)
        set_fields(HarnessEditor(harness_yaml), path, values, unset)
        assert harness_yaml.read_text() == want, (path, values, unset)
    # set_many edits entries in one write: only their own lines move, a multi-line neighbour stays byte-identical
    harness_yaml.write_text(text)
    sonnet = text[text.index("  sonnet: {"):text.index("  glm: {")]
    assert sonnet.count("\n") == 2                                       # the fixture's binding spans two lines
    HarnessEditor(harness_yaml).set_many([(("roles", "planner"), {"max_tool_calls": 25}, []),
                                          (("coordinator",), {"magi_idle_cancel_seconds": 900}, [])])
    after = harness_yaml.read_text()
    assert sonnet in after
    changed = [(a, b) for a, b in zip(text.splitlines(), after.splitlines(), strict=True) if a != b]
    assert len(changed) == 2 and all(("max_tool_calls: 25" in b) or ("magi_idle_cancel_seconds: 900" in b) for _a, b in changed)
    raw = after.replace("# name → runner + model", "#  name → runner + model")
    HarnessEditor(harness_yaml).replace_text(raw)
    assert harness_yaml.read_text() == raw                               # the raw editor writes the text as typed


def test_a_config_set_command_lands_refuses_and_audits_as_the_settings_page_saves_the_same_values(harness_yaml, tmp_path,
                                                                                                  monkeypatch):
    """The `magi config set-*` commands go through the Settings writer: same bytes, problems and audit line.
    Values the file already holds write nothing."""
    from magi.config.edit import Edit
    from magi.web import harness_settings as HS
    root = tmp_path / "engagements"
    root.mkdir()
    monkeypatch.setenv("MAGI_ENGAGEMENTS_ROOT", str(root))
    twin = tmp_path / "twin.yaml"
    # (the command, the page's save of the same values over a twin of the file, what it prints when it lands)
    cases = [
        (["set-role", "handler", "--fallback", "sonnet, ds-flash"],
         lambda hy: HS.save_section(hy, "roles", {"roles.handler.fallback": ["sonnet", "ds-flash"]}), "role handler updated"),
        (["set-role", "scout", "--binding", "glm-oc", "--max-tool-calls", "75", "--context-retire-tokens", "90000"],
         lambda hy: HS.save_section(hy, "roles", {"roles.scout.binding": "glm-oc", "roles.scout.max_tool_calls": 75,
                                                  "roles.scout.context_retire_tokens": 90000}), "role scout updated"),
        (["set-role", "handler", "--fallback", "ghost"],                          # an unknown binding in the chain
         lambda hy: HS.save_section(hy, "roles", {"roles.handler.fallback": ["ghost"]}), None),
        (["set-role", "handler", "--binding", "ghost"],                           # no choice of the binding field
         lambda hy: HS.save_section(hy, "roles", {"roles.handler.binding": "ghost"}), None),
        (["set-budget", "max_cost_usd", "12.5"],
         lambda hy: HS.save_section(hy, "budgets", {"budgets.max_cost_usd": 12.5}), "budgets.max_cost_usd = 12.5"),
        (["set-budget", "max_concurrent_handlers", "0"],                          # below its bound
         lambda hy: HS.save_section(hy, "budgets", {"budgets.max_concurrent_handlers": 0}), None),
        (["set-binding", "opus", "--thinking", "low", "--family", "x"],
         lambda hy: HS.save_section(hy, "bindings", {"bindings.opus.thinking": "low", "bindings.opus.family": "x"}), "binding opus updated"),
        (["set-binding", "opus", "--runner", "nope"],                            # no choice of the runner field
         lambda hy: HS.save_section(hy, "bindings", {"bindings.opus.runner": "nope"}), None),
        (["set-binding", "glm-fast", "--model", "mistral/zai-glm-5-3-flash", "--runner", "pi", "--thinking", "off"],
         lambda hy: HS.add_entry(hy, "bindings", ("bindings",), "glm-fast",
                                 {"runner": "pi", "model": "mistral/zai-glm-5-3-flash", "thinking": "off"}),
         "binding glm-fast updated"),
        (["set-binding", "glm-fast", "--model", "m", "--runner", "nope"],
         lambda hy: HS.add_entry(hy, "bindings", ("bindings",), "glm-fast", {"runner": "nope", "model": "m"}), None),
        (["set-binding", "bad name", "--runner", "pi", "--model", "m"],
         lambda hy: HS.add_entry(hy, "bindings", ("bindings",), "bad name", {"runner": "pi", "model": "m"}), None),
    ]
    frozen = FROZEN_HARNESS.read_text()
    for n, (args, page_save, done) in enumerate(cases, 1):
        shutil.copy(FROZEN_HARNESS, harness_yaml)
        shutil.copy(FROZEN_HARNESS, twin)
        res = CliRunner().invoke(app, ["config", *args])
        saved = page_save(twin)
        trail = audit_lines(root, "settings.harness")
        assert saved.audit and len(trail) == n, args
        assert (trail[-1]["action"], trail[-1]["detail"], trail[-1]["outcome"]) == (*saved.audit, "ok" if done else "refused"), args
        assert harness_yaml.read_text() == twin.read_text(), args
        if done:
            assert res.exit_code == 0 and res.stdout.strip() == done and harness_yaml.read_text() != frozen, (args, res.output)
        else:
            assert res.exit_code == 2 and harness_yaml.read_text() == frozen, (args, res.output)
            assert saved.problems and all(f"magi: {p}" in res.stderr.splitlines() for p in saved.problems), (args, res.stderr)
    # beyond the page's form: an unknown key, a fraction of a whole number, a name refused even with no value
    for args, where in ((["set-budget", "bogus", "5"], "budgets.bogus"), (["set-budget", "max_concurrent_handlers", "2.5"], "budgets.max_concurrent_handlers"),
                        (["set-role", "bogus"], "roles.bogus"), (["set-role", "confirmer"], "roles.confirmer"),
                        (["set-binding", "newone"], "bindings.newone")):
        shutil.copy(FROZEN_HARNESS, harness_yaml)
        lines = len(audit_lines(root, "settings.harness"))
        res = CliRunner().invoke(app, ["config", *args])
        assert res.exit_code == 2 and harness_yaml.read_text() == frozen and res.stderr.startswith(f"magi: {where}"), (args, res.output)
        trail = audit_lines(root, "settings.harness")
        assert len(trail) == lines + 1 and trail[-1]["outcome"] == "refused" and f"refused: {where}" in trail[-1]["detail"], (args, trail[-1])
    for args in (["set-role", "handler", "--binding", "glm"], ["set-role", "handler"], ["set-budget", "max_concurrent_handlers", "2"],
                 ["set-binding", "opus", "--model", "anthropic/claude-opus-5-5"], ["set-binding", "opus"]):
        shutil.copy(FROZEN_HARNESS, harness_yaml)
        lines, mtime = len(audit_lines(root)), harness_yaml.stat().st_mtime_ns
        res = CliRunner().invoke(app, ["config", *args])
        assert res.exit_code == 0 and "updated" not in res.stdout and res.stdout.strip() and not res.stderr, (args, res.output)
        assert (harness_yaml.stat().st_mtime_ns, len(audit_lines(root))) == (mtime, lines), args
    # refused even where the file holds the value; a typed entry goes only in a collection of its own section
    harness_yaml.write_text(held := frozen.replace("budgets:\n", "budgets:\n  bogus: 5\n", 1))
    res = CliRunner().invoke(app, ["config", "set-budget", "bogus", "5"])
    assert res.exit_code == 2 and harness_yaml.read_text() == held and res.stderr.startswith("magi: budgets.bogus: "), res.output
    shutil.copy(FROZEN_HARNESS, harness_yaml)
    saved = HS.put_entry(harness_yaml, "roles", ("bindings",), "x", [Edit(("runner",), "pi"), Edit(("model",), "m")])
    assert saved.status == HS.REFUSED and harness_yaml.read_text() == frozen, saved


def test_a_roles_budget_extension_is_a_positive_integer_and_no_binding_key():
    for bad in (-1, 0, "50"):
        c = frozen_cfg()
        c["roles"]["handler"]["extend_calls"] = bad
        assert any(p.startswith("roles.handler.extend_calls") for p in problems(c)), (bad, problems(c))
    c = frozen_cfg()
    c["bindings"]["glm"]["extend_calls"] = 50
    assert any(p.startswith("bindings.glm.extend_calls") for p in problems(c))


@pytest.mark.parametrize("role, change, want", [       # each problem: (its key, the names it gives)
    ("handler", {"fallback": ["mistral-large", "nope"]}, [("roles.handler.fallback", "nope")]),
    ("handler", {"fallback": ["mistral-large", "sonnet", "mistral-large"]}, [("roles.handler.fallback", "mistral-large")]),
    ("handler", {"stuck_escalation": ["sonnet", "mistral-large"]}, [("roles.handler.stuck_escalation", "mistral-large")]),
    ("handler", {"stuck_escalation": "glm"}, [("roles.handler.stuck_escalation", "glm")]),
    ("handler", {"by_class": {"cve": {"binding": "nope", "fallback": ["ghost"]}}},
     [("roles.handler.by_class.cve.binding", "nope"), ("roles.handler.by_class.cve.fallback", "ghost")]),
    ("handler", {"by_class": {"lateral": {"binding": "sonnet"}}}, [("roles.handler.by_class.lateral",)]),
    ("handler", {"by_class": {"audit": {"binding": "sonnet", "fallback": ["opus"]}}},   # opus is the escalation too
     [("roles.handler.by_class.audit", "opus")]),
    ("handler", {"by_class": {"cve": {"binding": "mistral-large"}}},     # the role's fallback stays: mistral-large twice
     [("roles.handler.by_class.cve", "mistral-large")]),
    ("screen", {"needs": ["images", "vision"]}, [("roles.screen.needs", "vision")]),
])
def test_a_role_chain_is_checked_at_load_and_each_problem_names_the_role(role, change, want):
    cfg = frozen_cfg()
    cfg["roles"][role].update(change)
    got = problems(cfg)
    assert len(got) == len(want) and all(p.startswith(f"{key}: ") and names_key(p, *names)
                                         for p, (key, *names) in zip(got, want, strict=True)), got


def test_a_role_missing_its_binding_is_refused_and_well_formed_class_chains_load():
    cfg = frozen_cfg()
    del cfg["roles"]["cve"]["binding"]
    assert problems(cfg) == ["roles.cve.binding: required key missing"]
    cfg = frozen_cfg()
    cfg["roles"]["handler"]["by_class"] = {"cve": {"binding": "sonnet", "fallback": ["glm"]}, "recon": {"fallback": []},
                                           "exploit": {"binding": "mistral-large", "fallback": ["glm"]},
                                           "audit": {"binding": "sonnet", "fallback": ["mistral-large"]}}
    cfg["roles"]["scout"]["by_class"] = {"recon": {"binding": "glm-oc"}}
    assert problems(cfg) == []


def test_the_default_and_its_examples_load():
    """The examples are taken as the file's comments say (`default_examples_text`)."""
    for cfg in (load_yaml(DEFAULT_HARNESS), yaml.safe_load(default_examples_text())):
        assert problems(cfg) == []


def test_the_default_has_no_binding_and_its_examples_serve_every_role_with_any_one_providers_key():
    """Any one of the Anthropic, OpenAI or Mistral keys serves every chain of the examples, but cve takes no
    Anthropic binding (one refuses PoC vetting)."""
    from magi.config.schema import parse_harness, roles
    from magi.coordinator import policy as P
    from magi.runtime import health
    default = parse_harness(DEFAULT_HARNESS.read_text())
    assert default["bindings"] == {} and default["roles"] == {}
    example = parse_harness(default_examples_text())
    assert set(example["roles"]) == set(roles("chain"))
    assert "cve" in roles("chain") and "cve" in example["roles"] and "cve" in frozen_cfg()["roles"]
    families = [example["bindings"][b].get("family")
                for b in [example["roles"]["cve"]["binding"], *example["roles"]["cve"]["fallback"]]]
    assert "anthropic" not in families and len(set(families)) == len(families)
    for role, r in example["roles"].items():
        want = {"mistral", "openai"} if role == "cve" else {"anthropic", "mistral", "openai"}
        for cls in [None, *(r.get("by_class") or {})]:
            served = {health.provider_of(example, b) for b in P.binding_chain(example, role, cls)}
            assert want <= served, (role, cls, served)


def test_with_no_live_file_a_read_takes_the_default_and_a_config_write_makes_the_live_file_never_the_default(
        tmp_path, monkeypatch):
    """The write copies the default, comments kept; a live path that is the default itself is refused."""
    from magi.config.paths import harness_cfg
    from magi.config.schema import parse_harness
    root = tmp_path / "engagements"
    root.mkdir()
    monkeypatch.setenv("MAGI_ENGAGEMENTS_ROOT", str(root))
    before = DEFAULT_HARNESS.read_text()
    live = tmp_path / "harness.yaml"
    monkeypatch.setenv("MAGI_HARNESS_YAML", str(live))
    view = HarnessFile(live)
    assert harness_cfg() == view.current() == parse_harness(before) and not live.exists()
    res = CliRunner().invoke(app, ["config", "set-budget", "max_cost_usd", "25"])
    assert res.exit_code == 0, res.output
    assert load_yaml(live)["budgets"]["max_cost_usd"] == 25
    assert {ln for ln in before.splitlines() if ln.lstrip().startswith("#")} <= set(live.read_text().splitlines())
    assert view.current()["budgets"]["max_cost_usd"] == 25 and harness_cfg() == view.current()
    assert DEFAULT_HARNESS.read_text() == before
    monkeypatch.setenv("MAGI_HARNESS_YAML", str(DEFAULT_HARNESS))
    res = CliRunner().invoke(app, ["config", "set-budget", "max_cost_usd", "30"])
    assert res.exit_code == 2 and "never written" in res.output
    assert DEFAULT_HARNESS.read_text() == before


def test_a_harness_yaml_that_is_not_utf8_is_rejected_as_a_file_that_does_not_load(tmp_path):
    """A reader that loaded a good file before keeps it."""
    path = tmp_path / "harness.yaml"
    path.write_bytes(b"coordinator:\n  planner_session: \xff\n")
    with pytest.raises(HarnessConfigError, match="not UTF-8"):
        HarnessFile(path).current()
    shutil.copy(FROZEN_HARNESS, path)
    good = HarnessFile(path)
    cfg = good.current()
    path.write_bytes(b"\xff")
    os.utime(path, ns=(1, 1))
    assert good.current() is cfg and "not UTF-8" in (good.error or "")


def test_a_harness_yaml_is_read_as_utf8_under_a_locale_that_is_not(tmp_path, monkeypatch):
    """Latin-1 would decode and parse the file, so a non-UTF-8 byte in a comment must still reject it."""
    import io

    monkeypatch.setattr(io, "text_encoding", lambda encoding, stacklevel=2: encoding or "latin-1")
    path = tmp_path / "harness.yaml"
    path.write_bytes(b"# caf\xe9\n" + FROZEN_HARNESS.read_text().encode("ascii", "replace"))
    with pytest.raises(HarnessConfigError, match="not UTF-8"):
        HarnessFile(path).current()


def test_kimi_takes_a_question_mythos_failed_and_a_confirmation_while_anthropic_cools_and_cools_alone():
    """kimi is a family of its own, after mythos in the planner and confirmer chains (`ship_kimi`)."""
    from magi.coordinator import policy as P
    from magi.runtime import health
    repo = ship_kimi(frozen_cfg())
    repo["runtime"]["providers"] = {"opencode-go": {"rate_limit": "model"}}
    assert problems(repo) == []
    assert P.family_bindings(repo, P.family_of(repo, "kimi")) == {"kimi"}
    asked = P.pick_binding(repo, "planner", tried={"mythos"})
    confirms = P.pick_binding(repo, "confirmer", exclude_families=P.author_families(repo, ["ds-mi", "mistral-large"]),
                              cooled=health.provider_bindings(repo, "anthropic"))
    assert asked is not None and confirms is not None and (asked.name, confirms.name) == ("kimi", "kimi")
    kimi = health.limited_model(repo, "kimi")
    assert kimi == repo["bindings"]["kimi"]["model"] and health.limited_model(repo, "ds-go") not in ("", kimi)


def test_class_chains_and_needs_are_never_an_engagements_role_keys(tmp_path):
    """`by_class` and `needs` are set in harness.yaml or a work file, never in engagement.yaml."""
    from magi.config.schema import roles
    from magi.engagement.loader import EngagementError, load_engagement
    from magi.engagement.settings import SETTING_KEYS
    d = scaffolded(tmp_path / "e", mode=None)
    for override in ({"by_class": {"cve": {"binding": "opus"}}}, {"needs": ["images"]}):
        amend_engagement(d, roles={"handler": override})
        with pytest.raises(EngagementError, match=next(iter(override))):
            load_engagement(d)
    assert [k for k in SETTING_KEYS if k.startswith("roles.")] == [f"roles.{r}.{k}" for r in roles("chain")
                                                                 for k in ("binding", "fallback")]


@pytest.mark.parametrize("folder", ["work", "owners"])
@pytest.mark.parametrize("text", ["- description: x\n", "lab\n", "7\n", "[]\n", ""])
def test_a_work_or_owner_file_that_is_no_mapping_is_refused_as_an_engagement_error_naming_it(
        tmp_path, monkeypatch, folder, text):
    from magi.engagement.loader import EngagementError, load_owner, load_work
    (tmp_path / folder).mkdir()
    (tmp_path / folder / "listed.yaml").write_text(text)
    monkeypatch.setenv("MAGI_CONTENT_DIR", str(tmp_path))
    with pytest.raises(EngagementError, match=r"listed\.yaml"):
        {"work": load_work, "owners": load_owner}[folder]("listed")


@pytest.mark.parametrize(("written", "read"), [("off", "off"), ('"off"', "off"), ("shadow", "shadow")])
def test_the_planners_session_written_as_a_bare_off_is_off_and_no_refused_file(tmp_path, written, read):
    """A bare `off` is false to YAML; refusing the file would leave a running coordinator on its last good value
    with the operator believing the session off."""
    from magi.config import defaults as D
    from magi.config.schema import HarnessConfigError, load_harness
    path = tmp_path / "harness.yaml"
    cfg = frozen_cfg()
    (cfg.get("coordinator") or {}).pop("planner_session", None)      # the suite's own `off`
    dump_yaml(path, cfg)
    path.write_text(path.read_text() + f"coordinator:\n  planner_session: {written}\n"
                    if "coordinator:" not in path.read_text() else
                    path.read_text().replace("coordinator:\n", f"coordinator:\n  planner_session: {written}\n", 1))
    assert D.coordinator(load_harness(path), "planner_session") == read
    path.write_text(path.read_text().replace(f"planner_session: {written}", "planner_session: on"))
    with pytest.raises(HarnessConfigError):
        load_harness(path)


def test_the_planners_session_unset_directs_wherever_its_role_names_a_binding_and_is_off_elsewhere():
    """Unset directives name stage, wrap-up and interrupt, not `retire` or `open_surface`."""
    from magi.config.schema import directs, planner_session
    cfg = frozen_cfg()
    cfg["coordinator"].pop("planner_session", None)
    assert planner_session(cfg) == "direct" and directs(cfg, "stage") and directs(cfg, "interrupt")
    assert not directs(cfg, "retire") and not directs(cfg, "open_surface")
    assert planner_session({**cfg, "roles": {k: v for k, v in cfg["roles"].items() if k != "planner"}}) == "off"
    assert planner_session({**cfg, "bindings": {}}) == "off"
    assert planner_session({**cfg, "coordinator": {"planner_session": "shadow"}}) == "shadow"
    assert planner_session({**cfg, "coordinator": {"planner_session": False}}) == "off"


def test_a_file_that_holds_a_key_no_magi_reads_is_refused_naming_the_file_the_key_and_what_to_do(tmp_path):
    """A budget or role an earlier MAGI had is refused like a misspelt one."""
    from magi.config.schema import load_harness
    from magi.engagement.loader import EngagementError, load_engagement
    d = scaffolded(tmp_path / "e", mode=None)
    for section, key, value in (("budgets", "max_chain_tracks", 4), ("roles", "assistant", {"binding": "opus"}),
                                ("roe", "blackouts", [])):
        with edit_doc(d) as doc:
            doc[section] = {key: value}
        with pytest.raises(EngagementError) as refused:
            load_engagement(d)
        assert str(refused.value) == f"{d / 'engagement.yaml'}: {section}.{key}: {UNREAD}"
        with edit_doc(d) as doc:
            del doc[section]
        assert load_engagement(d).slug == "e"
    path = tmp_path / "harness.yaml"
    dump_yaml(path, frozen_cfg())
    with edit_yaml(path) as cfg:
        cfg["roles"]["assistant"] = {"binding": "opus"}
    with pytest.raises(HarnessConfigError) as harness:
        load_harness(path)
    assert str(harness.value) == f"{path}: roles.assistant: {UNREAD}"