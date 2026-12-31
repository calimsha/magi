"""Engagement modes and the unknown-host policy (`state/modes.py`) per combination: gate policy, unknown hosts, the
scope check, the prompt's head, and the one vocabulary the models and profiles share."""
from __future__ import annotations

import itertools
from typing import get_args

import pytest
from fixtures.content import CONTENT, real_skills
from fixtures.coordinator import CFG
from fixtures.engyaml import engagement, new_engagement
from fixtures.ledger_seed import refused
from fixtures.linecheck_scope import passed
from fixtures.profiles import Profiles, profiles, shipped, variant
from fixtures.scope import scope_check
from fixtures.worker import refusal, scope_ctx

from magi.coordinator import gate_kinds as GK
from magi.coordinator import policy as P
from magi.engagement.loader import load_owners, load_works
from magi.engagement.models import Engagement, ScopeEntry
from magi.engagement.profile import OwnerProfile, gate_policy_in_force, unknown_hosts_in_force
from magi.engagement.settings import SPECS, SettingError, change_settings, get_effective
from magi.mcp.worker import OUT_DENIED, OUT_UNDECLARED
from magi.runtime.prompt import build_system_prompt
from magi.state import EventStore
from magi.state import gate_ask as GA
from magi.state import gate_table as TB
from magi.state import modes as M
from magi.state.models import EngagementInit, GateKind, GateOpen, ScopeAdd, ScopeKind
from magi.state.modes import Mode, Owner, UnknownHosts, UnknownHostsPolicy, Work
from magi.web.settings_view import setting_row

MODES = ("supervised", "auto", "ctf")
POLICIES = ["refuse", "gate", "allow", "add"]
KINDS = get_args(GateKind)
PROFILES = shipped()


def _profiles() -> dict[str, Profiles]:
    """The shipped profiles and lab variants (every kind relaxed, blocked, denied, unset), and each with no contact."""
    base = PROFILES["lab"]
    variants = {f"lab-all-{p}": variant(base, gate_policy=dict.fromkeys(KINDS, p))
                for p in ("auto_log", "block", "deny")}
    variants["lab-unset"] = variant(base, gate_policy={})
    return {**PROFILES, **variants, **{f"{n}-no-contact": variant(p, contact="none")
                                       for n, p in {**PROFILES, **variants}.items()}}


# what roe.auto_approve may name
APPROVABLE = ("noise", "state-change", "cred-use", "capability", "new-host", "scope", "account", "promote")


# a work that contacts nothing: what each kind it holds comes to at the loosest, per mode
NO_CONTACT = {**{(m, k): "deny" for m in MODES for k in ("state-change", "state-change-own", "cred-use", "account",
                                                         "destructive")},
              ("supervised", "active-interaction"): "block", ("ctf", "active-interaction"): "block",
              ("auto", "active-interaction"): "deny"}            # unattended: nobody answers a wait


def _ruled(mode: str, prof: Profiles, kind: str, approve=(), fixtures="off") -> str:
    """The ruling the design states for `prof`: its owner's (`_gate_oracle`), or the stricter `NO_CONTACT`."""
    owners = _gate_oracle(mode, dict(prof.owner.gate_policy), kind, approve, fixtures)
    held = NO_CONTACT.get((mode, kind), owners) if prof.work.contact == "none" else owners
    return max(owners, held, key=("auto_log", "block", "deny").index)


def _gate_oracle(mode: str, profile: dict, kind: str, approve=(), fixtures="off") -> str:
    if kind == "out-of-scope":
        return "deny"
    if kind in ("budget", "operator", "check"):
        return "block"
    if kind == "access":                                 # an access our side lacks: the type's word, in every mode
        return profile.get(kind, "block")
    if kind == "account-exclusive":                      # it only narrows the run: approved unattended, by no entry
        return "block" if mode == "supervised" else "auto_log"
    if kind == "state-change-own":                       # a state change on a fixture of the asking row
        if fixtures == "own" and profile.get("state-change") != "deny":
            return "auto_log"
        kind = "state-change"
    if mode == "ctf":
        return "auto_log"
    p = profile.get(kind, "block")
    if kind == "destructive" and p == "auto_log":
        p = "block"
    if mode == "auto" and p == "block":                  # unattended: nothing waits
        return "auto_log" if kind == "checkpoint" or (kind in approve and kind in APPROVABLE) else "deny"
    return p


# ---------------------------------------------------------------- gates


@pytest.mark.security
@pytest.mark.parametrize("fixtures", ["off", "own"])
@pytest.mark.parametrize("approve", [(), APPROVABLE, KINDS])
def test_the_gate_policy_of_every_mode_owner_and_gate_kind(approve, fixtures):
    for (name, prof), mode, kind in itertools.product(_profiles().items(), M.MODES, KINDS):
        got = M.gate_policy(mode, prof.owner.gate_policy, prof.work.contact, kind, approve, fixtures)
        assert got == _ruled(mode, prof, kind, approve, fixtures), (name, mode, kind)


@pytest.mark.security
def test_a_refused_kind_is_denied_under_every_mode_owner_and_standing_approval_and_no_other_ruling_moves():
    """Alone and beside another kind in one gate; a crack is refused and no other question of the operator's."""
    for (name, prof), mode, step in itertools.product(_profiles().items(), MODES, get_args(M.Refusable)):
        roe = {"auto_approve": list(APPROVABLE), "fixtures": "own"}
        free, eng = (engagement(prof.name, mode, roe={**roe, **more}) for more in ({}, {"refused": [{"step": step}]}))
        for kind in KINDS:
            gate = {"handler": "10.0.0.5", "kind": kind, "next_step": "x", "status": "pending", "facts": {}}
            said = [P.open_gate_policy(prof.owner, prof.work.contact, e, gate) for e in (free, eng)]
            assert said[1] == ("deny" if kind.removesuffix("-own") == step else said[0]), (name, mode, step, kind)
            assert kind.removesuffix("-own") != step or gate_policy_in_force(eng, prof.owner, prof.work.contact, kind) == "deny"
        for gate, held in (({"kind": "state-change", "facts": {"burst": ["/login"]}}, ("noise", "state-change")),
                           ({"kind": "operator", "ask": "crack"}, ("crack",)),
                           *(({"kind": TB.TABLE[ask].policy, "ask": ask}, (TB.TABLE[ask].policy,)) for ask in TB.ONCE)):
            if step in held:
                assert P.open_gate_policy(prof.owner, prof.work.contact, eng, {"handler": "10.0.0.5", "next_step": "x", **gate}) == "deny", (name, mode, gate)


# the kinds that contact the subject: denied whoever owns it
OSINT_HELD = dict.fromkeys(("state-change", "state-change-own", "cred-use", "account", "destructive"), "deny")


@pytest.mark.security
@pytest.mark.parametrize("owner", get_args(M.Owner))
def test_osint_contacts_nothing_on_any_owners_target(owner):
    """Over the shipped files, in every mode the owner allows and with every standing approval."""
    prof = profiles(f"osint/{owner}")
    for mode in prof.owner.modes_allowed:
        eng = engagement(f"osint/{owner}", mode, roe={"auto_approve": list(APPROVABLE), "fixtures": "own"})
        rulings = {k: gate_policy_in_force(eng, prof.owner, prof.work.contact, k) for k in KINDS}
        assert {k: rulings[k] for k in OSINT_HELD} == OSINT_HELD, (owner, mode)
        assert rulings["active-interaction"] in ("block", "deny"), (owner, mode)


@pytest.mark.security
def test_a_critical_path_makes_a_wait_of_no_denial_a_work_that_contacts_nothing_owes():
    """On a critical path the contacting kinds stay denied, and active interaction waits for the operator."""
    prof = _profiles()["lab-all-auto_log-no-contact"]
    st = {"findings": [{"id": "F-001", "scope_item": "10.0.0.5", "severity": "critical", "review": "pending"}]}
    eng = engagement("lab", "auto", roe={"auto_approve": list(APPROVABLE), "fixtures": "own"})
    for kind in ("state-change", "state-change-own", "cred-use", "account", "destructive", "active-interaction"):
        gate = {"handler": "10.0.0.5", "kind": kind, "next_step": "x", "status": "pending", "facts": {"finding": "F-001"}}
        want = "block" if kind == "active-interaction" else "deny"
        assert P.open_gate_policy(prof.owner, prof.work.contact, eng, gate, st=st) == want, kind


HOSTS = {"private": "10.10.14.9", "cgnat": "100.64.1.2", "private cidr": "172.16.5.0/24", "ula": "fd00::1",
         "lab name": "dc01.box.htb", "public ip": "198.18.0.1", "public name": "attacker.io",
         "placeholder": "FUZZ.box.htb", "dotless": "fileserver", "loopback": "127.0.0.1", "wide": "10.0.0.0/8",
         "none": ""}
LAB_HOSTS = {"private", "cgnat", "private cidr", "ula", "lab name"}


@pytest.mark.parametrize(("kind", "ask"), [("operator", TB.CRACK), *((TB.TABLE[ask].policy, ask) for ask in TB.ONCE)])
def test_a_crack_and_an_ask_of_one_run_wait_for_the_operator_under_every_mode_owner_and_pre_approval(kind, ask):
    gate = {"handler": "10.0.0.5", "kind": kind, "ask": ask, "next_step": "x", "status": "pending", "facts": {}}
    for (name, prof), mode in itertools.product(_profiles().items(), MODES):
        eng = engagement(prof.name, mode, roe={"auto_approve": list(APPROVABLE), "fixtures": "own"})
        assert P.open_gate_policy(prof.owner, prof.work.contact, eng, gate) == "block", (name, mode)


def test_a_host_gate_is_approved_unattended_only_for_a_lab_host_and_in_ctf_for_what_the_target_led_to():
    for (name, prof), mode, (what, host) in itertools.product(_profiles().items(), MODES, HOSTS.items()):
        eng = engagement(prof.name, mode, roe={"auto_approve": ["scope"]})
        base = _gate_oracle(mode, dict(prof.owner.gate_policy), "scope", ["scope"])
        want = ("deny" if mode == "auto" else "block") if base == "auto_log" and (mode == "ctf" or what not in LAB_HOSTS) else base
        owner, contact = prof.owner, prof.work.contact
        assert P.open_gate_policy(owner, contact, eng, {"kind": "scope", "host": host}) == want, (name, mode, what)
        for kind in KINDS:
            led = {"kind": kind, "host": host, "facts": {GA.TAKEN: "a record of 10.0.0.5 names it"}}
            if kind != "scope" or mode == "ctf":
                assert P.open_gate_policy(owner, contact, eng, led) == \
                    M.gate_policy(eng.mode, owner.gate_policy, contact, kind, ["scope"])
    assert P.open_gate_policy(PROFILES["lab"].owner, "remote", engagement("lab", "ctf"),
                              {"kind": "scope"}) == "block"                                             # no host at all


def test_a_tool_request_is_approved_by_policy_only_where_the_engagement_or_its_owner_installs():
    """`roe.installs`, else the owner's `installs`, decides it in every mode; every shipped owner says `gate`."""
    project = {"project": "/workspace/app/requirements.txt", "requirements": ["flask==3.0.0"]}
    installing = {f"{t} installing": variant(p, installs="auto") for t, p in PROFILES.items()}
    for (t, prof), mode, said in itertools.product({**PROFILES, **installing}.items(), MODES, (None, "gate", "auto")):
        eng = engagement(prof.name, mode, roe={"installs": said} if said else {})
        owner, contact = prof.owner, prof.work.contact
        want = "auto_log" if (said or ("auto" if t in installing else "gate")) == "auto" else "block"
        for facts in ({"tool": "grpcurl"}, {"packages": ["flex", "gperf"]}, project):
            got = P.open_gate_policy(owner, contact, eng, {"kind": "operator", "ask": "tool", "facts": facts})
            assert got == want, (t, mode, said, facts)
        assert P.open_gate_policy(owner, contact, eng, {"kind": "operator", "ask": "question"}) == "block", (t, mode)


def test_ctf_approves_a_targets_attempt_ceiling_and_every_other_budget_gate_waits_in_every_mode():
    """The ceiling is approved only in ctf with a spend ceiling in force."""
    def row(ev: dict) -> dict:
        return {"kind": ev["gate_kind"], **({"ask": ev["ask"]} if "ask" in ev else {})}
    ceiling, spawn = row(GK.attempt_ceiling_gate("10.0.0.5", 4, 4, 4)), row(GK.spawn_budget_gate("10.0.0.5", 3, 3))
    cost = row(GK.cost_ceiling_gate(10.0, 10.0, 10.0))
    for (t, prof), mode in itertools.product(PROFILES.items(), MODES):
        eng = engagement(t, mode)                       # the model takes any mode: no profile check
        want = "auto_log" if mode == "ctf" else "block"
        owner, contact = prof.owner, prof.work.contact
        assert P.open_gate_policy(owner, contact, eng, ceiling, cost_ceiling=50.0) == want, (t, mode)
        assert P.open_gate_policy(owner, contact, eng, ceiling) == "block", (t, mode)
        assert P.open_gate_policy(owner, contact, eng, ceiling, cost_ceiling=0) == "block", (t, mode)
        for spend_ceiling in (0.0, 50.0):
            assert P.open_gate_policy(owner, contact, eng, spawn, cost_ceiling=spend_ceiling) == \
                P.open_gate_policy(owner, contact, eng, cost, cost_ceiling=spend_ceiling) == "block", (t, mode)


# ---------------------------------------------------------------- the unknown-host policy


def test_the_unknown_host_policy_in_force_per_type_mode_and_setting():
    for (t, prof), mode, setting in itertools.product(PROFILES.items(), MODES, (None, "refuse", "gate", "allow")):
        eng = engagement(t, mode, scope={"unknown_hosts": setting}) if setting else engagement(t, mode)
        want = setting or ("add" if mode == "ctf" else prof.owner.unknown_hosts)
        assert unknown_hosts_in_force(eng, prof.owner) == want, (t, mode, setting)
    with pytest.raises(ValueError, match="unknown_hosts"):
        engagement("lab", "ctf", scope={"unknown_hosts": "add"})            # derived: never a value the file takes


def _lab_dir(tmp_path, mode, cfg=CFG):
    return new_engagement(tmp_path / "e", "e", "lab", mode=mode, cfg=cfg)


def _resolved(eff, key):
    """(value, origin, default, default origin) of setting `key`."""
    s = eff.get(key)
    return s.value, s.origin, s.default, s.default_origin


def _set(d, store, key, value, cfg=CFG):
    change_settings(d, store, {key: value}, source="web", cfg=cfg)


@pytest.mark.parametrize("mode", MODES)
def test_the_unknown_hosts_setting_shows_the_policy_in_force_and_never_offers_add(tmp_path, mode):
    d = _lab_dir(tmp_path, mode)
    derived, origin = ("add", "mode") if mode == "ctf" else ("refuse", "owner")
    eff = get_effective(d, CFG)
    assert _resolved(eff, "scope.unknown_hosts") == (derived, origin, derived, origin)
    assert eff.choices("scope.unknown_hosts") == ("refuse", "gate", "allow")
    assert list(setting_row(eff, "scope.unknown_hosts")["control"]["choices"]) == ["refuse", "gate", "allow"]
    with pytest.raises(SettingError):
        _set(d, EventStore(d), "scope.unknown_hosts", "add")
    _set(d, EventStore(d), "scope.unknown_hosts", "gate")
    assert _resolved(get_effective(d, CFG), "scope.unknown_hosts") == ("gate", "engagement", derived, origin)


def test_roe_auto_approve_is_a_setting_that_reaches_the_policy_in_force(tmp_path):
    d = _lab_dir(tmp_path, "auto")
    store = EventStore(d)
    assert get_effective(d, CFG).value("roe.auto_approve") == []
    _set(d, store, "roe.auto_approve", "noise, scope")
    eff = get_effective(d, CFG)
    assert eff.value("roe.auto_approve") == ["noise", "scope"] and eff.eng.roe.auto_approve == ["noise", "scope"]
    assert gate_policy_in_force(eff.eng, eff.owner, eff.work.contact, "noise") == "auto_log"
    assert gate_policy_in_force(eff.eng, eff.owner, eff.work.contact, "state-change") == "deny"
    with pytest.raises(SettingError, match="destructive"):
        _set(d, store, "roe.auto_approve", "destructive")


# ---------------------------------------------------------------- the revise rounds of a mode

def test_a_finding_takes_one_revise_round_in_ctf_and_two_elsewhere_by_the_mode_in_force(tmp_path):
    d = _lab_dir(tmp_path, "ctf")
    store = EventStore(d)
    revise = {"kind": "finding.review", "id": "F-001", "verdict": "revise", "note": "gap", "reviewer": "glm"}
    store.apply({"kind": "finding.add", "title": "a flaw", "severity": "low", "artifact": "findings/a.md"})
    store.apply(revise)
    refused(store, revise, match="revised 1x")
    _set(d, store, "mode", "supervised")
    store.apply(revise)
    refused(store, revise, match="revised 2x")
    assert store.verify()


# what the worker's scope check does with one undeclared destination, per policy value
ENFORCED = {what: HOSTS[what]
            for what in ("private", "lab name", "public ip", "public name", "placeholder", "dotless")}


def _check(tmp_path, policy: UnknownHostsPolicy, host: str, *, rules: bool = True) -> tuple[str, str, list, list]:
    """(outcome, refusal text, scope rules, scope gates) of `curl http://<host>/` from a handler's context that
    declares 10.0.0.1 and excludes 10.0.0.250."""
    ctx = scope_ctx(tmp_path, policy=policy, out=["host 10.0.0.250"], rules=rules)
    reason = refusal(passed, ctx, f"curl http://{host}/")
    out, text = ("ran", "") if reason is None else ("refused", reason)
    st = ctx.store.state
    return (out, text, [(r["host"], r["action"], r.get("note")) for r in st.get("scope_rules", [])],
            [(g["kind"], g["host"], g["handler"]) for g in st["gates"]["open"]])


def _destination(host: str) -> str:
    """The destination as the check names it, for `curl http://<host>/` against a scope that does not declare it."""
    v = scope_check("host 10.0.0.1").verdict(f"curl http://{host}/")
    assert v is not None and not v.explicit
    return v.host


# `gate` and `add` branch on what the host is (the lab hosts `add` lets into the scope: test_auto_scope.py); `refuse` and
# `allow` never look at it, so one lab host and one public one stand for it
LAB = ("private", "lab name")
UNDECLARED = [(policy, what) for policy in ("gate", "add") for what in ENFORCED if policy == "gate" or what not in LAB] + [
    (policy, what) for policy in ("refuse", "allow") for what in ("private", "public name")]


@pytest.mark.parametrize(("policy", "what"), UNDECLARED)
def test_an_undeclared_destination_under_each_policy_value(tmp_path, policy, what):
    host = _destination(ENFORCED[what])
    out, text, rules, gates = _check(tmp_path, policy, ENFORCED[what])
    if policy == "gate":
        want = ("refused", [], [("scope", host, "h1")])
    elif policy == "allow":
        want = ("ran", [], [])
    else:
        want = ("refused", [], [])
    assert (out, [(h, a) for h, a, _ in rules], gates) == want
    if out == "refused":
        assert text.startswith(OUT_UNDECLARED) and host in text
    # the rule that refused, by a token of its text: the scope gate asked for, ctf's limit, the placeholder rule
    assert ("gate_request" in text) is (out == "refused" and policy != "gate")
    assert ("ctf" in text) is (policy == "add" and what != "placeholder")
    assert ("placeholder" in text) is (policy == "add" and what == "placeholder")


def test_a_counted_destination_the_check_still_refuses_is_refused_and_never_added(tmp_path):
    host = ENFORCED["private"]
    out, text, rules, gates = _check(tmp_path, "add", host, rules=False)    # a check that never reads the rules
    assert (out, rules, gates) == ("refused", [], [])
    assert text.startswith(OUT_UNDECLARED) and host in text and "gate_request" not in text


@pytest.mark.security
@pytest.mark.parametrize("policy", POLICIES)
def test_scope_out_beats_every_policy_value_whatever_the_line_names_first(tmp_path, policy):
    for i, cmd in enumerate(("curl http://10.0.0.250/", "curl http://10.10.14.9/ http://10.0.0.250/",
                             "nmap -sn 10.0.0.248/29", "nmap -sn 10.0.0.240-255", "nmap -iR 50")):
        ctx = scope_ctx(tmp_path / str(i), policy=policy, out=["host 10.0.0.250"])
        reason = refusal(passed, ctx, cmd)
        assert reason is not None and reason.startswith(OUT_DENIED) and not ctx.store.state["gates"]["open"], (policy, cmd)
        assert not ctx.store.state.get("scope_rules"), (policy, cmd)
        assert "random targets" in reason if "-iR" in cmd else "10.0.0.250" in reason, (policy, cmd, reason)


# ---------------------------------------------------------------- the system prompt


PAIRS = [("lab", "supervised"), ("lab", "auto"), ("lab", "ctf")]


@pytest.mark.parametrize(("type_", "mode"), PAIRS)
def test_the_system_prompt_states_the_mode_in_force(type_, mode):
    def head(m):
        prompt = build_system_prompt(CONTENT, "handler", engagement(type_, m), *PROFILES[type_], real_skills())
        return prompt.split("\n\n---\n\n", 1)[0]
    assert M.MODES[mode].prompt in head(mode)
    assert len({head(m) for m in MODES}) == len(MODES)


def test_the_vocabulary_is_declared_once_and_the_models_and_the_profiles_agree():
    assert set(load_works()) == set(get_args(Work)) and set(load_owners()) == set(get_args(Owner))
    assert get_args(Mode) == tuple(M.MODES) == MODES == SPECS["mode"].choices
    assert get_args(UnknownHostsPolicy) == (*get_args(UnknownHosts), "add")
    fields = {(m.__name__, f): m.model_fields[f].annotation for m, f in (
        (EngagementInit, "work"), (EngagementInit, "owner"), (EngagementInit, "mode"),
        (GateOpen, "gate_kind"), (ScopeAdd, "entry_kind"), (Engagement, "work"), (Engagement, "owner"),
        (Engagement, "mode"), (ScopeEntry, "kind"),
        (OwnerProfile, "default_mode"), (OwnerProfile, "unknown_hosts"))}
    assert fields == {("EngagementInit", "work"): Work, ("EngagementInit", "owner"): Owner, ("EngagementInit", "mode"): Mode,
                      ("GateOpen", "gate_kind"): GateKind, ("ScopeAdd", "entry_kind"): ScopeKind,
                      ("Engagement", "work"): Work, ("Engagement", "owner"): Owner, ("Engagement", "mode"): Mode,
                      ("ScopeEntry", "kind"): ScopeKind, ("OwnerProfile", "default_mode"): Mode,
                      ("OwnerProfile", "unknown_hosts"): UnknownHosts}
    assert all(set(w.scope_kinds) <= set(get_args(ScopeKind)) for w in load_works().values())
    for o in load_owners().values():
        assert set(o.modes_allowed) <= set(MODES)
        assert set(o.gate_policy) <= set(KINDS) and o.unknown_hosts in get_args(UnknownHosts)
    assert TB.kinds(lambda row: True) == KINDS and {row.policy for row in TB.TABLE.values()} == set(KINDS)
