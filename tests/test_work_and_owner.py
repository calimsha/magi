"""An engagement's two choices: its kind of work (`content/work/`) and its target's owner (`content/owners/`). What each
file may say, which pair and mode run, the pair every reader takes, and the order of a knob's layers."""
import copy
from typing import Any, cast, get_args

import pytest
from fixtures.coordinator import coordinator, idle_runtime
from fixtures.engyaml import amend_engagement, doc_of, edit_doc, engagement, new_engagement, set_pair
from fixtures.frozen import frozen_cfg
from fixtures.profiles import owner_doc, profiles, work_doc
from fixtures.runtime import request_of
from pydantic import ValidationError

from magi.config.defaults import BUDGETS
from magi.coordinator import turns as TN
from magi.engagement.loader import (
    EngagementError,
    edit_engagement,
    load_engagement,
    load_owners,
    scaffold,
    validate_engagement,
)
from magi.engagement.profile import OwnerProfile, WorkProfile
from magi.engagement.settings import get_effective
from magi.runtime import worker_run as WR
from magi.state import EventStore
from magi.state.modes import Owner, Pair, Work

CFG = frozen_cfg()
SHARED = {"description"}                                 # the key both files take


# ---------------------------------------------------------------- what each file may say

@pytest.mark.security
@pytest.mark.parametrize("key", sorted(set(OwnerProfile.model_fields) - SHARED))
def test_a_work_file_that_names_a_key_of_the_owners_does_not_load(key):
    """G2, C2, S5: the key that says how careful the harness is with a target (its gates, its secrets, its rates) has no
    place in a kind of work's file."""
    with pytest.raises(ValidationError, match=f"(?s){key}.*not permitted"):
        WorkProfile.model_validate(work_doc("client") | {key: owner_doc("lab")[key]})


@pytest.mark.parametrize("key", sorted(set(WorkProfile.model_fields) - SHARED))
def test_an_owners_file_that_names_a_key_of_the_works_does_not_load(key):
    with pytest.raises(ValidationError, match=f"(?s){key}.*not permitted"):
        OwnerProfile.model_validate(owner_doc("client") | {key: work_doc("lab")[key]})


@pytest.mark.parametrize(("key", "lab", "unsaid"), [
    ("unremovable", "fixture", "operator"), ("asks", (), ("destroy", "stop", "flood", "delete", "change"))])
def test_what_an_owners_file_does_not_say_of_a_step_nobody_undoes_is_left_to_the_operator(key, lab, unsaid):
    doc = owner_doc("lab")
    assert getattr(OwnerProfile.model_validate(doc), key) == lab
    del doc[key]
    assert getattr(OwnerProfile.model_validate(doc), key) == unsaid


# ---------------------------------------------------------------- the pairs and their modes

SUBJECT = {"code-audit": {"kind": "repo", "value": "/workspace/src/app"}, "osint": {"kind": "domain", "value": "acme.test"}}


@pytest.mark.parametrize("owner", get_args(Owner))
@pytest.mark.parametrize("work", get_args(Work))
def test_any_kind_of_work_runs_on_any_owners_target_in_each_mode_the_owner_allows(tmp_path, work, owner):
    """Only an external surface in ctf is refused, naming the modes to ask for."""
    scope = [SUBJECT.get(work, {"kind": "host", "value": "10.0.0.5"})]
    for mode in load_owners()[owner].modes_allowed:
        d = tmp_path / mode
        if (work, mode) == ("external-surface", "ctf"):
            for asked in ("ctf", None):                       # ctf is the lab's default
                with pytest.raises(EngagementError, match="--mode supervised or --mode auto"):
                    scaffold(d, "x", work, owner, asked, cfg=CFG, scope=scope)
            assert not d.exists()
            continue
        scaffold(d, "x", work, owner, mode, cfg=CFG, scope=scope)
        eng, *_, problems = validate_engagement(d, CFG)
        assert problems == [] and (eng.work, eng.owner, eng.mode) == (work, owner, mode)
        with EventStore(d) as s:
            assert Pair.of(s.state["engagement"]) == (work, owner)


def test_an_engagement_file_with_the_old_type_key_is_refused_naming_the_two_keys_to_write(tmp_path):
    d = new_engagement(tmp_path, "x", "client", cfg=CFG)
    doc = doc_of(d)
    for gone in ("work", "owner"):
        del doc[gone]
    with pytest.raises(EngagementError) as e, EventStore(d) as s, \
            edit_engagement(d, s, cfg=CFG, source="operator", actor="operator") as ed:
        ed.doc.clear()
        ed.doc.update(doc | {"type": "client"})
    assert all(word in str(e.value) for word in ("type", "work", "owner"))


# ---------------------------------------------------------------- the pair every reader takes

@pytest.mark.security
def test_a_session_a_planner_turn_and_the_coordinator_take_the_pair_the_ledger_records(tmp_path, monkeypatch, harness_yaml):
    """C2, G2: the owner whose gates and secrets are in force is the one the ledger records. An engagement.yaml edited by
    hand to a laxer pair changes it for no reader."""
    cfg = {**copy.deepcopy(CFG), "budgets": {"target_budget": 7}}
    client = profiles("client")
    d = new_engagement(tmp_path, "x", "client", mode="supervised", cfg=cfg, scope=[{"kind": "host", "value": "10.0.0.5"}])
    set_pair(d, "lab")
    with edit_doc(d) as doc:
        del doc["mode"]          # the mode is then the owner's default, a lab's ctf
    assert (doc_of(d)["work"], doc_of(d)["owner"]) == ("flag-hunt", "lab")
    eng = load_engagement(d)
    assert (eng.work, eng.owner) == ("pentest", "client")

    c = coordinator(d, idle_runtime())
    try:
        assert (c.work, c.owner) == (client.work, client.owner) and c.store.secret_gated()
        c.reload_engagement()
        assert (c.settings.work, c.settings.owner) == (client.work, client.owner)
    finally:
        c.close()

    rt = WR.Runtime(harness_yaml, client=cast(Any, object()))
    monkeypatch.setattr(WR, "running_container", lambda _client, _name: None)
    monkeypatch.setattr(rt, "driver_for", lambda _binding, _worker: (None, {"container": "magi-runner-pi"}))
    prep = rt._preflight(d, request_of("scout"), next(iter(cfg["bindings"])))
    prep.store.close()
    assert (prep.work, prep.owner) == (client.work, client.owner)

    with EventStore(d) as s:
        turn = TN.effective_in(s, cfg)          # what a turn of the planner decides by (`turns._claim`)
    # 7 is harness.yaml's: the engagement was read, not the fallback of one that does not load
    assert (turn.work, turn.owner, turn.mode, turn.value("budgets.target_budget")) == (client.work, client.owner, "supervised", 7)


# ---------------------------------------------------------------- the layers of a knob

def test_a_knob_takes_the_highest_layer_that_sets_it(tmp_path):
    """From highest: engagement.yaml, harness.yaml, the built-in default."""
    knob = "max_concurrent_handlers"
    d = new_engagement(tmp_path, "x", "client", mode="supervised", cfg=CFG)
    built = BUDGETS[knob].default
    held = {"engagement": built + 3, "harness": built + 2, "default": built}
    cfg = {**copy.deepcopy(CFG), "budgets": {knob: held["harness"]}}
    amend_engagement(d, budgets={knob: held["engagement"]})
    drop = {"engagement": lambda: amend_engagement(d, budgets={}), "harness": lambda: cfg["budgets"].clear(),
            "default": lambda: None}
    names = {"engagement": "engagement", "harness": "harness", "default": "harness"}
    for layer, value in held.items():
        got = get_effective(d, cfg).get(f"budgets.{knob}")
        assert (got.value, got.origin) == (value, names[layer]), layer
        drop[layer]()


def test_the_proof_floor_is_the_kind_of_works_on_every_owners_target(tmp_path):
    """A code audit records a high finding on its reachability; a pentest asks for a checked proof."""
    for pair, floor in (("code-audit/client", "off"), ("osint/program", "off"), ("flag-hunt/client", "off"),
                        ("pentest/own", "high"), ("external-surface/client", "high"), ("red-team/client", "high"),
                        ("bug-bounty/own", "high")):
        d = new_engagement(tmp_path / pair, "x", pair, mode="supervised", cfg=CFG)
        got = get_effective(d, CFG).get("roe.proof_floor")
        assert (got.value, got.origin) == (floor, "work"), pair
    assert engagement("pentest/own").roe.proof_floor is None
