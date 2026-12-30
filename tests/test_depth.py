"""How far a run goes (`roe.depth`, `docs/security.md` S3): under `recon` no target is made and no handler, helper or
research session starts, whoever asks, each refusal naming the setting; turned to `testing` in the same ledger, each act
goes through. The registry through the CLI and the coordinator's own admission and gate effects; no model, no Docker."""

import pytest
from fixtures.coordinator import FakeRuntime, capture_log, coordinator
from fixtures.engyaml import doc_of, edit_doc, new_engagement, scoped, text_of
from fixtures.frozen import frozen_cfg
from fixtures.ledger_seed import rows_of
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.web import signed_in
from typer.testing import CliRunner

from magi.cli.main import app
from magi.coordinator import admission as AD
from magi.coordinator import seeding as SD
from magi.coordinator import targets as TG
from magi.engagement.loader import load_owner
from magi.engagement.settings import SettingError, change_settings, get_effective
from magi.state import EventStore, Refused
from magi.state import holds as HD
from magi.state import rows as RW
from magi.state.fold.control import recorded_settings

WILD = "*.acme.test"
BY_COMMAND, BY_SCOPE, BY_GATE, BY_NEW_HOST = (f"{n}.acme.test" for n in ("one", "two", "three", "four"))
REFUSED = (HD.Asker.STAGE, HD.Asker.SETTLING, HD.Asker.HELPER, HD.Asker.RESEARCH)
ADMITTED = (HD.Asker.SCOUT, HD.Asker.RESCOUT, HD.Asker.REVIEW, HD.Asker.TURN, HD.Asker.MESSAGE)


def _magi(d, *words: str):
    return CliRunner().invoke(app, [*words, "--dir", str(d)])


def _ledger(tmp_path):
    """An external surface of one wildcard set to `recon`, its inventory holding each host the test promotes."""
    d = scoped(tmp_path, [("domain", WILD)], type_="external-surface/client")
    with EventStore(d) as s:
        change_settings(d, s, {"roe.depth": "recon"}, cfg=frozen_cfg())
        s.apply_many([{"kind": "inventory.upsert", "asset": h, "cls": "in", "evidence": "seen"}
                      for h in (BY_COMMAND, BY_SCOPE, BY_GATE, BY_NEW_HOST)])
    return d


@pytest.mark.security
def test_s3_under_recon_no_target_is_made_and_no_handler_starts_until_the_operator_sets_testing(tmp_path):
    """S3: under `recon` no target is made and no handler, helper or research session starts, each refusal naming the
    setting; scouts, reviews and the planner go on. Set to `testing` in the same ledger, each goes through."""
    d = _ledger(tmp_path)
    c = coordinator(d, FakeRuntime([]))
    commands = [("inventory", "promote", BY_COMMAND), ("scope", "promote", BY_SCOPE)]
    before = set(rows_of(d))
    for words in commands:
        said = _magi(d, *words)
        assert said.exit_code == 2 and "roe.depth" in said.output, words
    offered = {a["slug"]: a for a in signed_in(d.parents[1]).get(f"/api/e/{'/'.join(d.parts[-2:])}/actions").json()["commands"]}
    assert not offered["inventory-promote"]["available"] and offered["inventory-promote"]["reason"] == HD.WORDS[HD.RECON]
    [kept] = TG.promote_approved(c, [BY_GATE]).events
    assert "roe.depth" in str(kept)
    assert "roe.depth" in TG.place_new_host(c, BY_NEW_HOST, None, WILD, as_target=True)
    with pytest.raises(Refused, match="roe.depth"):
        c.store.apply({"kind": "coverage.set", "scope_item": BY_GATE})
    assert set(rows_of(d)) == before
    for asker in REFUSED:
        assert "roe.depth" in str(AD.refusal(c, AD.Start(asker))), asker
    assert [a for a in ADMITTED if AD.refusal(c, AD.Start(a)) is not None] == []

    assert _magi(d, "set", "roe.depth", "testing").exit_code == 0
    c.reload_engagement()
    for words in commands:
        assert _magi(d, *words).exit_code == 0, words
    c.poll_commands()
    c.store.apply_many(TG.promote_approved(c, [BY_GATE]).events)
    assert "queued as its own target" in TG.place_new_host(c, BY_NEW_HOST, None, WILD, as_target=True)
    assert set(rows_of(d)) - before >= {BY_COMMAND, BY_SCOPE, BY_GATE, BY_NEW_HOST}
    assert [a for a in (*REFUSED, *ADMITTED) if AD.refusal(c, AD.Start(a)) is not None] == []


def test_a_new_engagement_stands_at_its_kind_of_works_depth_for_the_owner_and_its_file_holds_only_one_the_operator_named(tmp_path):
    """`--depth` alone writes `roe.depth` into the file, and `recon` is refused, before anything is created, where the
    admission would be the map."""
    def new(pair: str, *more: str):
        work, owner = pair.split("/")
        slug = "-".join((work, *(m.strip("-") for m in more)))
        done = CliRunner().invoke(app, ["new", slug, "--work", work, "--owner", owner, "--mode", "supervised",
                                        "--scope", f"domain {WILD}", "--root", str(tmp_path), *more])
        return done, tmp_path / load_owner(owner).directory / slug

    for pair, named, depth, origin in (
            ("external-surface/client", None, "recon", "work"), ("external-surface/program", None, "recon", "work"),
            ("external-surface/own", None, "testing", "harness"), ("pentest/client", None, "testing", "harness"),
            ("external-surface/client", "testing", "testing", "engagement"),
            ("pentest/client", "recon", "recon", "engagement")):
        done, d = new(pair, *(("--depth", named) if named else ()))
        assert done.exit_code == 0, done.output
        got = get_effective(d, frozen_cfg()).get("roe.depth")
        assert (doc_of(d).get("roe", {}).get("depth"), got.value, got.origin) == (named, depth, origin), (pair, named)
        with EventStore(d) as s:
            assert HD.recon(s.state) == (depth == "recon"), (pair, named)
    refused, d = new("flag-hunt/client", "--depth", "recon")
    assert refused.exit_code == 2 and "roe.depth" in refused.output and not d.exists()


def _reset(d) -> None:
    assert _magi(d, "set", "roe.depth", "testing").exit_code == 0
    said = _magi(d, "reset", "roe.depth")
    assert said.exit_code == 0 and '"recon" (work' in said.output, said.output


def _never_named(d) -> None:
    """`d` as its ledger stands where nothing recorded a depth, its file naming none."""
    with edit_doc(d) as doc:
        del doc["roe"]["depth"]
    with EventStore(d) as s:
        assert "roe.depth" not in recorded_settings(s)


@pytest.mark.security
@pytest.mark.parametrize(("created", "unnamed"), [(None, _reset), ("testing", _never_named)])
@pytest.mark.parametrize("by_pass", [False, True])
def test_s3_a_clients_external_surface_whose_file_names_no_depth_is_under_recon_and_promotes_nothing(
        tmp_path, created, unnamed, by_pass):
    """S3: the key reset, or absent from a file whose ledger records no depth: a promotion by command is refused with
    the setting named, before any pass and after one, and no row is made; no handler starts."""
    d = new_engagement(tmp_path / "e", "e", "external-surface/client", depth=created,
                       scope=[{"kind": "domain", "value": WILD}])
    with EventStore(d) as s:
        s.apply({"kind": "inventory.upsert", "asset": BY_COMMAND, "cls": "in", "live": True, "evidence": "seen"})
    unnamed(d)
    before = set(rows_of(d))
    c = coordinator(d, FakeRuntime([])) if by_pass else None
    for words in (("inventory", "promote", BY_COMMAND), ("scope", "promote", BY_SCOPE)):
        said = _magi(d, *words)
        assert said.exit_code == 2 and "roe.depth" in said.output, words
    c = c or coordinator(d, FakeRuntime([]))
    assert HD.recon(c.store.state) and set(rows_of(d)) == before
    assert "roe.depth" in str(AD.refusal(c, AD.Start(HD.Asker.STAGE)))


def test_the_map_is_not_admitted_beside_a_recon_the_file_does_not_name(tmp_path):
    """`admission: map` is refused beside a client's unnamed `recon`, naming both ways out, and changes nothing.
    Written by hand it keeps the run from starting, and the file still takes a depth."""
    cfg, d = frozen_cfg(), scoped(tmp_path, [("domain", WILD)], type_="external-surface/client")
    was = text_of(d)
    said = _magi(d, "set", "admission", "map")
    assert said.exit_code == 2 and "admission to inventory" in said.output and "roe.depth to testing" in said.output
    assert text_of(d) == was
    with edit_doc(d) as doc:
        doc["admission"] = "map"
    assert "roe.depth to testing" in (get_effective(d, cfg).refusal() or "")
    assert _magi(d, "set", "roe.depth", "testing").exit_code == 0
    assert get_effective(d, cfg).refusal() is None


@pytest.mark.security
def test_s3_a_scope_edit_that_removes_the_last_range_makes_no_named_host_a_target_under_recon(tmp_path):
    """S3: removing the wildcard leaves the map in force beside `recon`, so the run refuses the file and the store
    refuses the named host's row by a split and by a seed. A range's row is still seeded."""
    host = "app.other.test"
    d = scoped(tmp_path, [("domain", WILD), ("host", host)], type_="client")
    with EventStore(d) as s:
        change_settings(d, s, {"roe.depth": "recon"}, cfg=frozen_cfg())
    c = coordinator(d, FakeRuntime([]))
    said = capture_log(c)
    SD.seed(c)
    assert _magi(d, "scope", "remove", "in", WILD, "--yes").exit_code == 0
    c.reload_engagement()
    TG.place_mapped(c)
    assert any("roe.depth: recon makes no target" in x and "set admission to inventory" in x for x in said)
    assert "roe.depth" in (get_effective(d, frozen_cfg()).refusal() or "")
    for event in ({"kind": "coverage.decompose", "scope_item": RW.HOSTS, "hosts": [host]},
                  {"kind": "coverage.seed", "items": [host]}):
        with pytest.raises(Refused, match="not made a target.*roe.depth"):
            c.store.apply(event)
    c.store.apply({"kind": "coverage.seed", "items": ["10.0.0.0/24"]})
    assert set(rows_of(d)) == {WILD, RW.HOSTS, "10.0.0.0/24"}
    c.close()


def test_recon_stands_only_where_the_admission_in_force_is_the_inventorys(tmp_path):
    """The map would make targets under `recon`, so it is refused beside `admission: map`, whichever of the two is set
    last; the two set together stand."""
    cfg, d = frozen_cfg(), scoped(tmp_path, [("host", "app.acme.test")], type_="client")
    with EventStore(d) as s:
        assert get_effective(d, cfg).value("roe.depth") == "testing"
        with pytest.raises(SettingError, match="set admission to inventory"):
            change_settings(d, s, {"roe.depth": "recon"}, cfg=cfg)
        change_settings(d, s, {"roe.depth": "recon", "admission": "inventory"}, cfg=cfg)
        assert HD.recon(s.state)
        with pytest.raises(SettingError, match="roe.depth"):
            change_settings(d, s, reset=["admission"], cfg=cfg)
