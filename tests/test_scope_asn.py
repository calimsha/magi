"""The `asn` scope kind: an entry that names an autonomous system and covers no destination, the `cidr` entries the
operator records from it with `magi scope expand`, and what a run start says of an entry never expanded."""

import pytest
from fixtures.engyaml import doc_of, edit_doc, engagement_model, scoped
from fixtures.frozen import frozen_cfg
from fixtures.profiles import profiles, sides
from fixtures.registries import ACME, HOSTER, Registries, acme
from fixtures.scope_verdicts import CFG, blocked
from fixtures.web import actions, command, seeded_client
from pydantic import ValidationError

from magi.commands import execute
from magi.commands import expansion as EX
from magi.commands.core import CommandError, Ctx
from magi.commands.runs import RunManager
from magi.engagement.loader import (
    EngagementError,
    asn_section,
    load_engagement,
    parse_scope_line,
    record_expansion,
)
from magi.engagement.profile import check_against_profiles
from magi.exec.scope import ScopeCheck
from magi.state import EventStore
from magi.state.refusal import Refused

HOST = "198.18.0.5"
OWN, OWN6, HOSTED, THEIRS = "198.18.2.0/24", "2001:2:1::/48", "198.18.100.0/24", "198.18.113.0/24"


def _engagement(tmp_path):
    """A client engagement whose scope.in holds one host and AS64496, and whose scope.out holds AS64511."""
    return scoped(tmp_path, [("host", HOST), ("asn", "AS64496")], type_="client", out=[("asn", "AS64511")])


def _run(d, name: str, raw: dict, confirm: str | None = "yes") -> str:
    """Registry command `name` on `d` as the CLI runs it: its answer."""
    ctx = Ctx(root=d.parents[1], eng_dir=d, source="cli", runs=RunManager(), cfg=frozen_cfg, docker=lambda: None)
    try:
        return execute(ctx, name, raw, confirm=confirm)
    finally:
        ctx.close()


def _expand(d, asn: str, *prefixes: str, every: bool = False, confirm: str | None = "yes") -> str:
    """`magi scope expand` on `d` as the CLI runs it: its answer."""
    return _run(d, "scope expand", {"asn": asn, "prefix": list(prefixes), "all": every}, confirm)


def _recorded(d) -> tuple[dict, dict, list]:
    """What an expansion may change of `d`: the `cidr` entries of both sections and the ledger's events on them."""
    return _cidrs(d), _cidrs(d, "out"), _scope_events(d)


def _cidrs(d, section: str = "in") -> dict[str, str]:
    """{value: note} of the `cidr` entries of `d`'s scope.<section>."""
    return {e["value"]: e.get("note", "") for e in doc_of(d)["scope"].get(section) or [] if e["kind"] == "cidr"}


def _scope_events(d) -> list[tuple[str, str, str, str]]:
    """(kind, section, value, source) of the ledger's scope events on `cidr` entries, oldest first."""
    with EventStore(d) as s:
        return [(e["kind"], e["section"], e["value"], e["source"]) for e in s.log.events()
                if e["kind"] in ("scope.add", "scope.remove") and e["entry_kind"] == "cidr"]


def _worker_check(d) -> ScopeCheck:
    sc = ScopeCheck.from_engagement(load_engagement(d), *sides("client"), CFG["pods"])
    assert sc is not None
    return sc


def _line(answer: str, prefix: str) -> str:
    """The table row of `answer` that names `prefix`."""
    return next(ln for ln in answer.splitlines() if ln.split()[:1] == [prefix])


def test_an_asn_entry_loads_in_both_sections_and_a_malformed_value_is_refused():
    e = engagement_model("client", "c", scope={
        "in": [{"kind": "host", "value": "app.acme.test"}, {"kind": "asn", "value": "as64496", "note": "the SoW"}],
        "out": [{"kind": "asn", "value": " AS64511 "}]})
    assert [(x.kind, x.value, x.host) for x in (e.scope.in_[1], e.scope.out[0])] == [("asn", "AS64496", None),
                                                                                     ("asn", "AS64511", None)]
    assert check_against_profiles(e, *profiles("client")) == []
    assert parse_scope_line("AS64496") == parse_scope_line("asn:AS64496") == {"kind": "asn", "value": "AS64496"}
    for bad in ("64496", "AS", "ASN64496", "AS-ACME", "AS64496/24", "AS 64496", "AS64496.example"):
        with pytest.raises(ValidationError):
            engagement_model("client", "c", scope={"in": [{"kind": "asn", "value": bad}]})
    lab = engagement_model("lab", "l", scope={"in": [{"kind": "asn", "value": "AS64496"}]})
    assert any("asn" in p for p in check_against_profiles(lab, *profiles("lab")))


def test_a_destination_inside_an_announced_prefix_is_refused_until_its_cidr_is_recorded(tmp_path, monkeypatch):
    """An `asn` entry covers no destination in either section until `scope expand` records a prefix, and the scope check
    asks no registry."""
    reg = acme().install(monkeypatch)
    d = _engagement(tmp_path)
    sc = _worker_check(d)
    for cmd, host in (("nmap -sV 198.18.2.10", "198.18.2.10"), ("curl http://[2001:2:1::7]/", "2001:2:1::7"),
                      ("curl http://198.18.113.5/", "198.18.113.5"), ("curl http://as64496/", "as64496"),
                      ("nmap 198.18.2.0/24", OWN)):
        assert blocked(sc, cmd) == (host, False), cmd
    assert [sc.classify(h) for h in ("198.18.2.10", "198.18.113.5", "as64496", "AS64496", HOST)] == [
        "unknown", "unknown", "unknown", "unknown", "in"]
    assert reg.asked == []
    _expand(d, "AS64496", OWN)
    _expand(d, "AS64511", THEIRS)
    asked = list(reg.asked)
    sc = _worker_check(d)
    assert sc.verdict("nmap -sV 198.18.2.10") is None and sc.classify("198.18.2.10") == "in"
    assert blocked(sc, "curl http://198.18.113.5/") == ("198.18.113.5", True) and sc.classify("198.18.113.5") == "excluded"
    assert blocked(sc, "curl http://198.18.100.9/") == ("198.18.100.9", False)
    assert blocked(sc, "curl http://[2001:2:1::7]/") == ("2001:2:1::7", False)
    assert reg.asked == asked


def test_scope_expand_records_only_the_confirmed_prefixes_and_a_withdrawn_one_is_named_and_stays(tmp_path, monkeypatch):
    """Listing records nothing, `--all` takes only the prefixes of the system's own organisation,
    and a withdrawn prefix is named and stays: no run removes an entry."""
    reg = acme().install(monkeypatch)
    d = _engagement(tmp_path)
    listed = _expand(d, "as64496", confirm=None)
    assert all(_line(listed, p) for p in (OWN, OWN6, HOSTED)) and _cidrs(d) == {} and _scope_events(d) == []
    with pytest.raises(CommandError) as refused:
        _expand(d, "AS64496", every=True, confirm=None)
    assert refused.value.status == 428 and _cidrs(d) == {}
    answer = _expand(d, "AS64496", every=True)
    assert _cidrs(d) == {OWN: "AS64496: Acme Networks (ORG-ACME1-RIPE)", OWN6: "AS64496: Acme Networks (ORG-ACME1-RIPE)"}
    assert "new" in _line(answer, HOSTED) and "Shared Hosting BV" in _line(answer, HOSTED)
    with pytest.raises(CommandError) as refused:
        _expand(d, "AS64496", HOSTED, confirm=None)
    assert refused.value.status == 428 and HOSTED not in _cidrs(d)
    with pytest.raises(CommandError):
        _expand(d, "AS64496", HOSTED, "10.0.0.0/8")                    # one named prefix is not announced: none recorded
    assert HOSTED not in _cidrs(d)
    _expand(d, "AS64496", HOSTED)
    assert _cidrs(d)[HOSTED] == "AS64496: Shared Hosting BV (ORG-HOST1-RIPE)"
    _expand(d, "AS64511", THEIRS)
    assert _cidrs(d, "out") == {THEIRS: "AS64511: Shared Hosting BV (ORG-HOST1-RIPE)"}
    assert _scope_events(d) == [("scope.add", "in", OWN, "asn"), ("scope.add", "in", OWN6, "asn"),
                                ("scope.add", "in", HOSTED, "asn"), ("scope.add", "out", THEIRS, "asn")]

    del reg.announced["AS64496"][OWN]
    reg.announced["AS64496"]["198.18.100.128/25"] = "2026-11-30"
    reg.holders["198.18.100.128/25"] = HOSTER
    before = _cidrs(d)
    for answer in (_expand(d, "AS64496", confirm=None), _expand(d, "AS64496", every=True)):
        assert "withdrawn" in _line(answer, OWN) and "new" in _line(answer, "198.18.100.128/25")
        assert _cidrs(d) == before
    assert _worker_check(d).classify("198.18.2.10") == "in"
    assert len(_scope_events(d)) == 4
    with EventStore(d) as s:
        assert s.verify()


def test_scope_expand_refuses_a_system_the_scope_does_not_list_and_all_when_the_registry_names_no_organisation(
        tmp_path, monkeypatch):
    """A prefix with no organisation to match is recorded only by name, and a listing entry that is no announced prefix
    (every address, a special network) cannot be recorded."""
    reg = acme().install(monkeypatch)
    d = _engagement(tmp_path)
    with pytest.raises(CommandError) as refused:
        _expand(d, "AS64500", confirm=None)
    assert refused.value.status == 404
    del reg.holders[OWN]
    _expand(d, "AS64496", every=True)
    assert set(_cidrs(d)) == {OWN6}
    _expand(d, "AS64496", OWN)
    assert _cidrs(d)[OWN] == "AS64496"
    reg.announced["AS64496"] |= {"0.0.0.0/0": "2026-01-01", "127.0.0.0/8": "2026-01-01", "not-a-prefix": "2026-01-01"}
    for stray in ("0.0.0.0/0", "127.0.0.0/8"):                        # no announced prefix: left out of the listing
        with pytest.raises(CommandError):
            _expand(d, "AS64496", stray)
    assert set(_cidrs(d)) == {OWN, OWN6}
    Registries(reg.announced, {}, reg.holders).install(monkeypatch)
    with pytest.raises(CommandError):
        _expand(d, "AS64496", every=True)
    assert HOSTED not in _cidrs(d)


def test_an_expansion_refuses_a_prefix_the_other_section_holds_and_records_none_of_its_batch(tmp_path, monkeypatch):
    """An operator's exclusion or inclusion never flips:
    the whole batch is refused and neither file nor ledger changes."""
    acme().install(monkeypatch)
    d = _engagement(tmp_path)
    _run(d, "scope add", {"section": "out", "entry": "cidr:198.18.100.77/24"})       # HOSTED, as an operator may write it
    _run(d, "scope add", {"section": "in", "entry": f"cidr:{THEIRS}"})
    before = _recorded(d)
    with pytest.raises(CommandError) as refused:
        _expand(d, "AS64496", OWN, HOSTED)
    assert "cidr:198.18.100.77/24" in str(refused.value) and "scope.out" in str(refused.value)
    with pytest.raises(CommandError) as refused:
        _expand(d, "AS64511", THEIRS)
    assert f"cidr:{THEIRS}" in str(refused.value) and "scope.in" in str(refused.value)
    reg = acme().install(monkeypatch)
    reg.holders[HOSTED] = ACME                                         # --all would choose it with the system's own two
    with pytest.raises(CommandError) as refused:
        _expand(d, "AS64496", every=True)
    assert "cidr:198.18.100.77/24" in str(refused.value)
    assert _recorded(d) == before
    sc = _worker_check(d)
    assert [sc.classify(h) for h in ("198.18.100.9", "198.18.113.5", "198.18.2.10")] == ["excluded", "in", "unknown"]
    _run(d, "scope remove", {"section": "out", "entry": "cidr:198.18.100.77/24"})
    _expand(d, "AS64496", every=True)
    assert set(_cidrs(d)) == {THEIRS, OWN, OWN6, HOSTED} and _cidrs(d, "out") == {}
    with EventStore(d) as s:
        assert s.verify()


def test_an_expansion_refuses_when_its_asn_entry_changed_section_between_the_read_and_the_write(tmp_path, monkeypatch):
    """The `asn` entry's section is checked again under the engagement lock, so an exclusion never turns into an
    inclusion; an entry in both sections is scope.out's."""
    acme().install(monkeypatch)
    d = _engagement(tmp_path)
    survey = EX.survey

    def then(change):
        def surveyed(*args, **kw):
            sv = survey(*args, **kw)
            with edit_doc(d) as doc:                                   # another edit lands while the registries answer
                change(doc["scope"])
            return sv
        return surveyed

    def moved_in(scope: dict) -> None:
        scope["out"] = [e for e in scope["out"] if e["value"] != "AS64511"]
        scope["in"].append({"kind": "asn", "value": "AS64511"})

    def removed(scope: dict) -> None:
        scope["in"] = [e for e in scope["in"] if e["value"] != "AS64511"]

    monkeypatch.setattr(EX, "survey", then(moved_in))
    with pytest.raises(CommandError) as refused:
        _expand(d, "AS64511", THEIRS)
    assert "scope.out" in str(refused.value) and "scope.in" in str(refused.value)
    assert asn_section(doc_of(d), "AS64511") == "in" and _recorded(d) == ({}, {}, [])
    monkeypatch.setattr(EX, "survey", then(removed))
    with pytest.raises(CommandError) as refused:
        _expand(d, "AS64511", THEIRS)
    assert "no entry" in str(refused.value) and _recorded(d) == ({}, {}, [])
    monkeypatch.setattr(EX, "survey", survey)
    with EventStore(d) as s:
        for section in ("out", "in"):                                  # AS64496 is scope.in's, AS64511 nobody's now
            with pytest.raises(EngagementError):
                record_expansion(d, s, "AS64496" if section == "out" else "AS64511", section, {THEIRS: ""},
                                 cfg=frozen_cfg(), actor="operator")
        with pytest.raises(Refused, match="AS64511 is no asn entry of scope.in"):      # the ledger's own refusal
            s.apply({"kind": "scope.add", "section": "in", "entry_kind": "cidr", "value": THEIRS, "source": "asn",
                     "parent": "AS64511"}, actor="operator")
    assert _recorded(d) == ({}, {}, []) and _worker_check(d).classify("198.18.113.5") == "unknown"
    with edit_doc(d) as doc:
        doc["scope"]["out"].append({"kind": "asn", "value": "AS64496"})
    assert asn_section(doc_of(d), "AS64496") == "out"
    _expand(d, "AS64496", OWN)
    assert _cidrs(d) == {} and set(_cidrs(d, "out")) == {OWN} and _worker_check(d).classify("198.18.2.10") == "excluded"


def test_all_matches_a_holder_only_by_its_whole_handle_as_the_registry_writes_it(tmp_path, monkeypatch):
    """Case, an extra word, inner blanks or a difference past the clipped length make another organisation; surrounding
    blanks do not."""
    reg = acme().install(monkeypatch)
    d = _engagement(tmp_path)
    reg.holders[OWN] = ("org-acme1-ripe", "Acme Networks")
    reg.holders[OWN6] = ("ORG-ACME1-RIPE EU", "Acme Networks")
    reg.holders[HOSTED] = ("ORG-ACME1", "Acme Networks")
    answer = _expand(d, "AS64496", every=True)
    assert _recorded(d) == ({}, {}, []) and "same organisation" not in answer
    long = "ORG ACME " + "A" * 90
    reg.orgs["AS64496"] = (long, "Acme Networks")
    reg.holders[OWN] = (long.replace("ORG ACME", "ORG  ACME"), "Acme Networks")
    reg.holders[OWN6] = (long + "B", "Acme Networks")
    reg.holders[HOSTED] = (f" {long}\n", "Acme Networks")
    answer = _expand(d, "AS64496", every=True)
    assert set(_cidrs(d)) == {HOSTED} and [e[2] for e in _scope_events(d)] == [HOSTED]
    assert all("same organisation" not in _line(answer, p) for p in (OWN, OWN6))
    assert len(_cidrs(d)[HOSTED]) <= len("AS64496: ") + EX.TEXT_MAX


def test_all_matches_no_holder_whose_equal_handle_another_registry_answered_with(tmp_path, monkeypatch):
    """A handle names an organisation within one registry: a prefix whose registrant carries the system's handle at
    another registry is not the system's own to `--all`, and `--prefix` still records it by name."""
    reg = acme().install(monkeypatch)
    d = _engagement(tmp_path)
    reg.at = {OWN: "rdap.arin.net", OWN6: "rdap.arin.net"}
    answer = _expand(d, "AS64496", every=True)
    assert _recorded(d) == ({}, {}, []) and "same organisation" not in answer
    reg.at = {"AS64496": "rdap.arin.net", OWN: "rdap.arin.net"}
    _expand(d, "AS64496", every=True)
    assert set(_cidrs(d)) == {OWN}
    _expand(d, "AS64496", OWN6)
    assert set(_cidrs(d)) == {OWN, OWN6}


def test_a_registry_answer_out_of_shape_reads_as_a_holder_not_verified(tmp_path, monkeypatch):
    """An RDAP or RIPEstat answer of an unexpected shape, or with two registrants, does not end the command."""
    reg = acme().install(monkeypatch)
    d = _engagement(tmp_path)
    own = {"handle": ACME[0], "roles": ["registrant"]}
    shapes = {
        "2001:db8:10::/48": {"name": "NET-A", "entities": "registrant ORG-ACME1-RIPE"},
        "2001:db8:11::/48": {"name": "NET-B", "entities": {"registrant": own}},
        "2001:db8:12::/48": {"name": "NET-C", "entities": [own | {"roles": "registrant"}]},
        "2001:db8:13::/48": {"name": "NET-D", "entities": [{"handle": ACME[0], "roles": "not the registrant"}, own]},
        "2001:db8:14::/48": {"name": "NET-E", "entities": [own | {"handle": [ACME[0]]}]},
        "2001:db8:15::/48": {"name": "NET-F", "entities": ["registrant", own]},
        "2001:db8:16::/48": {"name": "NET-G", "entities": [own, {"handle": HOSTER[0], "roles": ["registrant"]}]},
        "2001:db8:17::/48": {"name": "NET-H", "entities": [own | {"roles": ["registrant-contact"]}]},
        "2001:db8:18::/48": {"name": "NET-I", "entities": [own | {"roles": ["registrant", None]}]},
    }
    reg.announced["AS64496"] = {OWN: 5, OWN6: {"starttime": "2024-01-10"}} | dict.fromkeys(shapes, "2026-01-01")
    reg.holders |= shapes
    answer = _expand(d, "AS64496", every=True)
    assert set(_cidrs(d)) == {OWN, OWN6}
    for net, doc in shapes.items():
        assert doc["name"] + EX.UNVERIFIED in _line(answer, net) and "same organisation" not in _line(answer, net)
    assert "-" in _line(answer, OWN).split()


def test_a_survey_says_how_many_holders_it_did_not_ask_and_a_named_prefix_is_asked_first(tmp_path, monkeypatch):
    """One run asks at most `HOLDERS_MAX` holders;
    `--all` records no prefix not asked about, and `--prefix` ones go first."""
    reg = acme().install(monkeypatch)
    monkeypatch.setattr(EX, "HOLDERS_MAX", 2)
    d = _engagement(tmp_path)
    answer = _expand(d, "AS64496", every=True)
    assert "holder not verified for 1 of the 3 new" in answer and "not asked" in _line(answer, OWN6)
    assert set(_cidrs(d)) == {OWN} and not any(OWN6 in url for url in reg.asked)
    listed = _expand(d, "AS64496", confirm=None)
    assert "holder not verified" not in listed and "same organisation" in _line(listed, OWN6)
    _expand(d, "AS64496", OWN6)
    assert _cidrs(d)[OWN6] == "AS64496: Acme Networks (ORG-ACME1-RIPE)"


def test_scope_expand_is_unavailable_from_the_web_with_its_reason_and_fetches_nothing(tmp_path, monkeypatch):
    """The command asks the registries from where it runs, and only the host's CLI does: the web's command API and
    its console refuse it with the reason, the listing shows it unavailable, and magi-web requests nothing."""
    reg = acme().install(monkeypatch)
    c, _root, d = seeded_client(tmp_path, browser=True)
    with edit_doc(d) as doc:
        doc["scope"].setdefault("out", []).append({"kind": "asn", "value": "AS64511"})
    listed = actions(c)["scope-expand"]
    assert listed["available"] is False and "on the host" in listed["reason"]
    r = command(c, "scope-expand", asn="AS64511", prefix=[THEIRS], confirm="yes")
    assert r.status_code == 409 and "on the host" in r.json()["error"]
    said = c.post("/api/e/labs/box1/console", json={"text": f"/scope expand AS64511 --prefix={THEIRS} --yes"}).json()
    assert said["ok"] is False and "on the host" in said["message"]
    assert reg.asked == [] and _recorded(d) == ({}, {}, [])
    assert set(_cidrs(d, "out")) == set() and THEIRS in _expand(d, "AS64511", THEIRS)
    assert set(_cidrs(d, "out")) == {THEIRS}
