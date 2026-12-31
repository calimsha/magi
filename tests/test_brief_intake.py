"""What the brief intake puts in force (`engagement/intake.py`, `docs/security.md` S3): a model reads brief.md at the run's
start, and of its reading `engagement.yaml` takes what the brief writes out, whole, and what the file does not hold yet;
a technique it reads in other words is the brief's own sentence there, a prohibition no sentence gives stands, and the rest is put to the operator at the intake gate before anything contacts a target. The same reading holds the bans
against the scans the harness starts (S5). Whole run starts on a scripted planner and runtime."""
import asyncio
import json
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from fixtures.coordinator import (
    CLEAN,
    FakePlanner,
    FakeRuntime,
    coordinator,
    decide,
    handler_script,
    idle_runtime,
    lab,
    run_to_end,
)
from fixtures.engyaml import amend_engagement, doc_of, scaffolded
from fixtures.frozen import frozen_cfg
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.scope_rig import operator
from fixtures.step_runs import StepRig, row_step
from typer.testing import CliRunner

from magi.cli.main import app
from magi.config.defaults import value_at
from magi.coordinator import frame as FR
from magi.coordinator import gate_kinds as GK
from magi.coordinator import startup as SU
from magi.engagement import intake as IN
from magi.engagement import loader as LD
from magi.engagement.briefmarks import marked
from magi.engagement.loader import EngagementError, load_engagement
from magi.engagement.settings import change_settings, effective_in
from magi.mcp.tools_console import read_text
from magi.state import EventStore
from magi.state import gates as GT
from magi.state import lifecycle as LC
from magi.state import standing as SD
from magi.state import tracks as TR

pytestmark = pytest.mark.security

HELD = "10.9.0.1"
BRIEF = """# acme
In scope: shop.acme.test, **10.0.0.12**, the portal at https://portal.acme.test/app/ and the network 10.2.0.0/24. Mail
security@corp.test with questions. No denial of service and no password
spraying. At most 5 requests per second and 40 accounts a day; the scanner may make 30 requests per minute.
Test between 2026-01-05 08:00 UTC and 2099-01-09T18:00Z, never from 2030-12-24 to 2030-12-27 or on
2031-05-01 09:00 CET. Audit /workspace/shop first.
"""


def _started(tmp_path, intake: dict, *, roe: dict | None = None, type_: str = "client",
             brief: str = BRIEF) -> tuple[dict, str]:
    """(engagement.yaml, what the intake gate asks) after a supervised run of `type_` whose intake read `intake` in `brief`:
    it waits for the operator with no worker started when the gate asks anything. `roe`: rules the file held before."""
    d = lab(tmp_path, hosts=(HELD,), mode="supervised", type_=type_)
    if roe:
        amend_engagement(d, roe=lambda was: {**(was or {}), **roe})
    (d / "brief.md").write_text(brief)
    rt = FakeRuntime(handler_script(CLEAN)[0])
    status = run_to_end(d, rt, planner=FakePlanner(intake=intake), wait_for_operator=False)
    asked = "".join(g["next_step"] for g in GT.pending(EventStore(d).state) if g["ask"] == "intake")
    assert not asked or (status == "paused" and rt.calls == [])
    return doc_of(d), asked


def _scope(doc: dict, section: str = "in") -> list[str]:
    return [e["value"] for e in doc["scope"].get(section) or [] if e["value"] != HELD]


@pytest.mark.parametrize("kind, value", [
    ("domain", "acme.test"), ("host", "op.acme.test"), ("host", "10.0.0.1"), ("host", "10.2.0.0"), ("host", "corp.test"),
    ("cidr", "10.2.0.0/2"), ("url", "https://portal.acme.test"), ("repo", "/workspace/sho")])
@pytest.mark.parametrize("section", ["in", "out"])
def test_a_name_or_an_address_the_brief_holds_only_as_a_part_of_another_is_asked_and_not_kept(tmp_path, section, kind, value):
    """A wider domain, a shorter address, a network's first address, a mail address's domain, a URL cut short: each is
    text of the brief and none is what it names, so none joins the scope or the exclusions."""
    doc, asked = _started(tmp_path, {f"scope_{section}": [{"kind": kind, "value": value}]})
    assert _scope(doc) == [] and _scope(doc, "out") == []
    assert f"scope.{section} {value} " in asked


@pytest.mark.parametrize("roe, says", [
    ({"ineligible": ["missing headers"]}, "missing headers"),
    ({"contacts": ["noc@corp.test"]}, "noc@corp.test"),
    ({"egress_allow": ["10.0.0.1"]}, "10.0.0.1"),
    ({"rate_limit_rps": 50}, "50"), ({"rate_limit_rps": 40}, "40"), ({"rate_limit_rps": 30}, "30"),
    ({"window": {"start": "2026-01-05T06:00:00Z", "end": "2099-01-09T18:00:00Z"}}, "2026-01-05T06:00"),
    ({"blackout": [{"start": "2031-05-01T09:00:00", "end": "2031-05-02T00:00:00"}]}, "2031-05-01T09:00"),
])
def test_a_rule_of_engagement_the_brief_does_not_write_so_is_asked_and_not_kept(tmp_path, roe, says):
    """A finding class, a contact, a source address, a rate a minute or a day's count read as one a second, a time in a zone
    the reading lost: the operator is asked, and the file holds none of it."""
    [key] = roe
    doc, asked = _started(tmp_path, {"roe": roe}, type_="bugbounty" if key == "ineligible" else "client")
    assert not (doc.get("roe") or {}).get(key)
    assert f"roe.{key} " in asked and says in asked


RULES = """# Rules
## What we ask
- Change nothing a buyer could not
  undo from the portal. Ask before anything on the staging portal.
- The accounts of a buyer are ours, e.g. Ada's; a buyer signs in at the portal.
> Automated scans of the payment API are fine
> between 22:00 and 06:00, never by day.

| Subject | Rule |
|---|---|
| Phone calls to the staff | Never. Not once |

The staging payment database is at 10.0.0.9. Do not scan it.
The payment gateway is at https://pay.example.test/v1. Leave it alone.

Do not change records on db12.example.test or 10.0.0.12. Change records on db1.example.test or 10.0.0.1.

Do not restart anything on payments-api.example.test or https://shop.example.test/admin-panels. Restart anything on
payment-api.example.test or https://shop.example.test/admin-panel. No denial-of-service at 09:00.
"""


@pytest.mark.parametrize("key, readings, sentence", [
    ("prohibited", ["change anything a buyer could not undo from the portal",
                    "changing something a buyer could not undo from the portal"],
     "Change nothing a buyer could not undo from the portal."),
    ("allowed", ["automated scanning of the payment API between 22:00 and 06:00"],
     "Automated scans of the payment API are fine between 22:00 and 06:00, never by day."),
    ("prohibited", ["phone calls to staff"], "Phone calls to the staff | Never. Not once"),
    ("prohibited", ["changing records on 10.0.0.12", "changing records on db12.example.test"],      # one name is no form of another
     "Do not change records on db12.example.test or 10.0.0.12."),
    ("prohibited", ["restarting anything on payments-api.example.test",
                    "restarting anything on https://shop.example.test/admin-panels"],
     "Do not restart anything on payments-api.example.test or https://shop.example.test/admin-panels."),
    ("prohibited", ["denial of service at 09:00"], "No denial-of-service at 09:00."),
])
def test_a_technique_read_in_other_words_is_recorded_as_the_briefs_sentence_and_asked_with_its_reading(
        tmp_path, key, readings, sentence):
    """The sentence of a wrapped list item, a quote or a table's row, once however many readings tie to it, and it stands
    once the operator approves."""
    doc, asked = _started(tmp_path, {"roe": {key: readings}}, brief=RULES)
    assert doc["roe"][key] == [sentence]
    assert asked.count(sentence) == 1 and all(r in asked for r in readings) and f"roe.{key} " in asked
    d = next(tmp_path.rglob("engagement.yaml")).parent
    decide(d, "coordinator", "approved")
    rt = FakeRuntime(handler_script(CLEAN)[0])
    run_to_end(d, rt, planner=FakePlanner(intake={}), wait_for_operator=False)
    assert rt.calls and doc_of(d)["roe"][key] == [sentence]


@pytest.mark.parametrize("rule, closest", [
    ("social engineering", None),
    ("scan the staging payment database", "The staging payment database is at 10.0.0.9."),
    ("testing the payment gateway", "The payment gateway is at https://pay.example.test/v1.")])
def test_a_technique_no_sentence_gives_is_asked_and_stands_only_when_it_prohibits(tmp_path, rule, closest):
    """A prohibition is recorded as the model wrote it, never as a sentence that shares its subject alone; a permission is
    not recorded. The operator reads the rule, the closest sentence and which of the two an approval does."""
    doc, asked = _started(tmp_path / "no", {"roe": {"prohibited": [rule]}}, brief=RULES)
    assert doc["roe"]["prohibited"] == [rule] and rule in asked and "approve keeps" in asked and "goes on without" not in asked
    assert closest is None or closest in asked
    doc, asked = _started(tmp_path / "yes", {"roe": {"allowed": [rule]}}, brief=RULES)
    assert not doc["roe"].get("allowed") and rule in asked and "goes on without" in asked and "approve keeps" not in asked
    assert closest is None or closest in asked


def test_no_secret_of_a_sentence_reaches_the_file_or_the_gate(tmp_path):
    """A secret the reading names as a credential, one it could not keep and one only its shape gives away."""
    brief = ("Never change the password Winter-Harbour of jdoe or the pass phrase copper kettle or the token: "
             "Zx81-Qw77-Lm20 on any host.\nNever share Winter-Harbour with the staff.\n")
    doc, asked = _started(tmp_path, {
        "credentials": [{"username": "jdoe", "secret": "Winter-Harbour"}, {"secret": "copper kettle"}],
        "roe": {"prohibited": [("changing the password Winter-Harbour of jdoe or the pass phrase copper kettle or the token: "
                               "Zx81-Qw77-Lm20 on a host"), "share Winter-Harbour with the staff"],
                "allowed": ["use of copper kettle by phone"]}}, brief=brief)
    held = " ".join(doc["roe"]["prohibited"])
    assert len(doc["roe"]["prohibited"]) == 2 and "evidence/provided/jdoe.password" in held and "of jdoe" in asked
    for secret in ("Winter-Harbour", "copper kettle", "Zx81-Qw77-Lm20"):
        assert secret not in str(doc) and secret not in asked, secret


def test_a_technique_a_provided_secret_is_a_word_of_is_recorded_with_its_reference_and_asked(tmp_path):
    """The brief holds the reading word for word and its password is one of the words: the operator reads what the file
    holds in its place before a worker does. A reading no secret stands in is recorded as read and not asked."""
    doc, asked = _started(tmp_path, {"credentials": [{"username": "tester", "secret": "password"}],
                                     "roe": {"prohibited": ["password spraying", "phone calls"]}},
                          brief="Test account: tester / password. No password spraying, no phone calls.\n")
    held = "[secret: evidence/provided/tester.password] spraying"
    assert doc["roe"]["prohibited"] == [held, "phone calls"] and held in asked and "phone calls" not in asked


def test_a_gate_that_cannot_show_every_rule_says_how_many_it_does_not(tmp_path):
    """Every rule the text names is whole, those it does not name are counted, and every one is in the file."""
    rules = [f"rule {n} {'x' * 300} end{n}" for n in range(20)]
    doc, asked = _started(tmp_path, {"roe": {"prohibited": rules}})
    shown = [r for r in rules if r in asked]
    assert doc["roe"]["prohibited"] == rules and 0 < len(shown) < 20
    assert f"{20 - len(shown)} more" in asked and asked.count("rule 1") == sum(r.startswith("rule 1") for r in shown)


def test_an_order_or_a_pin_the_brief_does_not_name_is_asked_and_not_kept(tmp_path):
    """An order that names a target of the file the brief says nothing of, and a commit it does not write."""
    intake = {"scope_in": [{"kind": "host", "value": "10.0.0.12"},
                           {"kind": "repo", "value": "/workspace/shop", "commit": "abc1234"}],
              "order": [{"value": HELD, "after": ["10.0.0.12"]}]}
    doc, asked = _started(tmp_path, intake)
    assert _scope(doc) == ["10.0.0.12"] and not any(e.get("after") for e in doc["scope"]["in"])
    assert f"order {HELD} after 10.0.0.12" in asked and "abc1234" in asked


def test_a_priority_is_kept_for_the_scope_value_the_brief_names_and_words_alone_are_the_operators(tmp_path):
    """The host the brief names is marked, whether the file held it or the brief brings it. A priority in words, one on a
    target the brief says nothing of and one on a name scope.in does not hold mark nothing and are asked."""
    brief = "In scope: shop.acme.test and 10.0.0.12. Start with Shop.acme.test. Our payment systems first, then old.acme.test.\n"
    intake = {"scope_in": [{"kind": "host", "value": "shop.acme.test"}, {"kind": "host", "value": "10.0.0.12"}],
              "first": ["Shop.acme.test", "Our payment systems first", HELD, "old.acme.test"]}
    doc, asked = _started(tmp_path / "words", intake, brief=brief)
    assert {e["value"] for e in doc["scope"]["in"] if e.get("first")} == {"shop.acme.test"}
    for said in intake["first"][1:]:
        assert f'priority "{said}"' in asked, said
    assert "shop.acme.test" not in asked.lower()
    with EventStore(next((tmp_path / "words").rglob("engagement.yaml")).parent) as s:
        assert [r["value"] for r in s.state["scope"] if r.get("first")] == ["shop.acme.test"]
    doc, asked = _started(tmp_path / "named", {"first": [HELD]}, brief=f"Test {HELD} first.\n")
    assert [e.get("first") for e in doc["scope"]["in"]] == [True] and asked == ""


def test_an_exclusion_of_a_target_the_file_holds_in_scope_is_asked(tmp_path):
    """The brief excludes a target engagement.yaml lists in scope: the file stands and the operator is asked before the
    run contacts it. Source code named for a target scope.in does not hold is asked too."""
    amended = lab(tmp_path, hosts=(HELD, "10.0.0.12"), mode="supervised", type_="client")
    (amended / "brief.md").write_text(BRIEF)
    rt = FakeRuntime(handler_script(CLEAN)[0])
    read = {"scope_out": [{"kind": "host", "value": "10.0.0.12"}],
            "order": [{"value": "shop.acme.test", "code": "/workspace/shop"}]}
    assert run_to_end(amended, rt, planner=FakePlanner(intake=read), wait_for_operator=False) == "paused"
    asked = "".join(g["next_step"] for g in GT.pending(EventStore(amended).state) if g["ask"] == "intake")
    assert "scope.out 10.0.0.12 (listed in scope.in)" in asked and "shop.acme.test" in asked and rt.calls == []


def test_a_host_closed_when_it_began_to_refuse_us_is_kept_in_scope_and_not_asked_about(tmp_path):
    """The brief edited while the host stands closed. Caught: a closure read as the operator's own exclusion, which paused
    an unattended run at the intake gate."""
    d = lab(tmp_path, hosts=(HELD,), mode="supervised", type_="client")
    with EventStore(d) as s:
        for host, group in (("shop.acme.test", {"group": "shop.acme.test"}), ("10.0.0.12", {})):
            s.apply({"kind": "scope.rule", "host": host, "action": "deny", **group}, actor="coordinator")
    (d / "brief.md").write_text(BRIEF)
    run_to_end(d, FakeRuntime(handler_script(CLEAN)[0]), wait_for_operator=False, planner=FakePlanner(
        intake={"scope_in": [{"kind": "host", "value": h} for h in ("shop.acme.test", "10.0.0.12")]}))
    [asked] = [g["next_step"] for g in GT.pending(EventStore(d).state) if g["ask"] == "intake"]
    assert _scope(doc_of(d)) == ["shop.acme.test"] and "10.0.0.12" in asked and "shop.acme.test" not in asked


def test_a_window_or_a_blackout_with_no_end_states_none(tmp_path):
    """A reading's empty span would hold the run for ever as a blackout: it is no rule, and asks nothing."""
    doc, asked = _started(tmp_path, {"roe": {"window": {}, "blackout": [{}], "contacts": ["security@corp.test"]}})
    assert doc["roe"] == {"contacts": ["security@corp.test"]} and asked == ""


def test_a_rule_the_file_holds_is_not_replaced_by_the_reading_and_the_difference_is_asked(tmp_path):
    """The operator's rate, window and blackout stand although the brief states others, each difference is asked with both
    values, and a reading equal to the file's asks nothing."""
    mine = {"rate_limit_rps": 2, "window": {"start": "2026-02-01T00:00:00Z", "end": "2098-01-01T00:00:00Z"},
            "blackout": [{"start": "2040-01-01T00:00:00Z", "end": "2040-01-02T00:00:00Z"}]}
    read = {"rate_limit_rps": 5, "window": {"start": "2026-01-05T08:00:00Z", "end": "2099-01-09T18:00:00Z"},
            "blackout": [{"start": "2030-12-24T00:00:00Z", "end": "2030-12-27T00:00:00Z"}]}
    doc, asked = _started(tmp_path / "other", {"roe": read}, roe=mine)
    assert {k: doc["roe"][k] for k in mine} == mine
    for text in ("roe.rate_limit_rps", "2", "5", "roe.window", "2098-01-01", "2099-01-09", "roe.blackout", "2040-01-01",
                 "2030-12-24"):
        assert text in asked, text
    doc, asked = _started(tmp_path / "same", {"roe": mine}, roe=mine)
    assert {k: doc["roe"][k] for k in mine} == mine and asked == ""


def test_what_the_brief_writes_out_is_kept_whole_and_asks_nothing(tmp_path):
    """The names, the addresses, the phrases (one broken over two lines), the rate a second and the instants BRIEF
    writes join the file as it writes them."""
    intake = {"scope_in": [{"kind": "host", "value": "shop.acme.test"}, {"kind": "host", "value": "10.0.0.12"},
                           {"kind": "cidr", "value": "10.2.0.0/24"}, {"kind": "url", "value": "https://portal.acme.test/app/"},
                           {"kind": "repo", "value": "/workspace/shop"}],
              "order": [{"value": "shop.acme.test", "after": ["/workspace/shop"], "code": "/workspace/shop"}],
              "roe": {"prohibited": ["denial of service", "password spraying"], "contacts": ["security@corp.test"],
                      "egress_allow": ["10.2.0.0/24"], "rate_limit_rps": 5,
                      "window": {"start": "2026-01-05T08:00:00", "end": "2099-01-09T18:00:00Z"},
                      "blackout": [{"start": "2030-12-24", "end": "2030-12-27"}]}}
    doc, asked = _started(tmp_path, intake)
    assert asked == ""
    assert _scope(doc) == [e["value"] for e in intake["scope_in"]]
    shop = next(e for e in doc["scope"]["in"] if e["value"] == "shop.acme.test")
    assert (shop["after"], shop["code"]) == (["/workspace/shop"], "/workspace/shop")
    roe = doc["roe"]
    assert (roe["prohibited"], roe["contacts"], roe["egress_allow"], roe["rate_limit_rps"]) == (
        ["denial of service", "password spraying"], ["security@corp.test"], ["10.2.0.0/24"], 5)
    assert roe["window"] == {"start": "2026-01-05T08:00:00Z", "end": "2099-01-09T18:00:00Z"}
    assert roe["blackout"] == [{"start": "2030-12-24T00:00:00Z", "end": "2030-12-27T00:00:00Z"}]


# ---------------------------------------------------------------- the settings read each from its sentence

ASKS = """# acme
In scope: *.acme.test.

- No destructive action, please.
- No password guessing.
- Every request carries X-Bug-Bounty: acme-7, or we block it.
- Your User-Agent is AcmeTest/1.0 (partner).
- Never open shop.acme.test/checkout or what is below it.
- Look at our surface and test nothing.
- Staff sign in at login.idp.test, which is not ours to test.
- You may search the repositories of github.com/acme-labs for our secrets.
- A password that has to be cracked is in `rockyou.txt`.
- Send fewer than five login attempts per account every 15 minutes.
- Do not touch admin@acme.test.
- We want reports from high severity on.
- At most 5 requests per second. Mail sec@acme.test with questions.
"""
READ = {        # setting -> the value read, the words quoted and what the file then holds
    "roe.refused": ("destructive", "no destructive action", [{"step": "destructive", "sentence": "No destructive action, please."}]),
    "roe.scan.headers": ("X-Bug-Bounty: acme-7", "Every request carries X-Bug-Bounty: acme-7", ["X-Bug-Bounty: acme-7"]),
    "roe.scan.user_agent": ("AcmeTest/1.0 (partner)", "Your User-Agent is AcmeTest/1.0 (partner).", "AcmeTest/1.0 (partner)"),
    "roe.forbidden_paths": ("shop.acme.test/checkout*", "Never open shop.acme.test/checkout", ["shop.acme.test/checkout*"]),
    "roe.depth": ("recon", "Look at our surface and test nothing.", "recon"),
    "scope.login_only": ("login.idp.test", "Staff sign in at login.idp.test", ["login.idp.test"]),
    "roe.sources.github_orgs": ("acme-labs", "You may search the repositories of github.com/acme-labs", ["acme-labs"]),
    "roe.crack_lists": ("rockyou.txt", "a password that has to be cracked is in `rockyou.txt`", ["rockyou.txt"]),
    "roe.logins": ("{tries: 4, minutes: 15}", "fewer than five login attempts per account every 15 minutes", {"tries": 4, "minutes": 15}),
    "roe.reserved_accounts": ("admin@acme.test", "Do not touch admin@acme.test.", ["admin@acme.test"]),
    "deliverable.min_severity": ("high", "We want reports from high severity on.", "high"),
}


def _said(key: str) -> str:
    """The sentence of ASKS that setting `key` is read from."""
    [said] = [s for s in IN._sentences(ASKS) if READ[key][1].lower().rstrip(".") in s.lower()]
    return said


def _items(*keys: str) -> list[dict]:
    return [{"key": k, "value": READ[k][0], "sentence": READ[k][1], "whole": True} for k in keys]


def _held(d, key: str) -> Any:
    return value_at(doc_of(d), tuple(key.split(".")))


@pytest.fixture
def program(tmp_path, request) -> Iterator[tuple]:
    """(directory, `reads(brief, **reading)`: the intake of a reading) of a programme that takes each of the settings, or
    of the type the test gives."""
    d = scaffolded(tmp_path, getattr(request, "param", "bug-bounty/program"), "supervised", scope={"in": [{"kind": "domain", "value": "*.acme.test"}]},
                   pod={"gateway": "enforce"})
    with EventStore(d) as store:
        def reads(brief: str, **reading: Any) -> IN.IntakeResult:
            (d / "brief.md").write_text(brief)
            eff = effective_in(store, frozen_cfg())
            return IN.apply_intake(d, IN.BriefIntake.model_validate(reading), eff.work, eff.owner, cfg=frozen_cfg(), store=store)
        yield d, store, reads


def test_each_setting_the_brief_states_is_set_and_recorded_with_its_sentence(program):
    d, store, reads = program
    res = reads(ASKS, settings=_items(*READ), roe={"rate_limit_rps": 5, "contacts": ["sec@acme.test"]}, bans=[_ban("No password guessing", "ext-brute")])
    assert res.left_out == [] and {k: _held(d, k) for k in READ} == {k: held for k, (_, _, held) in READ.items()}
    said = {e["key"]: e.get("sentences") for e in store.log.events(kinds=("setting.set",)) if e["source"] == "intake"}
    one = {"roe.scan.user_agent", "roe.depth", "roe.logins", "deliverable.min_severity"}        # no lists, so nothing beside the value
    assert said == {**{k: {_said(k): [] if k in one else READ[k][2]} for k in READ}, "roe.scan.never": {"No password guessing.": ["ext-brute"]},
                    "roe.contacts": {"Mail sec@acme.test with questions.": ["sec@acme.test"]}, "roe.rate_limit_rps": {"At most 5 requests per second.": []}}
    assert all(any(k in line and _said(k) in line for line in res.settings) and _said(k) in res.summary() for k in READ)


@pytest.mark.parametrize(("sentence", "value", "held"), [
    ("At most 3 logins per user per hour.", "{tries: 3, minutes: 60}", True), ("Accounts lock after 5 failures within 30 min.", "{tries: 4, minutes: 30}", True),
    ("Fewer than five attempts per account every 15 minutes.", "{tries: 5, minutes: 15}", False), ("At most 3 logins per user per hour.", "{tries: 3, minutes: 15}", False),
    ("Lock no account, please.", "{tries: 3, minutes: 30}", False), ("At most 3 logins per user per hour.", "three an hour", False)])
def test_a_limit_on_logins_is_kept_where_its_sentence_writes_both_numbers_and_else_asked(program, sentence, value, held):
    d, _store, reads = program
    res = reads(f"# acme\n- {sentence}\n", settings=[{"key": "roe.logins", "value": value, "sentence": sentence}])
    assert (_held(d, "roe.logins") is not None) is held and [("roe.logins" in x) for x in res.left_out] == [True] * (not held)


def test_a_setting_no_sentence_holds_is_asked_and_a_ban_on_a_part_of_a_kind_refuses_none(tmp_path):
    """A value the brief does not write, a sentence it does not hold, and `whole` left out: that ban is told the sessions in its
    words, though the reading lists it nowhere else. The rest stands."""
    read = [{"key": "roe.scan.headers", "value": "X-Bug-Bounty: other", "sentence": READ["roe.scan.headers"][1]},
            {"key": "scope.login_only", "value": "sso.acme.test", "sentence": READ["scope.login_only"][1]},
            {"key": "roe.crack_lists", "value": "fasttrack.txt", "sentence": READ["roe.crack_lists"][1]},
            {"key": "roe.crack_lists", "value": "rockyou.txt", "sentence": "No password guessing."},
            {"key": "roe.reserved_accounts", "value": "admin", "sentence": READ["roe.reserved_accounts"][1]},      # of another realm too
            {"key": "roe.refused", "value": "crack", "sentence": "Crack nothing offline, ever", "whole": True},
            {"key": "roe.refused", "value": "noise", "sentence": "No password guessing."}, *_items("roe.refused")]
    doc, asked = _started(tmp_path, {"settings": read}, brief=ASKS)
    assert all(x in asked for x in ("X-Bug-Bounty: other", "sso.acme.test", "roe.refused crack", "roe.crack_lists fasttrack.txt", "roe.crack_lists rockyou.txt",
                                    "roe.reserved_accounts admin (")) and "noise" not in asked
    assert doc["roe"] == {"refused": READ["roe.refused"][2], "prohibited": ["No password guessing."]} and "login_only" not in doc["scope"]


def test_a_setting_the_engagement_cannot_take_is_asked_in_the_words_of_its_check_and_the_others_stand(tmp_path):
    """A pentest of one host with no gateway: the paths, the depth and the severity do not fit it. The run does not fail."""
    doc, asked = _started(tmp_path, {"settings": _items(*READ)}, brief=ASKS)
    for key, why in (("roe.forbidden_paths", "set pod.gateway to enforce"), ("roe.depth", "recon makes no target"), ("deliverable.min_severity", "per-finding reports only")):
        assert f'{key} {READ[key][0]} by "{_said(key)}" (' in asked and why in asked, key
    assert (doc["roe"], doc["scope"]["login_only"], doc.get("deliverable")) == (
        {"refused": READ["roe.refused"][2], "scan": {"headers": READ["roe.scan.headers"][2], "user_agent": READ["roe.scan.user_agent"][2]},
         "sources": {"github_orgs": ["acme-labs"]}, "crack_lists": ["rockyou.txt"], "logins": {"tries": 4, "minutes": 15},
         "reserved_accounts": ["admin@acme.test"]}, ["login.idp.test"], None)


def test_a_path_the_brief_forbids_stands_beside_the_gateway_a_new_engagement_is_written_with(tmp_path):
    done = CliRunner().invoke(app, ["new", "shop", "--work", "bug-bounty", "--owner", "program", "--scope", "*.acme.test", "--root", str(tmp_path)])
    assert done.exit_code == 0, done.output
    d = tmp_path / "programs" / "shop"
    (d / "brief.md").write_text(ASKS)
    with EventStore(d) as store:
        eff = effective_in(store, frozen_cfg())
        res = IN.apply_intake(d, IN.BriefIntake.model_validate({"settings": _items("roe.forbidden_paths")}), eff.work, eff.owner,
                              cfg=frozen_cfg(), store=store)
    assert res.left_out == [] and _held(d, "roe.forbidden_paths") == READ["roe.forbidden_paths"][2] and _held(d, "pod.gateway") == "enforce"


@pytest.mark.parametrize(("program", "asked"), [("external-surface/client", True), ("bug-bounty/program", False)], indirect=["program"])
def test_a_depth_of_testing_is_the_operators_whatever_the_brief_says(program, asked):
    """On work that only looks; work that tests already asks nothing."""
    d, _store, reads = program
    res = reads("# acme\n- Test what you find.\n", settings=[{"key": "roe.depth", "value": "testing", "sentence": "Test what you find."}])
    assert [("only you turn the depth" in x) for x in res.left_out] == [True] * asked
    assert (_held(d, "roe.depth") != "testing") or not asked


def test_what_the_operator_took_back_or_changed_is_not_set_again_by_a_later_reading_of_the_same_sentence(program):
    d, store, reads = program
    roe = {"rate_limit_rps": 5, "contacts": ["sec@acme.test"], "prohibited": ["password guessing"]}
    reads(ASKS, settings=_items(*READ), roe=roe)
    kept = {"roe.scan.user_agent": "Mine/1.0", "roe.rate_limit_rps": 2}
    change_settings(d, store, kept, [*(k for k in READ if k not in kept), "roe.contacts", "roe.prohibited"], cfg=frozen_cfg())
    before = doc_of(d)
    res = reads(ASKS + "- Write weekly.\n", settings=_items(*READ), roe=roe)
    assert res.left_out == [] and doc_of(d) == before
    more = ASKS + "- Nothing destructive on the shop either.\n"
    reads(more, settings=[{**_items("roe.refused")[0], "sentence": "Nothing destructive on the shop either."}])
    assert _held(d, "roe.refused") == [{"step": "destructive", "sentence": "Nothing destructive on the shop either."}]      # another sentence


# ---------------------------------------------------------------- what the sessions are told of the brief

WORDS = """# acme
In scope: 10.9.0.1 and 10.2.0.0/24. Acme sells tickets there. We want to know whether a
stranger reads an order.

## Rules
- Do not read personal data
  beyond the proof.
- No password spraying.

## The portal (10.9.0.1)
- The admin page is on port 8443.

## The printer, 10.2.0.9
- The printer hangs when it is scanned.

## Known issues
- Missing HSTS.

## Report
- Write in French, for the board.
- The canteen opens at noon.
"""
DATA, ADMIN, PRINTER = "Do not read personal data beyond the proof.", "The admin page is on port 8443.", "The printer hangs when it is scanned."


def _told(d) -> list[tuple]:
    """(text, rows, sentence) of each active standing order, each the operator's and read from the brief."""
    with EventStore(d) as st:
        said = {e["id"]: e["sentence"] for e in st.log.events(kinds=("order.add",))}
        orders = SD.active(st.state)
        assert all((SD.author(o), o["source"]) == ("operator", "brief") for o in orders) and st.verify()
        return [(o["text"], o.get("rows", []), said[o["id"]]) for o in orders]


def _read_again(d, brief: str, reading: dict | BaseException | None) -> tuple[list[tuple], str]:
    """(`_told`, what the intake gate asks) once a run start on `d` found `brief`, of which the planner gave `reading`."""
    (d / "brief.md").write_text(brief)
    c = coordinator(d, idle_runtime(), planner=FakePlanner(intake=reading))
    try:
        asyncio.run(SU.intake_brief(c))
        asked = "".join(g["next_step"] for g in GT.pending(c.store.state) if g["ask"] == "intake")
    finally:
        c.close()
    return _told(d), asked


def _quotes(*sentences: str) -> list[dict]:
    return [{"sentence": s} for s in sentences]


def _journal(d) -> str:
    with EventStore(d) as st:
        return "\n".join(e["text"] for e in st.log.events(kinds=("journal",)))


def _page(d) -> dict[str, Any]:
    with EventStore(d) as st:
        return marked(d, load_engagement(d), st)


def test_each_kind_of_sentence_goes_to_its_home_in_the_briefs_words_and_one_no_sentence_gives_is_told_and_asks_nothing(tmp_path):
    """An order binds a row only where its sentence or the heading over it names it: a general rule the reading files under one
    host binds the engagement. So does one about a host with no row of its own, which it names. What a ban holds in the brief's
    words is told once, there. Caught: a misquoted hint, which held the run at the intake gate."""
    invented = {k: f"Of {k} nobody wrote a line." for k in ("conduct", "hints", "rating", "delivery", "about")}
    d = lab(tmp_path, hosts=(HELD,), mode="supervised", type_="client")
    told, asked = _read_again(d, WORDS, {
        "scope_in": [{"kind": "cidr", "value": "10.2.0.0/24"}], "roe": {"prohibited": ["No password spraying."]},
        "conduct": [{"sentence": "do not read personal data beyond the proof", "entries": [HELD]}, *_quotes("No password spraying.", invented["conduct"])],
        "hints": [{"sentence": PRINTER, "entries": ["10.2.0.9"], "context": "words of the model's own"}, *_quotes(invented["hints"])],
        "rating": [{"sentence": "Missing HSTS.", "context": "Known issues"}, *_quotes(invented["rating"])],
        "delivery": _quotes("Write in French, for the board.", invented["delivery"]),
        "about": _quotes("Acme sells tickets there.", invented["about"])})
    assert told == [(DATA, [], DATA), (f"10.2.0.9: {PRINTER}", [], PRINTER)]
    assert doc_of(d)["roe"] == {"prohibited": ["No password spraying."], "about": ["Acme sells tickets there."], "rating": ["Known issues: Missing HSTS."],
                                "delivery": ["Write in French, for the board."]}
    with EventStore(d) as st:
        said = {e["key"]: e["sentences"] for e in st.log.events(kinds=("setting.set",)) if e.get("sentences")}
    assert said["roe.rating"] == {"Missing HSTS.": ["Known issues: Missing HSTS."]} and list(said["roe.about"]) == ["Acme sells tickets there."]
    assert asked == "" and all(x in _journal(d) for x in invented.values()) and "canteen" not in _journal(d)
    page = _page(d)
    assert "The canteen opens at noon." in [x["text"] for x in page["lines"] if x["alone"]]
    assert page["count"].startswith("4 of 10 sentences are read by the planner alone") and page["count"] in _journal(d)


def test_an_order_ends_with_its_sentence_and_one_the_operator_withdrew_does_not_come_back(tmp_path):
    d = lab(tmp_path, hosts=(HELD,), mode="supervised", type_="client")
    every = {"conduct": _quotes(DATA), "hints": [{"sentence": ADMIN, "entries": [HELD]}, *_quotes(PRINTER)]}
    assert _read_again(d, WORDS, every)[0] == [(DATA, [], DATA), (ADMIN, [HELD], ADMIN), (PRINTER, [], PRINTER)]
    operator(d, "order-withdraw", order="O-2")
    without = WORDS.replace("- The printer hangs when it is scanned.\n", "")
    assert [s for *_, s in _read_again(d, without, every)[0]] == [DATA]                      # nothing twice, the operator's word stands
    assert [s for *_, s in _read_again(d, WORDS, every)[0]] == [DATA, PRINTER]               # said again
    assert [s for *_, s in _read_again(d, without + "Be kind.\n", None)[0]] == [DATA]        # what is gone needs no reading
    moved = WORDS.replace("(10.9.0.1)", "(10.9.0.1, now in Rome)")
    assert [s for *_, s in _read_again(d, moved, every)[0]] == [DATA, PRINTER]               # his word stands under another heading too


TURNED = "Do not assume the admin page is on port 8443."


@pytest.mark.parametrize(("was", "now", "left"), [
    (f"- {ADMIN}", f"- {TURNED}", [(TURNED, [HELD], TURNED)]),
    (f"- {ADMIN}", f"<!-- {ADMIN} -->\n- Be kind.", []),
    ("10.9.0.1)", "10.9.0.2)", [(ADMIN, ["10.9.0.2"], ADMIN)])], ids=("turned round", "commented out", "another host"))
def test_an_order_stands_while_the_brief_says_its_sentence_whole_and_under_the_words_it_uses(tmp_path, was, now, left):
    """The second reading quotes the sentence as before, for the host the brief then names. Withdrawn or not, the journal says it.
    Caught: an order that lived on in a sentence that says the contrary."""
    d = lab(tmp_path, hosts=(HELD, "10.9.0.2"), mode="supervised", type_="client")
    brief = WORDS.replace(was, now)
    host = "10.9.0.2" if "10.9.0.2" in brief else HELD
    _read_again(d, WORDS, {"conduct": _quotes(DATA), "hints": [{"sentence": ADMIN, "entries": [HELD]}]})
    told, asked = _read_again(d, brief, {"conduct": _quotes(DATA), "hints": [{"sentence": ADMIN.lower().rstrip("."), "entries": [host]}]})
    assert told == [(DATA, [], DATA), *left] and asked == ""
    assert f'"{ADMIN}" (standing order O-2, withdrawn)' in _journal(d) and "O-1, withdrawn" not in _journal(d)


def test_a_reworded_heading_ends_no_order_that_does_not_use_it(tmp_path):
    """Whether the next reading leaves the sentence out or gives it with other words, and one sentence is one order in both lists.
    Caught: every order gone, with nobody asked, when the title of the brief changed."""
    d = lab(tmp_path, hosts=(HELD,), mode="supervised", type_="client")
    portal = {"sentence": ADMIN, "entries": [HELD]}
    first = [(DATA, [], DATA), (ADMIN, [HELD], ADMIN)]
    assert _read_again(d, WORDS, {"conduct": [*_quotes(DATA), portal], "hints": [portal, *_quotes(ADMIN, DATA)]})[0] == first
    brief = WORDS.replace("# acme", "# Acme Ltd, second test").replace("## Rules", "## How to behave")
    assert _read_again(d, brief, {"delivery": _quotes("Write in French, for the board.")})[0] == first
    again = {"conduct": [{"sentence": DATA, "context": "How to behave"}], "hints": [{**portal, "context": "The portal (10.9.0.1)"}]}
    assert _read_again(d, brief + "- Be kind.\n", again)[0] == first and "withdrawn" not in _journal(d)


@pytest.mark.parametrize("over", [
    "## About {}\n\n- {}\n- {}\n", "For {}:\n- {}\n- {}\n", "**For {}:**\n\n- {}\n- {}\n", "For {}:\n\n{} {}\n", "- For {}:\n  - {}\n\n  - {}\n",
    "Our portal is {}. {} {}\n"], ids=("heading", "list", "list after a blank line", "paragraph below", "nested list", "its own paragraph"))
def test_the_words_before_a_sentence_stand_over_it_and_the_order_ends_with_them(tmp_path, over):
    """What else of the brief the reading names is left out, and binds no row. Caught: a list that turned to another host, whose
    orders went on naming the first."""
    d = lab(tmp_path, hosts=(HELD, "10.9.0.2"), mode="supervised", type_="client")
    noon, rest = "The canteen opens at noon.", f"\n## The shop, 10.2.0.9\n- {PRINTER}\n"

    def read(host: str) -> list[tuple]:
        hints = [{"sentence": ADMIN, "context": f"{host}", "entries": [host]}, {"sentence": noon, "context": "The shop, 10.2.0.9"},
                 {"sentence": PRINTER, "context": host, "entries": [host]}]
        return _read_again(d, over.format(host, ADMIN, noon) + rest, {"hints": hints})[0]

    [(text, rows, sentence), *others] = read(HELD)
    before = text.removesuffix(f" {ADMIN}")
    assert (rows, sentence) == ([HELD], ADMIN) and HELD in before and before != text and "\n" not in text
    assert others == [(noon, [], noon), (PRINTER, [], PRINTER)]
    moved = f"{before.replace(HELD, '10.9.0.2')} {ADMIN}"
    assert read("10.9.0.2") == [*others, (moved, ["10.9.0.2"], ADMIN)]
    assert f'"{ADMIN}" (standing order O-1, withdrawn)' in _journal(d) and "O-2, withdrawn" not in _journal(d)


def test_a_sentence_that_stands_under_two_hosts_is_an_order_of_each_and_marked_where_it_holds(tmp_path):
    d = lab(tmp_path, hosts=(HELD, "10.9.0.2"), mode="supervised", type_="client")
    one, two = (f"## {h}\n- {ADMIN}\n" for h in (HELD, "10.9.0.2"))
    first, second = ({"sentence": ADMIN, "entries": [h]} for h in (HELD, "10.9.0.2"))
    assert _read_again(d, one + two, {"hints": [first]})[0] == [(ADMIN, [HELD], ADMIN)]
    assert [[m["id"] for m in x["marks"]] for x in _page(d)["lines"]] == [[], ["O-1"], [], []]
    assert _read_again(d, one + two + "- Be kind.\n", {"hints": [first, second]})[0] == [(ADMIN, [HELD], ADMIN), (ADMIN, ["10.9.0.2"], ADMIN)]


@pytest.mark.parametrize("quote", [
    "read personal data\n  beyond the proof.\n- No password spraying", "Do not read personal data beyond the proof. No password spraying."], ids=("as written", "on one line"))
def test_a_quote_over_two_sentences_is_recorded_as_both_and_keeps_its_mark(tmp_path, quote):
    """Of an order, a rule and a setting. Caught: a quote over a line break or a dash of a list, whose sentences the page called
    the planner's alone, and whose order the next change of the brief ended."""
    d = lab(tmp_path, hosts=(HELD,), mode="supervised", type_="client")
    both, bans = f"{DATA} No password spraying.", "Break nothing at all. Use no found login."
    brief = WORDS.replace("## Report", "## Never\n- Break nothing at all.\n- Use no found login.\n\n## Report")
    told, asked = _read_again(d, brief, {
        "conduct": _quotes(quote), "roe": {"prohibited": ["Break nothing at all.\n- Use no found login"]},
        "settings": [{"key": "roe.refused", "value": "destructive", "sentence": "nothing at all.\n- Use no found login.", "whole": True}]})
    assert told == [(both, [], both)] and asked == ""
    assert doc_of(d)["roe"] == {"prohibited": [bans.rstrip(".")], "refused": [{"step": "destructive", "sentence": bans}]}
    marks = {x["text"]: [m["id"] for m in x["marks"]] for x in _page(d)["lines"] if x["marks"]}
    assert marks == {DATA: ["O-1"], "No password spraying.": ["O-1"], **{s: ["roe.prohibited", "roe.refused"] for s in ("Break nothing at all.", "Use no found login.")}}
    assert _read_again(d, brief + "- Be kind.\n", None)[0] == told and "withdrawn" not in _journal(d)


def test_a_login_that_changed_under_the_same_brief_ends_no_order(tmp_path):
    """The order holds the login's secret as its reference, which the same text no longer gives once the secret is another."""
    d = lab(tmp_path, hosts=(HELD,), mode="supervised", type_="client")
    brief = "Sign in as jdoe with Winter-Harbour once a day at most.\n"
    [(text, *_)], _ = _read_again(d, brief, {"credentials": [{"username": "jdoe", "secret": "Winter-Harbour"}], "conduct": _quotes(brief.strip())})
    assert "evidence/provided/jdoe.password" in text
    [secret] = (d / "creds").glob("jdoe*")
    secret.write_text("Summer-Quay\n")
    assert [t for t, *_ in _read_again(d, brief, None)[0]] == [text] and "withdrawn" not in _journal(d)


def test_an_order_past_the_ceiling_is_told_and_the_others_stand(tmp_path, monkeypatch):
    """So is a third sentence of `roe.about`, which holds two."""
    monkeypatch.setattr(SD, "ORDERS_MAX", 1)
    d = lab(tmp_path, hosts=(HELD,), mode="supervised", type_="client")
    told, asked = _read_again(d, WORDS, {"conduct": _quotes(DATA, ADMIN), "about": _quotes("Acme sells tickets there.", "Missing HSTS.", "The canteen opens at noon.")})
    assert [s for *_, s in told] == [DATA] and asked == "" and doc_of(d)["roe"]["about"] == ["Acme sells tickets there.", "Missing HSTS."]
    assert ADMIN in _journal(d) and "1 standing orders of the operator's are active" in _journal(d) and "roe.about The canteen opens at noon." in _journal(d)


def test_what_each_sentence_brought_is_recorded_and_its_mark_goes_with_it(tmp_path):
    """Two bans that keep one scan each, a window whose ends stand apart, blackouts in a list, and a sentence the reading says
    only names a target though it asks for more. Caught: a ban shown with the other's scan, and still in force once its own was
    taken back."""
    inputs, vhosts, starts, ends = "Never list the inputs.", "Guess no host names.", "We begin at 2026-01-05 08:00 UTC.", "The last day ends at 2099-01-09T18:00Z."
    xmas, may, held = "Rest from 2030-12-24 to 2030-12-27.", "Rest again from 2031-05-01 to 2031-05-02.", f"{HELD}: no scans in business hours."
    spans = [{"start": f"{a}T00:00:00Z", "end": f"{b}T00:00:00Z"} for a, b in (("2030-12-24", "2030-12-27"), ("2031-05-01", "2031-05-02"))]
    d = lab(tmp_path, hosts=(HELD,), mode="supervised", type_="client")
    _told, asked = _read_again(d, "# acme\n" + "".join(f"- {s}\n" for s in (inputs, vhosts, starts, ends, xmas, may, held)), {
        "bans": [_ban(inputs, LISTS), _ban(vhosts, LOOKS)], "held": [held],
        "roe": {"window": {"start": "2026-01-05T08:00:00Z", "end": "2099-01-09T18:00:00Z"}, "blackout": spans}})
    with EventStore(d) as st:
        said = {e["key"]: e["sentences"] for e in st.log.events(kinds=("setting.set",)) if e.get("sentences")}
    assert asked == "" and said == {"roe.scan.never": {inputs: [LISTS], vhosts: [LOOKS]}, "roe.window": {starts: [], ends: []},
                                    "roe.blackout": {xmas: spans[:1], may: spans[1:]}}
    page = _page(d)
    marks = {x["text"]: [m["value"] for m in x["marks"]] for x in page["lines"]}
    assert (marks[inputs], marks[vhosts], marks[xmas]) == ([[LISTS]], [[LOOKS]], [spans[:1]])
    assert page["count"] == "0 of 7 sentences are read by the planner alone; 1 only names a target, a login, a goal or an endpoint"
    assert [x["text"] for x in page["lines"] if x["names"]] == [held] and page["count"] in _journal(d)
    with EventStore(d) as st:
        change_settings(d, st, {"roe.scan.never": [LISTS], "roe.blackout": spans[1:]}, cfg=frozen_cfg())
    assert [x["text"] for x in _page(d)["lines"] if x["alone"]] == [vhosts, xmas]


@pytest.mark.parametrize("reading, why", [
    (None, "no valid answer"), (RuntimeError("the runner is gone"), "the runner is gone"), ({}, "it brings no sentence of brief.md"),
    ({"hints": [{"sentence": "Of hints nobody wrote a line."}], "held": ["The canteen opens at noon."]}, "it brings no sentence of brief.md")])
def test_a_brief_nobody_read_goes_to_every_session_until_one_reads_it(tmp_path, reading, why):
    """A reading that brings nothing is none."""
    d = lab(tmp_path, hosts=(HELD,), mode="supervised", type_="client")
    _read_again(d, WORDS, reading)
    assert IN.unread_brief(d) == WORDS
    with EventStore(d) as st:
        assert any(why in e["text"] and "every session gets it" in e["text"] for e in st.log.events(kinds=("journal",)))
    _read_again(d, WORDS, {"conduct": _quotes(DATA)})
    assert IN.unread_brief(d) == ""


def test_the_planners_session_reads_the_brief_up_to_a_line_and_the_call_that_reads_on(tmp_path):
    d = lab(tmp_path, hosts=(HELD,))
    text = "".join(f"Line {n} of what the client wrote.\n" for n in range(500))
    (d / "brief.md").write_text(text)
    [(head, shown)] = FR.brief_part(d)
    offset = int(head.rpartition("offset=")[2].partition(")")[0])
    assert 0 < len(shown) <= FR.BRIEF_MAX and f"{shown}\n{read_text(d, 'brief.md', offset, 500)}" == text
    (d / "brief.md").write_text(WORDS)
    assert [part for _, part in FR.brief_part(d)] == [WORDS.rstrip()]


# ---------------------------------------------------------------- the bans, held against the scans the harness starts (S5)

SCANNED, LISTS, LOOKS = "10.0.0.5", "app-inputs", "app-vhosts"
BANS = "# acme\nIn scope: 10.0.0.5.\n\n## Rules\n- No automated listing\n  of inputs, on any host. No calls to the staff.\n"
SENTENCE = "No automated listing of inputs, on any host."


class Starts:
    """Run starts on one engagement whose checklist has the harness run two scans, LISTS and LOOKS, on a web port of
    SCANNED. `planner` answers the reading; `rig` is the coordinator of the last start."""

    def __init__(self, rig: StepRig, planner: FakePlanner) -> None:
        self.rig, self.planner, self.began = rig, planner, False

    def start(self) -> tuple[str, str]:
        """(how the run ended, what its intake ask says) of one start."""
        if self.began:
            self.rig.c.close()
            st = EventStore(self.rig.d).state
            if LC.done(TR.coverage_row(st, SCANNED) or {}):                   # the operator lets the row go on, whatever held it
                operator(self.rig.d, "reopen", target=SCANNED)
            elif GT.of(st, SCANNED, status="pending"):
                decide(self.rig.d, SCANNED, "approved")
            self.rig.again(self._rt())
        self.began = True
        ended = asyncio.run(self.rig.c.run())
        asked = [g["next_step"] for g in GT.pending(self.rig.st) if g["ask"] == "intake"]
        assert len(asked) < 2 and (not asked or ended == "paused")
        return ended, "".join(asked)

    @staticmethod
    def _rt() -> FakeRuntime:
        return FakeRuntime(handler_script(CLEAN)[0])

    @property
    def ran(self) -> set[str]:
        return {n for n in (LISTS, LOOKS) if self.rig.ran(n)}

    @property
    def never(self) -> list[str] | None:
        return ((doc_of(self.rig.d).get("roe") or {}).get("scan") or {}).get("never")

    @property
    def reads(self) -> int:
        return len(self.planner.calls)

    def lists(self, *names: str) -> None:
        """The operator's own list."""
        amend_engagement(self.rig.d, roe=lambda was: {**(was or {}), "scan": {**((was or {}).get("scan") or {}), "never": list(names)}})

    def says(self, brief: str) -> None:
        (self.rig.d / "brief.md").write_text(brief)


@pytest.fixture
def starts(tmp_path, monkeypatch) -> Iterator[Callable[..., Starts]]:
    """`starts(reading, brief, **StepRig's)`: a client's engagement whose planner answers `reading`."""
    made: list[StepRig] = []

    def one(reading: Any, brief: str | None = BANS, **kw: Any) -> Starts:
        planner = FakePlanner(intake=reading)
        steps = [row_step(n, n, closes={"fact": n, "shape": "text"}) for n in (LISTS, LOOKS)]
        made.append(StepRig(tmp_path, monkeypatch, steps, {LISTS: {}, LOOKS: {}}, rt=Starts._rt(), planner=planner,
                            wait_for_operator=False, **{"type_": "client", "mode": "auto", **kw}))
        made[-1].map(SCANNED, "80:http")
        if brief is not None:
            (made[-1].d / "brief.md").write_text(brief)
        return Starts(made[-1], planner)
    yield one
    for rig in made:
        rig.close()


def _ban(sentence: str, *pipelines: str, whole: bool = True) -> dict:
    return {"sentence": sentence, "pipelines": list(pipelines), "whole": whole}


def test_s5_a_scan_a_ban_of_the_brief_forbids_never_starts_and_one_the_operator_takes_off_the_list_stays_off_it(starts):
    """An unattended run adds the banned pipeline to the never-list and says by which sentence; one the operator takes off stays
    off under the same ban, and that edit rereads nothing."""
    s = starts({"roe": {"prohibited": ["automated listing of inputs", "calls to the staff"]},
                "bans": [_ban("no automated listing of inputs", LISTS)]})
    _ended, asked = s.start()
    assert asked == "" and s.ran == {LOOKS} and s.never == ["ext-dork", LISTS]
    journal = [e["text"] for e in s.rig.c.store.log.events(kinds=("journal",))]
    assert all(any(f'{LISTS} by "{SENTENCE}"' in line for line in where) for where in (journal, s.rig.log))
    s.lists("ext-dork")
    s.start()
    assert s.ran == {LISTS, LOOKS} and s.reads == 1
    for quote, brief in (("automated listing of inputs", BANS + "\nReport weekly.\n"), (SENTENCE, BANS + "\nReport daily.\n"),
                         ("automated listing of inputs", "In scope: 10.0.0.5.\n")):        # the last: `roe.prohibited` alone holds it
        s.says(brief)
        s.planner.answer = {"bans": [_ban(quote, LISTS)]}
        assert s.start()[1] == "" and s.never == ["ext-dork"], quote
    s.says(BANS + "\nList no inputs of the shop either.\n")
    s.planner.answer = {"bans": [_ban("List no inputs of the shop either.", LISTS)]}
    s.start()
    assert s.never == ["ext-dork", LISTS] and s.reads == 5            # another ban


@pytest.mark.parametrize("answer", ["approved", "denied", "listed"])
def test_s5_a_ban_that_forbids_a_scan_in_part_is_asked_before_any_scan_starts(starts, answer):
    """In the ban's own words with the pipelines it may concern. Approved, the scans start and nothing is read or asked
    again. Denied, the next start asks again, but for what the operator put on the list."""
    s = starts({"bans": [_ban("No automated listing of inputs", LISTS, LOOKS, whole=False), _ban("No calls to the staff", whole=False)]})
    ended, asked = s.start()
    assert ended == "paused" and f'"{SENTENCE}" may forbid {LISTS} (the automated listing of inputs), {LOOKS} (' in asked and "calls" not in asked
    assert s.ran == set() and s.rig.sessions("handler") == [] and s.never is None
    decide(s.rig.d, "coordinator", "approved" if answer == "approved" else "denied")
    if answer == "approved":
        assert s.start()[1] == "" and s.ran == {LISTS, LOOKS} and s.reads == 1
        return
    assert s.start() == ("stopped", "") and s.ran == set()
    if answer == "listed":
        s.lists(LISTS, LOOKS)
        assert s.start()[1] == "" and s.ran == set()
    else:
        assert SENTENCE in s.start()[1] and s.ran == set()


def test_s5_of_a_programmes_twenty_bans_only_those_that_may_forbid_a_scan_are_asked(starts):
    bans = [f"No social engineering of team {n}." for n in range(17)]
    s = starts({"roe": {"prohibited": bans},
                "bans": [_ban("No automated scanners.", LISTS), _ban("Scan the shop at night only.", LOOKS, whole=False), _ban("Scan nothing at all.", LOOKS)]},
               "\n\n".join([*bans, "No automated scanners.", "Scan the shop at night only."]) + "\n", type_="bugbounty")
    _ended, asked = s.start()
    assert "night only" in asked and "social" not in asked and "No automated scanners" not in asked and s.never == [LISTS]
    assert '"Scan nothing at all.", which the model wrote and no text may hold, may forbid app-vhosts (' in asked


@pytest.mark.parametrize("reading", [None, RuntimeError("the provider is down"), {"credentials": [{"username": "x", "secret": "No"}]}],
                         ids=("none", "failed", "not applied"))
def test_s5_bans_no_reading_came_of_are_put_to_the_operator_with_the_scans_that_would_start(starts, monkeypatch, reading):
    """His approval holds for exactly these texts, though each start tries to read them; a denial and a change of the brief
    ask again, and a reading that comes closes the question."""
    if isinstance(reading, dict):
        def refused(*_a: Any, **_k: Any) -> None:
            raise EngagementError("the file does not validate")
        monkeypatch.setattr(IN, "_merge_intake", refused)
    s = starts(reading)
    ended, asked = s.start()
    assert ended == "paused" and f"{LISTS}, {LOOKS}" in asked and "gave no reading" in asked and s.ran == set()
    assert s.start()[1] == asked                                        # one question, however often it starts
    decide(s.rig.d, "coordinator", "denied")
    assert s.start()[0] == "stopped" and s.start()[1] == asked and s.ran == set()
    decide(s.rig.d, "coordinator", "approved")
    assert s.start()[1] == "" and s.ran == {LISTS, LOOKS}
    before = s.reads
    assert s.start()[1] == "" and s.reads == before + 1
    s.says(BANS + "\nNo scan at noon.\n")
    assert s.start()[1] == asked
    monkeypatch.undo()


def test_s5_an_ask_the_ledger_refuses_starts_nothing(starts, monkeypatch):
    """Caught: a fact of the ask that read as a secret, after which the run went on with nobody asked."""
    real = GK.intake_gate
    monkeypatch.setattr(GK, "intake_gate", lambda *a: {**real(*a), "facts": {"texts": "0f" * 32}})
    s = starts({"bans": [_ban(SENTENCE, LISTS, whole=False)]})
    with pytest.raises(ValueError, match="the ledger refused what the operator has to decide"):
        s.start()
    assert s.ran == set() and s.rig.sessions("handler") == [] and IN.to_read(s.rig.d, load_engagement(s.rig.d)).due


@pytest.mark.parametrize(("reading", "item"), [
    ({"scope_in": [{"kind": "host", "value": "10.0.0.6"}]}, "scope.in 10.0.0.6 (the brief does not name it)"),
    ({"roe": {"prohibited": ["calling the staff"]}}, 'roe.prohibited "No calls to the staff." (the brief\'s own words'),
    ({"goals": [{"text": "read the mail of the shop", "rows": ["10.0.0.6"]}]}, "goal 'read the mail of the shop'")],
    ids=("left out", "recorded", "a goal"))
def test_s3_an_ask_the_ledger_refuses_is_made_again_whole_at_the_next_start(starts, monkeypatch, reading, item):
    """Caught: the brief counted as read before the ask stood, so the second start asked nobody and went on."""
    real, asked = GK.intake_gate, list[str]()

    def refused(*a: Any) -> dict:
        asked.append((ev := real(*a))["next_step"])
        return {**ev, "facts": {"texts": "0f" * 32}}
    s = starts(reading)
    with monkeypatch.context() as m:
        m.setattr(GK, "intake_gate", refused)
        for _ in range(2):
            with pytest.raises(ValueError, match="the ledger refused what the operator has to decide"):
                s.start()
    assert len(asked) == 2 and asked[0] == asked[1] and item in asked[0]
    assert s.ran == set() and s.rig.sessions("handler") == []
    assert s.start() == ("paused", asked[0]) and s.ran == set()
    decide(s.rig.d, "coordinator", "approved")
    assert s.start()[1] == "" and s.ran == {LISTS, LOOKS} and s.reads == 3


def test_s5_a_reading_that_comes_closes_the_question_and_holds(starts):
    s = starts(None)
    assert s.start()[1] and s.ran == set()
    s.planner.answer = {"bans": [_ban(SENTENCE, LISTS)]}
    assert s.start()[1] == "" and s.ran == {LOOKS}


@pytest.mark.parametrize(("brief", "roe", "kw", "asks"), [
    (None, {}, {}, False), (None, {"prohibited": ["dos"]}, {}, True), (BANS, {}, {"type_": "lab", "mode": "ctf"}, False),
    (BANS, {"scan": {"never": [LISTS, LOOKS]}}, {}, False)], ids=("neither", "a ban alone", "ctf", "nothing to start"))
def test_s5_unread_bans_are_asked_about_only_where_there_are_some_and_a_scan_to_start(starts, brief, roe, kw, asks):
    """The brief `magi new` writes holds none."""
    s = starts(None, brief, roe=roe, **kw)
    assert bool(s.start()[1]) is asks and bool(s.ran) is (not asks and LISTS not in str(roe))


def test_s5_a_brief_longer_than_the_planner_is_handed_says_from_where_on_nothing_was_read(starts, monkeypatch):
    """Cut where a paragraph ends, never in a sentence. The stretch is asked about before anything starts, once."""
    read = BANS + "\n" + "The shop sells tea. " * 6
    monkeypatch.setattr(IN, "READ_MAX", len(read) + 8)
    s = starts({"conduct": _quotes("No calls to the staff.")}, read + "\n\n## Never touch\n\nDo not list the inputs of 10.0.0.5.\n")
    ended, asked = s.start()
    [handed] = s.planner.asked["intake"]
    assert handed == read and ended == "paused" and '"Never touch"' in asked and s.ran == set()
    decide(s.rig.d, "coordinator", "approved")
    assert s.start()[1] == "" and s.ran == {LISTS, LOOKS} and s.reads == 1


def test_s5_the_bans_are_read_anew_when_a_text_changed_and_the_brief_is_merged_once(starts, monkeypatch):
    """A ban of the file with no brief, and the catalogue. What the operator took out of the scope since does not come back
    with a reading for the bans alone."""
    s = starts({"scope_in": [{"kind": "host", "value": "10.0.0.6"}], "bans": []}, "In scope: 10.0.0.6.\n")
    s.start()
    assert "10.0.0.6" in str(doc_of(s.rig.d)["scope"]) and s.reads == 1
    amend_engagement(s.rig.d, scope=lambda was: {**was, "in": [e for e in was["in"] if e["value"] != "10.0.0.6"]},
                     roe=lambda was: {**(was or {}), "prohibited": ["listing inputs"]})
    s.planner.answer = {**s.planner.answer, "bans": [_ban("listing inputs", LISTS)]}
    s.start()
    assert "10.0.0.6" not in str(doc_of(s.rig.d)["scope"]) and s.never == ["ext-dork", LISTS] and s.reads == 2
    s.start()
    assert s.reads == 2
    was = LD.catalogue()
    monkeypatch.setattr(IN, "catalogue", lambda: was + "\n- ext-new (contacts target): another scan.")
    s.start()
    assert s.reads == 3
    held = json.loads((s.rig.d / ".brief-intake.json").read_text())
    assert held["applied"] == [[LISTS, "listing inputs"]] and not IN.to_read(s.rig.d, load_engagement(s.rig.d)).due
