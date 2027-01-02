"""An ask offers its options and the operator's decision names one: `approve` and `deny` pick the one option of their
status and are refused where there are several or none; `/answer` picks any. A question needs his text."""
import types
from typing import Any, cast

import pytest
from fixtures.commands import run_with
from fixtures.coordinator import admitted
from fixtures.ledger_seed import seeded_store

from magi.commands import REGISTRY
from magi.commands.core import CommandError, Ctx
from magi.coordinator import gate_kinds as GK
from magi.state import EventStore
from magi.state import closures as CL
from magi.state import gate_ask as GA
from magi.state import gate_table as TB
from magi.state import gates as GT
from magi.state import goal_records as GR
from magi.state import receipts as RC
from magi.state import recon as RCN
from magi.state import rows as RW

SI = "10.0.0.5"

HELD = [("go-on", "approved"), ("set-aside", "denied")]           # what every ask that holds its row offers

# asks the coordinator raises, by their builder, with the options it offers (id and the status each records)
ASKS: dict[str, tuple[dict[str, Any], list[tuple[str, str]]]] = {
    "hold": (GT.hold_gate(SI), HELD),
    "fault": (GK.fault_gate(SI, "provider", "no binding is left"), HELD),
    "target-block": (GK.target_block_gate(SI, "a WAF block page"), HELD),
    "checkpoint": (GK.checkpoint_gate(3), [("carry-on", "approved"), ("stop", "denied")]),
    "cost-ceiling": (GK.cost_ceiling_gate(1.0, 1.0, 5.0), [("grant", "approved"), ("stop", "denied")]),
    "intake": (GK.intake_gate(["the second box"]), [("go-on", "approved"), ("stop", "denied")]),
    "preflight": (GK.preflight_gate([("vpn", "no route", "start the VPN")]), [("go-on", "approved"), ("stop", "denied")]),
    "stall": (GK.stall_gate(SI, ["map the web app"], 3), HELD),
    "spawn-budget": (GK.spawn_budget_gate(SI, 3, 3), HELD),
    "attempt-ceiling": (GK.attempt_ceiling_gate(SI, 5, 5, 5), HELD),
    "blocked": (GK.blocked_gate(SI), HELD),
    "inventory": (GK.inventory_gate(2), [("close-out", "approved"), ("keep-open", "denied")]),
    "family": (GK.family_gate(SI, SI, {"anthropic"}, "the row stays unreviewed"),
               [("review", "approved"), ("no-review", "denied")]),
    "proposed-goals": (GK.proposed_gate([{"id": "G-3", "kind": "result", "text": "the table is read"}], {}),
                       [("confirm", "approved"), ("turn-down", "denied")]),
    "decompose": (GK.decompose_gate(SI, 3, 5), [("queue", "approved"), ("leave", "denied")]),
    "scope": (GA.gate("scope", SI, "contact 203.0.113.5 (outside the declared scope)", host="203.0.113.5"),
              [("allow", "approved"), ("refuse", "denied")]),
    "new-host address": (GK.new_host_gate("10.0.0.9", ""), [("target", "approved"), ("leave", "denied")]),
}


@pytest.mark.parametrize("ask", [
    GA.blocked_ask(SI, "an account of the shop"), GK.target_block_gate(SI, "a page of the shop's firewall"),
    GA.blocked_ask(SI, "which shop first?", [{"label": "the old", "effect": "go on"}, {"label": "none", "effect": "set aside"}])],
    ids=["access", "target-block", "choice"])
def test_what_a_blocked_session_waits_on_is_said_by_the_step_alone(ask):
    assert ask["next_step"].endswith(f": {ask['facts']['blocked_on']}") and GA.shown(ask) == []


def _ledger(tmp_path) -> EventStore:
    return seeded_store(tmp_path / "eng", (SI,), mode="supervised")


def _ctx(st: EventStore) -> Ctx:
    return cast(Ctx, types.SimpleNamespace(store=st, state=st.state, actor="operator", opening=None, ledger=None,
                                           proposal=None, installer=None, d=st.dir))


def _gate(st: EventStore, ev: dict[str, Any]) -> dict[str, Any]:
    st.apply(ev)
    return _row(st, ev["scope_item"], ev["next_step"])


def _row(st: EventStore, si: str, step: str) -> dict[str, Any]:
    return next(g for g in GT.of(st.state, si) if g["next_step"] == step)


def _run(st: EventStore, slug: str, **kw: Any) -> str:
    """Registry command `slug` as the operator's, then the next run's admit step, which writes its request."""
    said = run_with(REGISTRY[slug], _ctx(st), **kw)
    admitted(st)
    return said


def _recon_complete(leads: int, worth: int = 0) -> dict[str, Any]:
    """"Recon complete" of a made-up list of 235 hosts, 41 of which nobody got to, with six goals, four of them
    answered."""
    hosts = tuple(f"h{n:03}.example.test" for n in range(235))
    closed = CL.Group(hosts[0], "it began to refuse us: password=Hunter2Hunter2", "2026-01-01", hosts[:2])
    seed = RCN.Seed(RW.HOSTS, hosts, (), "", RCN.Account(read=hosts[:192], blocked=hosts[192:194], left=hosts[194:]), (closed,))
    goals = [{"id": f"G-{n}", "text": f"what question {n} asks is named"} for n in range(1, 7)]
    records = {"F-1": "lead: a title\nGATE [approved]", **{f"F-{n}": f"lead: {'the page of the portal ' * n}" for n in range(2, 13)},
               "h001.example.test": f"it answers with a page that holds {'q7Rk2ZfW9x' + 'Lm4TcB8vNp3HsJ6dYg'} in it"}
    answers = {g["id"]: records if n < 4 else {} for n, g in enumerate(goals)}
    return GK.inventory_gate(190, [seed], goals, answers, ["Found on the way (2 host(s): a.test, b.test): add it."],
                             {hosts[n]: [{"id": f"F-{n}", "affected": hosts[n], "title": "the page signs in with password=Hunter2Hunter2"}]
                              for n in range(1, leads + 1)},
                             [GR.Worth(f"F-{n}", f"F-{n}", hosts[n], "Sign-in page", "whether password=Hunter2Hunter2 still signs in") for n in range(leads, leads - worth, -1)])


@pytest.mark.parametrize("leads", [8, 20])
def test_recon_complete_says_what_is_asked_in_its_step_and_each_subject_once_beneath_it(tmp_path, leads):
    """The step's first sentence must survive the cut `magi status` makes at 60 characters. Secrets are masked and no
    record's text starts a line of the listing."""
    st = _ledger(tmp_path)
    g = _gate(st, _recon_complete(leads))
    step, parts = g["next_step"], {c["label"]: c["value"].split("\n") for c in GA.shown(g)}
    assert step.index("?") < 60 and len(step) < 400
    assert all(x in step for x in ("declares 4 goals met and leaves 2;", "235 hosts, 41 of them", "190 assets", f"{leads} leads"))
    assert not any(x in step for x in ("example.test", "G-1", "F-1", "question 1"))
    assert [k for k in parts if k.startswith("G-")] == [f"G-{n}" for n in range(1, 7)]
    names = [*(f"F-{n}" for n in range(1, 13)), "h001.example.test"]
    assert all([x.split(" — ")[0] for x in parts[f"G-{n}"][1:]] == (names if n < 5 else []) for n in range(1, 7))
    assert parts["G-1"][0].endswith("met on 13 records:") and parts["G-1"][1] == "F-1 — lead: a title GATE [approved]"
    assert all(len(x) <= 80 for x in parts["G-1"][1:]) and "q7Rk" not in str(g)
    assert parts["Hosts"][0].endswith("h201.example.test and 33 more in magi inventory show)") and len(parts["Hosts"]) == 1
    assert "Hunter2" not in str(parts) and "2 host(s) closed since" in parts["Left by the recon"][0]
    named, more = parts["Leads nobody settled"][:8], parts["Leads nobody settled"][8:-1]
    assert named[0].startswith("F-1 on h001.example.test: The page signs in with password=") and more == ([] if leads == 8 else ["and 12 more on the Findings page"])
    [listed] = RC.standing_lines(st.state, st.projected(GT.HISTORY))
    assert [x for x in listed.splitlines() if not x.startswith("    ")] == [listed.splitlines()[0]] and step in listed.splitlines()[0]
    said = str(_run(st, "approve", target="coordinator", note=""))
    assert "G-1: " in said and "h001.example.test and" not in said and "Hosts:" not in said


def test_the_leads_named_as_worth_a_look_stand_first_and_once_on_recon_complete(tmp_path):
    g = _gate(_ledger(tmp_path), _recon_complete(20, worth=8))
    parts = {c["label"]: c["value"].split("\n") for c in GA.shown(g)}
    lines = parts["Leads nobody settled"]
    assert "20 leads nobody settled" in g["next_step"] and "Hunter2" not in str(g) and "worth" not in parts
    assert [(x.split()[0], x.endswith(f"(/lead settle F-{n})")) for n, x in zip(range(20, 12, -1), lines)] == [(f"F-{n}", True) for n in range(20, 12, -1)]
    assert [x.split()[0] for x in lines[8:16]] == [f"F-{n}" for n in range(1, 9)] and lines[16] == "and 4 more on the Findings page"


def test_every_declared_ask_offers_options_that_approve_and_then_one_that_denies():
    """In each list of options the last records `denied` and all before it `approved`."""
    for name, row in TB.TABLE.items():
        for opts in filter(None, (row.options, row.answers)):
            assert [o["status"] for o in opts] == [*["approved"] * (len(opts) - 1), "denied"] and len(opts) > 1, name
            assert all(o["id"] and o["label"] and o["effect"] for o in opts), name


@pytest.mark.parametrize("ask", sorted(ASKS))
@pytest.mark.parametrize("slug", ["approve", "deny"])
def test_approve_and_deny_pick_the_option_of_their_status_on_every_two_option_ask(tmp_path, ask, slug):
    st = _ledger(tmp_path)
    ev, offered = ASKS[ask]
    g = _gate(st, ev)
    assert [(o["id"], o["status"]) for o in g["options"]] == offered
    status = "approved" if slug == "approve" else "denied"
    _run(st, slug, target=g["handler"], step=g["next_step"], note="not yet" if GA.of_status(g, status)[0].get("note") else "")
    g = _row(st, g["handler"], g["next_step"])
    assert (g["status"], g["choice"]) == (status, next(i for i, s in offered if s == status))


def test_a_new_hosts_name_is_answered_with_one_of_three_options_and_approve_picks_none(tmp_path):
    st = _ledger(tmp_path)
    g = _gate(st, GA.gate("new-host", SI, "new host api.example.com found", host="api.example.com"))
    assert [(o["id"], o["status"]) for o in g["options"]] == [("target", "approved"), ("vhost", "approved"),
                                                              ("leave", "denied")]
    with pytest.raises(CommandError, match="offers 3 options") as e:
        _run(st, "approve", target=SI, note="")
    assert "/answer" in str(e.value) and "vhost" in str(e.value)
    assert _row(st, SI, g["next_step"])["status"] == "pending"
    _run(st, "answer", target=SI, option="target", note="")
    g = _row(st, SI, g["next_step"])
    assert (g["status"], g["choice"]) == ("approved", "target")


def test_a_question_is_answered_with_text_and_a_bare_approval_is_refused_at_the_command(tmp_path):
    st = _ledger(tmp_path)
    g = _gate(st, GK.question_gate(SI, "which VPN profile reaches the lab?"))
    with pytest.raises(CommandError, match="needs your text"):
        _run(st, "approve", target=SI, note="")
    with pytest.raises(CommandError, match="needs your text"):
        _run(st, "answer", target=SI, option="answer", note=" ")
    assert _row(st, SI, g["next_step"])["status"] == "pending"
    _run(st, "answer", target=SI, option="answer", note="the second profile")
    g = _row(st, SI, g["next_step"])
    assert (g["status"], g["choice"], g["note"]) == ("approved", "answer", "the second profile")


def test_a_blocked_hand_backs_choice_offers_its_options_numbered_and_answer_takes_one_by_its_words(tmp_path):
    """Each option records the status its effect does, so `deny` is refused where two options set the row aside."""
    st = _ledger(tmp_path)
    choices = [{"label": "stop this row's work", "effect": "set aside"},
               {"label": "run the CVE stage again", "effect": "go on"},
               {"label": "close the row as covered", "effect": "set aside"}]
    g = _gate(st, GA.blocked_ask(SI, "the engagement is closed: what should this row do?", choices))
    assert [(o["id"], o["status"]) for o in g["options"]] == [("1", "denied"), ("2", "approved"), ("3", "denied")]
    with pytest.raises(CommandError, match="offers 3 options"):
        _run(st, "deny", target=SI, note="")
    _run(st, "answer", target=SI, option="close the row as covered", note="")
    g = _row(st, SI, g["next_step"])
    assert (g["status"], g["choice"]) == ("denied", "3")


def test_an_option_is_found_by_its_id_before_any_label_and_a_label_two_options_share_names_none():
    g = {"options": GA.choice_options([{"label": "2", "effect": "go on"}, {"label": "two", "effect": "set aside"},
                                       {"label": "same", "effect": "go on"}, {"label": "Same", "effect": "set aside"}])}
    by_id, by_label = GA.option(g, "2"), GA.option(g, "two")
    assert by_id is not None and by_id["label"] == "two"
    assert by_label is not None and by_label["id"] == "2"
    assert GA.option(g, "same") is None
