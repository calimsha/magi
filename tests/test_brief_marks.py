"""Where each sentence of the brief went (`engagement/briefmarks.py`), read from the settings and the standing orders the
ledger records with the sentence they came from."""
from pathlib import Path
from typing import Any

import pytest
from fixtures.engyaml import amend_engagement, new_engagement, with_provided_credential
from fixtures.frozen import frozen_cfg
from fixtures.profiles import profiles

from magi.engagement import intake as IN
from magi.engagement.briefmarks import marked
from magi.engagement.loader import load_engagement
from magi.state import EventStore

RATE, BANS, CALLS = "At most 5 requests per second.", "No destructive action and no password cracking.", "Never phone the staff."
OLD, SHOP, KNOWN = "The old portal breaks easily.", "Leave the basket of shop.acme.test alone.", "Missing headers are known."
ACME = "Acme sells shoes."
BRIEF = f"""# Acme

{ACME}

## Rules
- {RATE}
- {BANS} {CALLS}

### Hosts
{OLD} {SHOP}

## Report
{KNOWN}
"""
REFUSED = [{"step": "destructive", "sentence": BANS}, {"step": "crack", "sentence": BANS}]


class Box:
    """An engagement whose brief a run has read, `read` aside, and its ledger."""

    def __init__(self, tmp_path: Path, brief: str = BRIEF, *, read: bool = True) -> None:
        self.d = new_engagement(tmp_path / "engagements" / "client" / "box", "box", "client", scope=[{"kind": "domain", "value": "*.acme.test"}])
        (self.d / "brief.md").write_text(brief)
        if read:
            self.was_read()
        self.store = EventStore(self.d)

    def was_read(self) -> None:
        texts = IN.to_read(self.d, load_engagement(self.d))
        IN.mark(self.d, brief=IN.sha256_of(texts.brief), read=texts.stamp)

    def set(self, key: str, value: Any, *sentences: str, origin: str = "engagement") -> None:
        """Each of `sentences` brought all of a list."""
        brought = {s: value if isinstance(value, list) else [] for s in sentences}
        self.store.apply({"kind": "setting.set", "key": key, "value": value, "origin": origin,
                          "source": "intake" if sentences else "operator", **({"sentences": brought} if sentences else {})})

    def order(self, text: str, sentence: str, *rows: str) -> None:
        self.store.apply({"kind": "order.add", "text": text, "rows": list(rows), "source": "brief", "sentence": sentence}, actor="coordinator")

    def read(self) -> dict[str, Any]:
        return marked(self.d, load_engagement(self.d), self.store)

    def marks(self, text: str) -> list[tuple]:
        """(id, value, readers, rows, lapsed) of each mark of the sentence `text`."""
        [line] = [x for x in self.read()["lines"] if x["text"] == text]
        return [(m["id"], m["value"], m["readers"], m["rows"], m["lapsed"]) for m in line["marks"]]

    def alone(self) -> list[str]:
        return [x["text"] for x in self.read()["lines"] if x["alone"]]


@pytest.fixture
def box(tmp_path) -> Box:
    return Box(tmp_path)


def test_every_sentence_stands_in_the_briefs_order_with_what_it_became_and_who_that_holds_for(box):
    box.set("roe.rate_limit_rps", 5, RATE)
    box.set("roe.refused", REFUSED, BANS)
    box.set("roe.prohibited", [CALLS], CALLS)
    box.set("roe.rating", [KNOWN], KNOWN)
    box.set("roe.delivery", [KNOWN], KNOWN)
    box.order("Go slowly on the old portal.", OLD)
    box.order(SHOP, SHOP, "shop.acme.test")
    got = box.read()
    assert got["state"] == "read" and not got["due"]
    # what keeps a run to each: code, or the sessions that read its words alone; a sentence that only tells has neither
    assert {m["id"]: m["held"] for x in got["lines"] for m in x["marks"]} == {
        "roe.rate_limit_rps": "code", "roe.refused": "code", "roe.prohibited": "words", "roe.rating": None, "roe.delivery": None, "O-1": "words", "O-2": "words"}
    assert [(x["level"], x["text"]) for x in got["lines"]] == [
        (1, "Acme"), (0, ACME), (2, "Rules"), (0, RATE), (0, BANS), (0, CALLS), (3, "Hosts"), (0, OLD), (0, SHOP), (2, "Report"), (0, KNOWN)]
    assert box.marks(RATE) == [("roe.rate_limit_rps", 5, "every", [], None)]
    assert box.marks(BANS) == [("roe.refused", [{"step": "destructive"}, {"step": "crack"}], "every", [], None)]
    assert box.marks(CALLS) == [("roe.prohibited", None, "every", [], None)]            # it holds the sentence itself
    assert box.marks(KNOWN) == [("roe.rating", None, "judges", [], None), ("roe.delivery", None, "documents", [], None)]
    assert box.marks(OLD) == [("O-1", "Go slowly on the old portal.", "every", [], None)]
    assert box.marks(SHOP) == [("O-2", None, "rows", ["shop.acme.test"], None)]
    assert box.alone() == [ACME]


def test_what_the_operator_changed_or_took_back_is_said_and_only_what_nothing_holds_is_the_planners_alone(box):
    box.set("roe.rate_limit_rps", 5, RATE)
    box.set("roe.refused", REFUSED, BANS)
    box.set("roe.prohibited", [CALLS], CALLS)
    box.store.apply({"kind": "setting.set", "key": "roe.prohibited", "value": [CALLS, KNOWN], "sentences": {KNOWN: [KNOWN]}})
    box.order("Go slowly on the old portal.", OLD)
    before = box.alone()
    box.set("roe.rate_limit_rps", 3)
    box.set("roe.refused", REFUSED[:1])
    box.set("roe.prohibited", [CALLS, "a rule of his own"])
    assert box.marks(RATE) == [("roe.rate_limit_rps", 3, "every", [], "changed")]
    assert box.marks(BANS) == [("roe.refused", [{"step": "destructive"}], "every", [], None)]       # half of it stands
    assert box.marks(CALLS) == [("roe.prohibited", None, "every", [], None)]                         # another item changed
    assert box.marks(KNOWN) == [("roe.prohibited", None, "every", [], "back")]
    box.store.apply({"kind": "order.withdraw", "id": "O-1"}, actor="operator")
    assert box.marks(OLD) == [("O-1", "Go slowly on the old portal.", "every", [], "back")]
    box.set("roe.rate_limit_rps", None, origin="harness")
    assert box.marks(RATE) == [("roe.rate_limit_rps", None, "every", [], "back")]
    assert before == [ACME, SHOP] and box.alone() == [ACME, RATE, OLD, SHOP, KNOWN]


def test_a_sentence_that_only_names_what_the_engagement_holds_shows_it_until_that_is_gone(tmp_path):
    """One that names nothing it holds, or that the brief does not hold, is not taken, nor a heading of the same words for it."""
    scope, login, goal, routes, canteen = ("In scope: mail.acme.test and shop.acme.test.", "Login: buyer / Winter-Harbour.", "Read the last order of the shop.",
                                           "GET /api/orders", "The canteen is closed.")
    box = Box(tmp_path, f"## In scope: shop.acme.test and mail.acme.test\n- {scope}\n- {login}\n- {goal}\n- {canteen}\n\n## Endpoints\n{routes}\n",
              read=False)
    reading = {"scope_in": [{"kind": "host", "value": "shop.acme.test"}, {"kind": "host", "value": "mail.acme.test"}],
               "credentials": [{"username": "buyer", "secret": "Winter-Harbour"}], "goals": [{"text": "Read the last order."}],
               "held": [scope, login, goal, routes, canteen, "In scope: ftp.acme.test."]}
    IN.apply_intake(box.d, IN.BriefIntake.model_validate(reading), *profiles("client"), cfg=frozen_cfg(), store=box.store)
    box.store.apply({"kind": "goal.set", "goal_kind": "result", "text": "Read the last order."}, actor="planner")
    box.was_read()
    login = login.replace("Winter-Harbour", IN.REDACTED.format(ref="evidence/provided/buyer.password"))
    assert {text: [m[0] for m in box.marks(text)] for text in (scope, login, goal, routes, canteen)} == {
        scope: ["shop.acme.test", "mail.acme.test"], login: ["buyer"], goal: ["Read the last order."], routes: [""], canteen: []}
    assert box.alone() == [canteen] and [x["text"] for x in box.read()["lines"] if x["names"]] == [scope, login, goal, routes]
    amend_engagement(box.d, scope=lambda was: {"in": was["in"][:2]})
    assert [m[0] for m in box.marks(scope)] == ["shop.acme.test"] and box.alone() == [canteen]
    amend_engagement(box.d, scope=lambda was: {"in": was["in"][:1]})
    assert box.marks(scope) == [("", None, "every", [], "back")] and box.alone() == [scope, canteen]


def test_a_brief_that_was_not_read_as_it_stands_says_so_and_marks_nothing(tmp_path):
    box = Box(tmp_path, read=False)
    box.set("roe.rate_limit_rps", 5, RATE)

    def bare() -> bool:
        lines = box.read()["lines"]
        return len(lines) == 11 and not any(x["marks"] or x["alone"] for x in lines)
    assert (box.read()["state"], box.read()["due"]) == ("never", True) and bare()
    box.was_read()
    assert box.read()["state"] == "read" and box.marks(RATE)
    (box.d / "brief.md").write_text(BRIEF.replace("sells", "sold"))
    assert (box.read()["state"], box.read()["due"]) == ("changed", True) and bare()


def test_what_magi_new_writes_into_a_brief_is_no_sentence_of_it(tmp_path):
    box = Box(tmp_path, "")
    fresh = new_engagement(tmp_path / "engagements" / "client" / "fresh", "fresh", "client")
    scaffold = (fresh / "brief.md").read_text()
    (box.d / "brief.md").write_text(scaffold)
    assert not [x for x in box.read()["lines"] if not x["level"]]
    (box.d / "brief.md").write_text(scaffold.replace("## Goals\n", f"{ACME}\n## Goals\n"))
    box.was_read()
    assert box.alone() == [ACME]


def test_a_provided_secret_stands_as_its_reference_and_its_sentence_is_still_found(tmp_path):
    said = "Never change the password Winter-Harbour of jdoe."
    box = Box(tmp_path, f"{said}\n")
    with_provided_credential(box.d)
    creds = load_engagement(box.d).roe.provided_credentials
    path = box.d / str(creds[0].secret_file)
    path.parent.mkdir(exist_ok=True)
    path.write_text("Winter-Harbour")
    masked = said.replace("Winter-Harbour", IN.REDACTED.format(ref=creds[0].ref))
    box.set("roe.prohibited", [masked], masked)
    assert "Winter-Harbour" not in str(box.read()) and box.marks(masked) and not box.alone()
