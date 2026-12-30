"""A section is declared once (`db.SECTIONS`): what a fold leaves in the snapshot is held to that declaration at the
write and at a rebuild (`docs/security.md` R1, the result checked before it is written). The tables store the columns
they know and `verify` replays the same fold, so nothing else sees what a fold gets wrong."""
import pytest
from fixtures.changes import observed
from fixtures.ledger_seed import finding_event, mk, refused, seed

from magi.state import Refused
from magi.state.fold import FOLD

pytestmark = pytest.mark.security

CHECKPOINT = {"kind": "checkpoint"}
ROW = {"kind": "coverage.set", "scope_item": "h1", "note": "seen"}
HOST = {"kind": "map.upsert_host", "host": "h1", "ports": ["22/tcp:ssh"], "source": "s"}
FINISH = {"kind": "finish", "note": "done"}
MEMORY = {"kind": "target.memory", "scope_item": "h1", "errors": 1}
DRAFT = {"kind": "draft.version", "draft": "findings/a.md", "scope_item": "h1", "draft_sha": "a" * 64}
FINDING = finding_event("h1", "rce", "unsafe-eval")
CRED = {"kind": "cred.set", "cred": "loot/pw", "type": "password", "found_on": "h1", "username": "ACME\\bob"}


def _control(st, mp):
    return st["control"]


def _row(st, mp):
    return st["coverage"][0]


def _port(st, mp):
    return mp["hosts"][0]["ports"][0]


def _of(section):
    return lambda st, mp: st[section][0]


def _put(where, key, value):
    return lambda st, mp: where(st, mp).__setitem__(key, value)


EXTRA, ABSENT = "Extra inputs are not permitted", "Field required"
# each what a fold leaves: the event it folds, what it gets wrong and where the refusal says it is
FAULTS = {
    "a key of a scalar section": (CHECKPOINT, _put(_control, "extra", 1), f"state control.extra: {EXTRA}"),
    "a key of a row": (ROW, _put(_row, "extra", 1), f"state coverage.extra: {EXTRA}"),
    "a key of a child row": (HOST, _put(_port, "extra", 1), f"map hosts.ports.extra: {EXTRA}"),
    "a key of a stored value": (CRED, lambda st, mp: st["cred_approvals"][0]["identity"].update(extra=1),
                                f"state cred_approvals.identity.extra: {EXTRA}"),
    "a key of a row stored whole": (MEMORY, _put(_of("target_memory"), "extra", 1), f"state target_memory.extra: {EXTRA}"),
    "a section": (CHECKPOINT, lambda st, mp: st.update(extra=[]), f"state extra: {EXTRA}"),
    "a scalar's type": (CHECKPOINT, _put(_control, "spawns_used", "hunter2"),
                        "state control.spawns_used: Input should be a valid integer"),
    "a flag for a number": (CHECKPOINT, _put(_control, "spawns_used", True),
                            "state control.spawns_used: Input should be a valid integer"),
    "a row's type": (ROW, _put(_row, "consolidated", {}), "state coverage.consolidated: Input should be a valid list"),
    "an item's type": (ROW, _put(_row, "consolidated", [1]), "state coverage.consolidated: Input should be a valid string"),
    "a null where unset is absent": (ROW, _put(_row, "note_ts", None),
                                     "state coverage.note_ts: Input should be a valid string"),
    "a false mark": (ROW, _put(_row, "prioritised", False),
                     "state coverage.prioritised: Value error, a mark is true, or absent"),
    "a child row's type": (HOST, _put(_port, "port", "22"), "map hosts.ports.port: Input should be a valid integer"),
    "a missing key": (ROW, lambda st, mp: st["coverage"][0].pop("note"), f"state coverage.note: {ABSENT}"),
    "a missing list": (HOST, lambda st, mp: mp["hosts"][0].pop("facts"), f"map hosts.facts: {ABSENT}"),
    "a second row": (FINISH, lambda st, mp: st["finish"].append(dict(st["finish"][0])),
                     "state finish: List should have at most 1 item after validation, not 2"),
    "a closed set": (ROW, _put(_row, "review", "maybe"),
                     "state coverage.review: Input should be 'none', 'owed', 'in_review' or 'done'"),
    "a closed set of a row stored whole": (DRAFT, _put(_of("drafts"), "verdict", "pending"),
                                           "state drafts.verdict: Input should be 'accept', 'revise', 'reject' or 'detach'"),
    "a knob's bound": (CHECKPOINT, _put(_control, "max_concurrent_handlers", 0),
                       "state control.max_concurrent_handlers: Input should be greater than or equal to 1"),
    "a position before the log": (ROW, _put(_row, "done_after", -1),
                                  "state coverage.done_after: Input should be greater than or equal to 0"),
    "an id's form": (ROW, _put(_row, "facets", [{"id": "one", "name": "n"}]),
                     r"state coverage.facets.id: String should match pattern '^(?:FT-[0-9]+|F-[0-9]+)$'"),
    "an empty list kept": (ROW, _put(_row, "refusals", []),
                           "state coverage.refusals: List should have at least 1 item after validation, not 0"),
    "a pair of one": (FINDING, _put(_of("findings"), "facets", [["h1"]]),
                      "state findings.facets: List should have at least 3 items after validation, not 1"),
}


@pytest.fixture(params=FAULTS)
def fault(request, monkeypatch):
    """(an event, what sets its fold wrong, the refusal): the fold is right until the setter is called."""
    event, hurt, why = FAULTS[request.param]
    fold = FOLD[event["kind"]]

    def wrong(st, mp, ev, ts):
        delta = fold(st, mp, ev, ts)
        hurt(st, mp)
        return delta
    return event, lambda: monkeypatch.setitem(FOLD, event["kind"], wrong), why


def test_what_a_fold_leaves_beyond_its_sections_declaration_is_refused_at_the_write_and_nothing_is_written(tmp_path, fault):
    event, break_fold, why = fault
    s = seed(mk(tmp_path), "h1")
    before = observed(s), s.log.events()
    break_fold()
    with pytest.raises(Refused) as e:
        s.apply(event, actor="operator" if event is FINISH else None)
    assert str(e.value) == why
    assert (observed(s), s.log.events()) == before and s.verify()


def test_a_rebuild_refuses_what_a_fold_leaves_beyond_its_sections_declaration_and_keeps_the_tables(tmp_path, fault):
    event, break_fold, why = fault
    s = seed(mk(tmp_path), "h1")
    s.apply(event, actor="operator" if event is FINISH else None)
    before = observed(s)
    break_fold()
    with pytest.raises(Refused) as e:
        s.rebuild()
    assert str(e.value) == why and observed(s) == before


def test_a_value_its_event_takes_and_its_column_does_not_is_refused_in_the_write(tmp_path):
    """What the event models let by and the section it lands in does not: a testing window that is no span, the next
    stage of a row of no name, and a verdict on a draft's version that judges nothing."""
    s = seed(mk(tmp_path), "h1", "")
    refused(s, {"kind": "setting.set", "key": "roe.window", "value": "night", "origin": "engagement"},
            match="state engagement.roe.window: ")
    s.apply({"kind": "handler.spawn", "scope_item": "", "objective": "map it", "stop_condition": "mapped"})
    refused(s, {"kind": "handler.return", "scope_item": "", "status": "idle", "summary": "mapped", "next_objective": "go on"},
            match="state stages.scope_item: ")
    s.apply(FINDING)
    draft = s.state["findings"][0]["draft"]
    s.apply(DRAFT | {"draft": draft})
    refused(s, {"kind": "finding.review", "id": "F-001", "verdict": "pending", "draft": draft,
                "draft_sha": DRAFT["draft_sha"]}, match="state drafts.verdict: ")
    assert s.verify()


DOMAIN = {"kind": "directory.upsert", "domain": "corp.test", "source": "s"}


@pytest.mark.parametrize("event", [
    {"kind": "account.lease", "cred": "loot/pw", "scope_item": ""},
    DOMAIN | {"memberships": [{"member": " ", "group": "admins"}]},
    DOMAIN | {"counts": {"users": -1}}])
def test_a_blank_name_and_a_negative_count_are_refused_by_the_event_that_brings_them(tmp_path, event):
    refused(seed(mk(tmp_path), "h1"), event, match="bad event: ")
