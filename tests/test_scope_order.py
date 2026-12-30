"""The scope order (`engagement/scope_order.py`): what `held_behind` holds back from a session's row."""
from fixtures.engyaml import amend_engagement, scoped
from fixtures.frozen import frozen_cfg
from fixtures.scope_order import LIVE, REPO, SURFACE, finish, live_after, ordered

from magi.engagement.loader import validate_engagement
from magi.engagement.scope_order import held_behind
from magi.state import EventStore
from magi.state import rows as RW


def _held(d, si: str) -> list[str]:
    eng, *_ = validate_engagement(d, frozen_cfg())
    return [e.value for e in held_behind(eng, EventStore(d).state, si)]


def test_a_repository_row_and_its_audit_surfaces_are_held_back_from_the_live_target_ordered_after_them(tmp_path):
    d = ordered(tmp_path)
    assert _held(d, REPO) == _held(d, SURFACE) == [LIVE]
    assert _held(d, LIVE) == []                                             # a live row holds nothing back


def test_a_target_naming_no_code_or_no_order_is_held_back_from_no_repository(tmp_path):
    assert _held(ordered(tmp_path / "a", live_after(code=False)), SURFACE) == []
    assert _held(ordered(tmp_path / "b", live_after(after=False)), SURFACE) == []


def test_the_order_lifts_once_the_repository_is_finished(tmp_path):
    d = ordered(tmp_path)
    with EventStore(d) as st:
        finish(st)
    assert _held(d, SURFACE) == []


def test_a_container_row_is_held_back_from_every_target_ordered_after_another(tmp_path):
    """A range, a wildcard and the row of the named hosts may each hold such a target."""
    d = amend_engagement(scoped(tmp_path, [("host", "a.acme.test")], type_="client"), admission="inventory", scope={"in": [
        {"kind": "host", "value": "a.acme.test"}, {"kind": "host", "value": "b.acme.test", "after": ["a.acme.test"]},
        {"kind": "domain", "value": "*.acme.test"}, {"kind": "cidr", "value": "10.0.0.0/24"}]})
    EventStore(d).apply({"kind": "coverage.seed", "items": [RW.HOSTS, "*.acme.test", "10.0.0.0/24"]})
    assert [_held(d, si) for si in (RW.HOSTS, "*.acme.test", "10.0.0.0/24")] == [["b.acme.test"]] * 3


def test_every_held_target_whose_code_is_the_repository_is_held_back(tmp_path):
    other = "https://admin.acme-corp.com/"
    d = ordered(tmp_path, live_after(), live_after(other))
    assert _held(d, SURFACE) == [LIVE, other]
