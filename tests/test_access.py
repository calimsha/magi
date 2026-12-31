"""Recorded access answers survive identity changes and are shared by every ledger reader; the refused ones are
counted against the lockout policy of their realm."""
from datetime import UTC, datetime
from typing import Any, cast

import pytest
from fixtures.content import real_skills
from fixtures.ledger_seed import clock, mk, ret, seed, spawn  # noqa: F401 (fixture)
from fixtures.projections import holds

from magi.coordinator.inbox import SessionInbox
from magi.mcp import lockoutguard
from magi.state import EventStore, Refused
from magi.state import access as AC
from magi.state import gate_ask as GA
from magi.state import inbox as IB
from magi.state.intel import record_lines
from magi.state.views import viewed

REF = "loot/svc.txt"
HOST, OTHER = "10.0.0.5", "10.0.0.6"
NOW = datetime(2026, 11, 1, 12, 30, tzinfo=UTC)


def _world(tmp_path):
    s = mk(tmp_path)
    for value, kind in ((HOST, "host"), (OTHER, "host"), ("10.0.0.0/24", "cidr")):
        s.apply({"kind": "scope.add", "section": "in", "entry_kind": kind, "value": value, "source": "operator"})
    return seed(s, HOST, OTHER, "10.0.0.0/24")


def _use(s, target, worker="w1"):
    s.apply({"kind": "cred.use", "cred": REF, "scope_item": HOST, "worker": worker, "target": target})


def test_tries_keep_the_identity_at_the_record_and_survive_replay_and_read_only_open(tmp_path):
    s = _world(tmp_path)
    s.apply({"kind": "cred.set", "cred": REF, "type": "password", "username": "MERIDIAN\\svc", "found_on": HOST,
             "valid_on": [HOST], "services": {HOST: ["ssh"]}})
    first = s.projected(AC.ACCESS).rows()[0]
    assert (first["account"], first["realm"], first["service"], first["answer"]) == ("svc", "meridian", "ssh", "opened")
    _use(s, HOST)
    _use(s, HOST, "w2")
    row = s.projected(AC.ACCESS).rows()[0]
    assert row["answer"] == "unseen" and row["count"] == 2 and row["service"] == ""
    assert row["first_seq"] > first["first_seq"] and row["last_seq"] > row["first_seq"]
    assert row["first_ts"] and row["last_ts"]
    s.apply({"kind": "cred.set", "cred": REF, "username": "MERIDIAN\\renamed"})
    _use(s, OTHER, "w3")
    rows = s.projected(AC.ACCESS).rows()
    assert {(p["account"], p["host"], p["service"], p["count"]) for p in rows} == {
        ("svc", HOST, "ssh", 1), ("svc", HOST, "", 2), ("renamed", OTHER, "", 1)}
    holds(s)
    assert s.verify()
    s.rebuild()
    assert s.projected(AC.ACCESS).rows() == rows
    directory = s.dir
    s.close()
    with EventStore(directory, readonly=True) as reopened:
        assert reopened.projected(AC.ACCESS).rows() == rows
        assert reopened.verify()


def test_aliases_remove_a_tried_host_but_not_its_other_service_from_untried(tmp_path):
    s = _world(tmp_path)
    s.apply({"kind": "map.upsert_host", "host": OTHER, "hostnames": ["fs02.meridian.lab"]})
    s.apply({"kind": "cred.set", "cred": REF, "type": "password", "found_on": HOST,
             "username": "MERIDIAN\\svc", "valid_on": [HOST],
             "services": {"fs02.meridian.lab": ["ssh"]}})
    _use(s, "fs02.meridian.lab")
    with s.borrowed() as (st, mp):
        c = st["cred_approvals"][0]
        assert len(AC.pairs(st, mp, OTHER)) == 1
        assert AC.not_tried(st, mp, c, [HOST, OTHER]) == []
        assert AC.not_tried(st, mp, c, [OTHER], "ssh") == [OTHER]
    s.apply({"kind": "cred.set", "cred": REF, "valid_on": [OTHER], "services": {OTHER: ["ssh"]}})
    with s.borrowed() as (st, mp):
        c = st["cred_approvals"][0]
        assert AC.not_tried(st, mp, c, ["fs02.meridian.lab"], "ssh") == []
        assert AC.not_tried(st, mp, c, [OTHER], "winrm") == [OTHER]
    holds(s)


def test_a_realm_rename_does_not_transfer_a_historical_confirmation(tmp_path):
    s = _world(tmp_path)
    s.apply({"kind": "cred.set", "cred": REF, "type": "password", "found_on": HOST,
             "username": "OLD\\svc", "valid_on": [HOST]})
    _use(s, HOST)
    s.apply({"kind": "cred.set", "cred": REF, "username": "NEW\\svc"})
    _use(s, HOST, "w2")
    with s.borrowed() as (st, mp):
        held = AC.associations(st, mp, {HOST: HOST}, {"svc": "NEW\\svc"})[HOST]
        assert set(held) == {"old\\svc"}
        assert held["old\\svc"][2] == ["opened"]              # what it gave stays, though no later use says it
    holds(s)


def test_an_unread_destination_and_a_range_do_not_invent_a_try_on_each_host(tmp_path):
    s = _world(tmp_path)
    s.apply({"kind": "cred.set", "cred": REF, "type": "password", "found_on": HOST, "username": "root"})
    for target in (None, "a destination the command does not spell", "10.0.0.0/24"):
        _use(s, target)
    with s.borrowed() as (st, mp):
        assert AC.pairs(st, mp, HOST) == []
        assert AC.not_tried(st, mp, st["cred_approvals"][0], [HOST, OTHER]) == [HOST, OTHER]
        assert {p["host"] for p in AC.pairs(st, mp)} == {"", "10.0.0.0/24"}
        assert AC.pairs(st, mp, "10.0.0.0/24")[0]["answer"] == "unseen"
    holds(s)


def test_the_access_lens_says_what_was_lost_what_has_no_time_and_where_an_account_was_not_tried(tmp_path, clock):  # noqa: F811 (fixture)
    s = _world(tmp_path)
    clock("12:00")
    s.apply({"kind": "login.seen", "job": "j1", "realm": "corp.lab", "service": "smb", "answers": {"admin": {HOST: ["svc"]}}})
    clock("12:01")
    s.apply({"kind": "login.seen", "job": "j2", "realm": "corp.lab", "service": "smb", "answers": {"refused": {HOST: ["svc", "bob"]}}})
    s.apply({"kind": "login.seen", "basis": "database", "realm": OTHER, "service": "ssh", "answers": {"opened": {OTHER: ["root"]}}})
    text = viewed(s, "access").splitlines()
    assert text[text.index("  corp.lab\\svc"):][1:3] == [
        f"    refused: {HOST} smb, was admin (2026-11-01 12:01)", f"    not tried: {OTHER}"]
    assert text[text.index("  root"):][1:3] == [f"    opened: {OTHER} ssh (no time)", f"    not tried: {HOST}"]
    assert text[text.index("  corp.lab\\bob"):][1:] == [f"    refused: {HOST} smb (2026-11-01 12:01)"]


def test_a_subject_key_withholds_a_name_that_reads_as_a_secret_only_in_its_own_case():
    name = "xK9mQ2vL8pR4tY7wN3bZ6cF1"
    assert name.lower() not in AC.subject_key(f"corp\\{name}")
    assert AC.subject_key("CORP\\Svc") == "corp\\svc"


def test_login_answers_keep_each_refusal_time_and_survive_rebuild(tmp_path, clock):  # noqa: F811 (fixture)
    s = _world(tmp_path)
    for n, answer in enumerate(("refused", "admin", "refused")):
        clock(f"12:0{n}")
        s.apply({"kind": "login.seen", "job": "job1", "part": n, "realm": "MERIDIAN", "service": "smb",
                 "answers": {answer: {HOST: ["svc"]}}})
    rows = s.projected(AC.ACCESS).rows()
    assert len(rows) == 1
    assert (rows[0]["answer"], rows[0]["count"], rows[0]["confirmed"]) == ("refused", 3, 2)
    with s.borrowed() as (st, mp):
        failures = AC.refusals(mp, "meridian")
        assert [f["seq"] for f in failures] == [e["seq"] for e in s.log.events(kinds=("login.seen",))
                                               if "refused" in e["answers"]]
        assert all(f["ts"] and f["n"] == 1 for f in failures)
        assert [f["ts"] for f in failures] == ["2026-11-01T12:00:00Z", "2026-11-01T12:02:00Z"]
        assert AC.refusals(mp, "meridian", "2026-11-01T12:01:00Z") == failures[1:]
        assert len(AC.administrative(st, mp, HOST)) == 1
        assert st["cred_approvals"] == []
    with pytest.raises(Refused, match="recorded already"):
        s.apply({"kind": "login.seen", "job": "job1", "part": 0, "realm": "meridian", "service": "smb",
                 "answers": {"refused": {HOST: ["svc"]}}})
    holds(s)
    s.rebuild()
    assert s.projected(AC.ACCESS).rows() == rows
    assert s.projected(AC.ACCESS).refusals("meridian") == failures
    directory = s.dir
    s.close()
    with EventStore(directory, readonly=True) as s:
        assert s.projected(AC.ACCESS).rows() == rows
        assert s.projected(AC.ACCESS).refusals("meridian") == failures
        assert s.projected(AC.ACCESS).seen("job1", 2) and s.verify()


def test_database_rights_are_not_attempts_and_never_replace_a_newer_printed_answer(tmp_path):
    s = _world(tmp_path)
    relation = {"kind": "login.seen", "basis": "database", "realm": HOST, "service": "ssh",
                "answers": {"opened": {HOST: ["root"]}}}
    s.apply(relation)
    historical = s.projected(AC.ACCESS).rows()[0]
    assert historical["count"] == 0 and historical["first_ts"] == historical["last_ts"] == ""
    s.apply({"kind": "login.seen", "realm": HOST, "service": "ssh", "answers": {"refused": {HOST: ["root"]}}})
    refused = s.projected(AC.ACCESS).rows()[0]
    with pytest.raises(Refused, match="recorded already"):
        s.apply(relation)
    s.apply({**relation, "answers": {"admin": {HOST: ["root"]}}})
    latest = s.projected(AC.ACCESS).rows()[0]
    assert (latest["answer"], latest["count"], latest["last_seq"], latest["last_ts"]) == (
        "refused", 1, refused["last_seq"], refused["last_ts"])
    assert latest["first_seq"] == latest["last_seq"] and latest["confirmed"] == 2
    holds(s)
    s.rebuild()
    assert s.projected(AC.ACCESS).rows()[0] == latest and s.verify()


def test_login_intel_reaches_realm_members_and_local_host_rows_only(tmp_path):
    s = _world(tmp_path)
    s.apply({"kind": "map.upsert_host", "host": HOST, "facts": ["domain=meridian.lab"]})
    s.apply({"kind": "map.upsert_host", "host": OTHER, "facts": ["domain=elsewhere.lab"]})
    s.apply({"kind": "directory.upsert", "domain": "meridian.lab", "netbios": "MERIDIAN", "hosts": [HOST]})
    for realm in ("meridian", HOST, "elsewhere"):
        s.apply({"kind": "login.seen", "realm": realm, "service": "smb",
                 "answers": {"refused": {HOST: ["svc", "bob"]}}})
    with s.pinned():
        read = IB.addressed(s.state, s, HOST, IB.Session(None, None, 0), ())
        events = {e["seq"]: e for e in s.log.events(kinds=("login.seen",))}
        assert [events[it.seq]["realm"] for it in read.items] == ["meridian", HOST]
        assert read.upto == read.items[-1].seq < max(events)
        assert len(record_lines(s.state, events[read.items[0].seq], None)) == 1
        assert "2 accounts" in record_lines(s.state, events[read.items[0].seq], None)[0]
    holds(s)


def test_realm_login_intel_is_delivered_but_does_not_resume_a_parked_stage(tmp_path):
    s = _world(tmp_path)
    spawn(s, HOST, worker_id="worker:waiting", stage="unwritten")
    ret(s, HOST, ending="parked")
    s.apply({"kind": "login.seen", "realm": HOST, "service": "ssh", "answers": {"opened": {HOST: ["ann"]}}})
    with s.pinned():
        read = IB.addressed(s.state, s, HOST, IB.session(s.state, HOST, "worker:waiting"), ())
        assert read.items and not IB.due(s.state, s, HOST, ())


def test_the_brief_names_the_historical_account_beside_a_changed_credential_username(tmp_path):
    s = _world(tmp_path)
    s.apply({"kind": "cred.set", "cred": REF, "type": "password", "username": "OLD\\svc", "found_on": HOST,
             "valid_on": [HOST]})
    s.apply({"kind": "cred.set", "cred": REF, "username": "NEW\\svc"})
    brief = viewed(s, "spawn-brief", HOST)
    assert "user=NEW\\svc" in brief and "old\\svc: service not recorded opened" in brief


def test_what_a_login_gave_stays_with_its_host_after_a_use_nobody_read_and_on_a_range(tmp_path):
    s = _world(tmp_path)
    s.apply({"kind": "cred.set", "cred": REF, "type": "password", "username": "root", "found_on": HOST,
             "valid_on": [HOST, "10.0.0.0/24"]})
    _use(s, HOST)
    held = [x for x in viewed(s, "planner-chain").splitlines() if "root" in x and "opened (credential" in x]
    assert [x.strip().split(":")[0] for x in held] == [HOST, "10.0.0.0"]
    holds(s)


# ---------------------------------------------------------------- the refused logins against a lockout policy

def _policy(s, value, host=HOST):
    s.apply({"kind": "map.upsert_host", "host": host, "facts": [f"password-policy={value}|nxc"]})


def _domain(tmp_path):
    """HOST serves meridian.lab's directory and tells its policy, 5 refused logins in 30 minutes; OTHER is a
    member."""
    s = _world(tmp_path)
    s.apply({"kind": "directory.upsert", "domain": "meridian.lab", "netbios": "MERIDIAN", "hosts": [HOST]})
    s.apply({"kind": "map.upsert_host", "host": OTHER, "facts": ["domain=meridian.lab"]})
    _policy(s, "lockout-threshold 5, lockout-window 30 minutes")
    return s


def test_the_credential_of_an_account_typed_without_a_realm_is_told_on_a_member_once_a_login_shows_its_domain(tmp_path):
    """A web application's account and a host's own, though a domain is typed beside it, are held in no domain, by the
    projection and by the plain map alike."""
    s = _domain(tmp_path)
    own, web = "loot/root.txt", "loot/shop.txt"
    s.apply({"kind": "cred.set", "cred": REF, "type": "password", "found_on": HOST, "username": "svc", "valid_on": [HOST]})
    s.apply({"kind": "cred.set", "cred": own, "type": "password", "found_on": HOST, "valid_on": [HOST],
             "identity": {"name": "root", "realm": "MERIDIAN", "kind": "local"}, "services": {HOST: ["ssh"]}})
    s.apply({"kind": "cred.set", "cred": web, "type": "password", "found_on": HOST, "username": "shop@example.test",
             "valid_on": [HOST], "services": {HOST: ["http"]}})

    def told() -> tuple[list[str], list[str]]:
        with s.borrowed() as (st, mp):
            assert AC.held_in(st, {}, "meridian.lab") == []
            return [c["cred"] for c in AC.credentials(st, mp, OTHER)], [p["account"] for p in AC.held_in(st, mp, "meridian.lab")]
    assert told() == ([], [])
    s.apply({"kind": "login.seen", "realm": "MERIDIAN", "service": "smb", "cred": REF, "answers": {"opened": {HOST: ["svc"]}}})
    s.apply({"kind": "login.seen", "realm": "meridian.lab", "service": "ldap", "answers": {"opened": {HOST: ["ann"]}}})
    assert told() == ([REF], ["svc", "ann"])
    holds(s)


def _refuse(s, *accounts, realm="meridian", service="smb", host=HOST):
    s.apply({"kind": "login.seen", "realm": realm, "service": service, "answers": {"refused": {host: [*accounts]}}})


def _locks(s, si=OTHER):
    with s.borrowed() as (st, mp):
        return {x.realm: x for x in AC.lockouts(st, mp, si, NOW)}


def test_refused_logins_count_by_account_over_a_realms_names_services_and_hosts_while_no_window_passes_between_two(
        tmp_path, clock):  # noqa: F811 (fixture)
    s = _domain(tmp_path)
    clock("11:29")
    _refuse(s, "svc")                                                       # a window and more before the next
    clock("12:00")
    _refuse(s, "svc", "ann")
    clock("12:10")
    _refuse(s, "SVC", realm="MERIDIAN.LAB", service="ldap", host=OTHER)
    clock("12:20")
    _refuse(s, "svc", "bob")                                                # a spray counts for each account by itself
    lock = _locks(s)["meridian.lab"]
    assert (lock.names, lock.threshold, lock.window) == ({"meridian.lab", "meridian"}, 5, 30)
    assert lock.refused == (("svc", 3, "2026-11-01T12:20:00Z"), ("ann", 1, "2026-11-01T12:00:00Z"),
                            ("bob", 1, "2026-11-01T12:20:00Z"))
    assert lock.near == ()                                                  # 3 of 5: one more does not lock it
    clock("12:25")
    _refuse(s, "svc")
    assert _locks(s)["meridian.lab"].near == (("svc", 4, "2026-11-01T12:25:00Z"),)


def test_a_hosts_own_account_and_its_domains_account_of_the_same_name_are_counted_apart(tmp_path, clock):  # noqa: F811
    s = _domain(tmp_path)
    s.apply({"kind": "map.upsert_host", "host": HOST, "hostnames": ["meridian.lab"]})       # a controller has its domain's name
    clock("12:20")
    _refuse(s, "svc", realm=HOST, service="ssh")
    _refuse(s, "svc")
    _refuse(s, "svc", realm="meridian.lab")
    locks = _locks(s, HOST)
    assert [*locks] == [HOST, "meridian.lab"] and locks[HOST].names.isdisjoint(locks["meridian.lab"].names)
    assert {realm: [r.n for r in x.refused] for realm, x in locks.items()} == {HOST: [1], "meridian.lab": [2]}


@pytest.mark.parametrize("value, threshold, window", [
    (("min-length 5, history none, max-age 37 days 6 hours 21 minutes, complexity off, lockout-threshold none, "
      "lockout-duration 30 minutes, lockout-window 30 minutes"), 0, 0),
    ("lockout-threshold 0, lockout-window 30 minutes", 0, 0), ("lockout-threshold off", 0, 0),
    ("lockout-threshold 10, lockout-window 1 day 2 hours 3 minutes", 10, 1563),
    ("not told", None, 0), ("lockout-threshold 5", None, 0), ("lockout-threshold five, lockout-window 30 minutes", None, 0),
    ("lockout-threshold 5, lockout-window 30", None, 0), ("lockout-threshold 5, lockout-window none", None, 0)])
def test_a_policy_is_read_as_nxc_prints_it_and_no_other_text_is_one(tmp_path, clock, value, threshold, window):  # noqa: F811
    s = _world(tmp_path)
    _policy(s, value)
    clock("12:29")
    _refuse(s, "svc", realm=HOST)
    lock = _locks(s, HOST)[HOST]
    assert (lock.threshold, lock.window, len(lock.refused), lock.near) == (threshold, window, int(window > 0), ())


def test_a_later_answer_without_a_policy_hides_none_and_a_newer_policy_replaces_it(tmp_path, clock):  # noqa: F811 (fixture)
    s = _domain(tmp_path)
    clock("12:05")
    _policy(s, "not answered")
    assert _locks(s)["meridian.lab"].threshold == 5
    clock("12:25")
    _policy(s, "lockout-threshold 1, lockout-window 10 minutes")
    _refuse(s, "svc")
    assert _locks(s)["meridian.lab"].near == (("svc", 1, "2026-11-01T12:25:00Z"),)


def test_the_brief_the_lens_the_intel_and_a_noise_gate_show_the_refused_logins_of_a_known_policy(tmp_path, clock):  # noqa: F811
    s = _domain(tmp_path)
    for at in ("12:10", "12:15", "12:20", "12:25"):
        clock(at)
        _refuse(s, "svc")
    line = "meridian.lab\\svc: 4 refused logins seen, each within 30 minutes of the one before"
    brief, lens = viewed(s, "spawn-brief", OTHER, now=NOW), viewed(s, "planner-chain", now=NOW)
    intel = SessionInbox(s, s.apply, lambda _: None, real_skills(), lambda: NOW).brief(OTHER, "worker:w9").text
    assert all(line in text and AC.SEEN_NOTE in text for text in (brief, lens, intel))
    assert f"lockout policy not known: {OTHER}" in brief and "not known" not in lens
    assert "account lockout" not in viewed(s, "spawn-brief", OTHER)         # a view reads no clock: no time, no count
    asked = GA.shown(GA.gate("noise", OTHER, "a spray", **cast(dict[str, Any], lockoutguard.seen(s, OTHER))))
    assert [x["label"] for x in asked] == ["Account lockout"]
    assert all(x in asked[0]["value"] for x in ("meridian.lab: 0 ", "30 minutes"))
