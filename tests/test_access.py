"""What the run holds, where and how strongly, and which uses no outcome answers (`state/access.py`), for every ledger
reader; the refused logins are counted against the lockout policy of their realm."""
import json
import random
from datetime import UTC, datetime
from typing import Any, cast

import pytest
from fixtures.content import real_skills
from fixtures.ledger_seed import (  # noqa: F401 (fixture)
    as_worker,
    came_of,
    clock,
    finding_event,
    helper_session,
    mk,
    ret,
    seed,
    spawn,
    stamp_of,
)
from fixtures.projections import holds
from fixtures.rights_model import Told, footholds, rights

from magi.clock import utc_stamp
from magi.coordinator.inbox import SessionInbox
from magi.ingest import FORMATS, ingest
from magi.mcp import noiseguard
from magi.state import EventStore, Refused
from magi.state import access as AC
from magi.state import footholds as FH
from magi.state import gate_ask as GA
from magi.state import inbox as IB
from magi.state import models as M
from magi.state.intel import record_lines
from magi.state.views import viewed

REF = "loot/svc.txt"
HOST, OTHER = "10.0.0.5", "10.0.0.6"
HELD = "10.0.0.7"               # a second address of HOST, once a record says so
TENANT = "shop.example"         # a host by its name alone, as a cloud tenant is
NOW = datetime(2026, 11, 1, 12, 30, tzinfo=UTC)


def _world(tmp_path):
    s = mk(tmp_path)
    for value, kind in ((HOST, "host"), (OTHER, "host"), ("10.0.0.0/24", "cidr")):
        s.apply({"kind": "scope.add", "section": "in", "entry_kind": kind, "value": value, "source": "operator"})
    return seed(s, HOST, OTHER, "10.0.0.0/24")


def _use(s, target, worker="w1"):
    _use_of(s, REF, target, worker)


def _use_of(s, cred, target, worker="w1"):
    s.apply({"kind": "cred.use", "cred": cred, "scope_item": HOST, "worker": worker, "target": target})


def test_a_realm_rename_does_not_transfer_what_a_login_showed(tmp_path):
    s = _world(tmp_path)
    s.apply({"kind": "cred.set", "cred": REF, "type": "password", "found_on": HOST, "username": "OLD\\svc"})
    s.apply(came_of(REF, HOST))
    s.apply({"kind": "cred.set", "cred": REF, "username": "NEW\\svc"})
    _use(s, HOST, "w2")
    assert [(r.account, r.realm, r.strength) for r in _held(s)] == [("svc", "old", AC.LOGS_IN)]     # though no later use says it
    holds(s)


def test_the_access_lens_says_what_was_lost_what_has_no_time_and_where_an_account_was_not_tried(tmp_path, clock):  # noqa: F811 (fixture)
    s = _world(tmp_path)
    clock("12:00")
    s.apply({"kind": "login.seen", "job": "j1", "realm": "corp.lab", "service": "smb", "answers": {"admin": {HOST: ["svc"]}}})
    clock("12:01")
    s.apply({"kind": "login.seen", "job": "j2", "realm": "corp.lab", "service": "smb", "answers": {"refused": {HOST: ["svc", "bob"]}}})
    s.apply({"kind": "login.seen", "basis": "database", "realm": OTHER, "service": "ssh", "answers": {"opened": {OTHER: ["root"]}}})
    text = viewed(s, "access").splitlines()
    assert text[text.index("  corp.lab\\svc"):][1:4] == [
        f"    holds {HOST}: admin, in doubt: refused at {HOST} smb, read 2026-11-01 12:01",
        f"    refused: {HOST} smb (2026-11-01 12:01)", f"    not tried: {OTHER}"]
    assert text[text.index(f"  root on {OTHER}"):][1:3] == [f"    opened: {OTHER} ssh (no time)", "-- refused: 1 --"]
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
    assert (rows[0]["answer"], rows[0]["count"], rows[0]["best"]) == ("refused", 3, AC.ADMINISTERS)
    with s.borrowed() as (st, mp):
        failures = AC.refusals(mp, "meridian")
        assert [f["seq"] for f in failures] == [e["seq"] for e in s.log.events(kinds=("login.seen",))
                                               if "refused" in e["answers"]]
        assert all(f["ts"] and f["n"] == 1 for f in failures)
        assert [f["ts"] for f in failures] == ["2026-11-01T12:00:00Z", "2026-11-01T12:02:00Z"]
        assert AC.refusals(mp, "meridian", "2026-11-01T12:01:00Z") == failures[1:]
        assert len(AC.held(st, mp, HOST, least=AC.ADMINISTERS)) == 1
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
    assert latest["first_seq"] == latest["last_seq"] and latest["best"] == AC.ADMINISTERS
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
    s.apply({"kind": "cred.set", "cred": REF, "type": "password", "username": "OLD\\svc", "found_on": HOST})
    s.apply(came_of(REF, HOST))
    s.apply({"kind": "cred.set", "cred": REF, "username": "NEW\\svc"})
    brief = viewed(s, "spawn-brief", HOST)
    assert "user=NEW\\svc" in brief and "old\\svc: ssh opened" in brief


# ---------------------------------------------------------------- the rights, their ends and the uses

W1 = "worker:w1"
DOMAIN = {"corp": "corp.test", "corp.test": "corp.test"}
KEY, TOKEN = "loot/deploy.key", "loot/session.token"


def _run(tmp_path, *creds: tuple[str, str | None], type_="lab", mode="ctf", **fields) -> EventStore:
    """`_world` with a handler's session `w1` on HOST and the credentials `creds`, (reference, username) each."""
    s = mk(tmp_path, type_, mode)
    for value, kind in ((HOST, "host"), (OTHER, "host"), ("10.0.0.0/24", "cidr"), ("shop.example", "host")):
        s.apply({"kind": "scope.add", "section": "in", "entry_kind": kind, "value": value, "source": "operator"})
    seed(s, HOST, OTHER, "10.0.0.0/24", "shop.example")
    spawn(s, HOST, worker_id=W1)
    for ref, username in creds:
        s.apply({"kind": "cred.set", "cred": ref, "type": "password", "found_on": HOST, **({"username": username} if username else {}), **fields})
    return s


def _word(s, answer, host=HOST, *accounts, by=W1, **fields):
    return as_worker(s, {"kind": "login.seen", "basis": "word", "answers": {answer: {host: [*accounts]}}, **fields}, by)


def _read(s, answer, host=HOST, *accounts, job="", part=0, realm="corp", service="smb", **fields):
    """An answer a tool printed; with `job`, in a job of session w1."""
    ev = {"kind": "login.seen", "job": job, "part": part, "realm": realm, "service": service, "answers": {answer: {host: [*accounts]}}, **fields}
    return as_worker(s, ev, W1) if job else s.apply(ev)


def _held(s, where=None, **asked) -> list[AC.Right]:
    with s.borrowed() as (st, mp):
        return AC.held(st, mp, where, **asked)


def _owed(s, **asked) -> list[tuple[str, str]]:
    with s.borrowed() as (st, mp):
        return [(u.cred or u.account, u.host) for u in AC.unanswered(st, mp, **asked)]


def _judged(s, told: list[Told], hosts: dict[str, str], domains: dict[str, str]) -> None:
    """Every right and every foothold the store tells is the one the reference model gives, whole and by row."""
    with s.borrowed() as (st, mp):
        denied = {a["cred"] for a in st["accounts"] if a.get("status") == "denied"}
        rejected, accepted = ({f["id"] for f in st["findings"] if f.get("review") == verdict} for verdict in ("reject", "accept"))
        rejected |= {x["via"] for x in st["attack_chain"] if x.get("status") == "failed"}
        barred = denied | ({TOKEN} if REF in denied else set())
        want = rights(told, hosts=hosts, domains=domains, barred=barred, rejected=rejected)
        down = {OTHER} if any(x["state"] == "down" for x in st.get("supports") or ()) else set()
        places = footholds(told, hosts=hosts, domains=domains, barred=barred, rejected=rejected, accepted=accepted, down=down)
        for among in (None, (HOST, HELD), (OTHER,), ("b.corp.test", TENANT)):
            here = {at: x for at, x in places.items() if among is None or at[0] in {hosts.get(h, h) for h in among}}
            assert {tuple(h.at): (frozenset(a.lower() for a in h.accounts), h.claimed) for h in FH.held(st, mp, among)} == {at: x[:2] for at, x in here.items()}
            assert all(here[tuple(h.at)][2] in h.lost if here[tuple(h.at)][2] else not h.lost for h in FH.held(st, mp, among))

        def got(*asked):
            return {(r.account.lower() or r.creds[0], r.realm, r.host, r.place, r.service): (r.strength, r.claimed, r.doubt, frozenset(r.creds))
                    for r in AC.held(st, mp, *asked)}
        assert got() == want
        for si in (HOST, OTHER, HELD):
            assert got(si) == {k: v for k, v in want.items() if k[2] == hosts.get(si, si)}
        for si in (HOST, OTHER, HELD, "10.0.0.0/24"):               # and a scan's, of all rows and of some
            assert AC.held(st, mp, si) == AC.Held(st, mp).on(si) == AC.Held(st, mp, (si, HOST)).on(si)
        by_name = AC.by_name(st, mp, AC.held(st, mp))               # the ranking's question, every row at once
        for si in (HOST, OTHER, HELD, "10.0.0.0/24", "corp.test", "b.corp.test"):
            told_of = {ref for n in AC.own_names(si) for ref in by_name.get(n, ())}
            assert told_of == {ref for r in AC.held(st, mp, si) for ref in r.creds}


@pytest.mark.parametrize("seed_", range(12))
def test_the_rights_are_those_of_the_reference_model_whatever_the_order_of_records_and_of_the_names_learnt(tmp_path, seed_):
    """Records name a host by one of its addresses or its name and a domain by any of its names, and the map and the directory
    tie them at some later time; approvals, reviews and the path to a host come and go between. The second address is a row of
    its own in every other run."""
    rng = random.Random(seed_)
    s = _run(tmp_path, (REF, "CORP\\ann"), (KEY, None), ("loot/bob.txt", "bob"))
    if seed_ % 2:
        seed(s, HELD)
    s.apply({"kind": "cred.set", "cred": TOKEN, "type": "token", "found_on": HOST, "derived_from": REF})
    s.apply(finding_event(HOST, "rce", "rce"))
    (fid,) = [f["id"] for f in s.state["findings"]]
    named = {"a.corp.test": HOST, "b.corp.test": OTHER}
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "domain", "value": "corp.test", "source": "operator"})
    stamped = {REF: ("ann", "corp"), TOKEN: ("ann", "corp"), "loot/bob.txt": ("bob", ""), KEY: ("", "")}
    told, hosts, domains = list[Told](), dict[str, str](), dict[str, str]()
    for _ in range(60):
        host, finding = rng.choice((HOST, OTHER, HELD, *named, TENANT)), None
        cred = rng.choice((REF, KEY, TOKEN, "loot/bob.txt"))
        do = rng.choice(("read", "read", "word", "word", "check", "database", "approval", "review", "host", "directory", "support", "link"))
        via = rng.choice((None, "a key", "a session"))
        account, realm = rng.choice(("ann", "Ann", "bob")), rng.choice(("corp", "corp.test", host))
        service, place = rng.choice((("smb", "host"), ("ssh", "host"), ("mssql", "service"), ("443/tcp", "service")))
        ev: dict[str, Any] = {"kind": "login.seen", "basis": do, "service": service, "place": place}
        if do == "read":
            cred = rng.choice((cred, ""))
            answer = rng.choice(("admin", "runs", "opened", "refused", "locked", "unseen") if place == "host" else ("admin", "opened", "refused"))
            s.apply({**ev, "basis": "stdout", "cred": cred, "realm": realm, "answers": {answer: {host: [account]}}})
        elif do == "database":
            cred, answer = "", rng.choice(("admin", "opened"))
            try:
                s.apply({**ev, "realm": realm, "answers": {answer: {host: [account]}}})
            except Refused:                     # the ledger holds as much of it
                continue
        elif do == "check":
            (account, realm), answer = stamped[cred], rng.choice(("opened", "refused"))
            s.apply({**ev, "cred": cred, "answers": {answer: {host: []}}})
        elif do == "word":
            by_flaw = bool(via) and rng.random() < 0.25         # an account that a flaw gave: no credential, and a link tells how
            (account, realm), cred = ((account, realm), "") if by_flaw else (stamped[cred], cred)
            answer = rng.choice(("admin", "opened", *(() if by_flaw else ("refused", "unseen")), *(("runs",) if place == "host" else ())))
            finding = rng.choice((None, fid)) if s.state["findings"][0].get("review") != "reject" else None
            hop = {"kind": "chainlink", "from": "a", "to": "b", "via": via, "status": "confirmed"}
            word = {**ev, "cred": cred, "finding": finding, "answers": {answer: {host: [account] if by_flaw else []}},
                    **({"realm": realm} if by_flaw else {}), **({"link": ("a", "b", via)} if via else {})}
            s.apply_many([word, *([hop] if via else [])], actor=W1, stamp=stamp_of(s, W1))
        else:
            if do == "approval":
                s.apply({"kind": "account.set", "cred": cred, "status": rng.choice(("denied", "approved"))}, actor="operator")
            elif do == "review":
                s.apply({"kind": "finding.review", "id": fid, "verdict": rng.choice(("reject", "accept"))})
            elif do == "host" and host in named:
                s.apply({"kind": "map.upsert_host", "host": named[host], "hostnames": [host]})
                hosts[host] = named[host]
            elif do == "host" and host == HELD:
                s.apply({"kind": "map.upsert_host", "host": HOST, "addresses": [HELD]})
                hosts[HELD] = HOST
            elif do == "link" and any(x["via"] == via for x in s.state["attack_chain"]):
                as_worker(s, {"kind": "chainlink", "from": "a", "to": "b", "via": via, "status": rng.choice(("failed", "confirmed"))}, W1)
            elif do == "support":
                net = {"10.0.0.6/32": (state := rng.choice(("up", "down")))}
                s.apply({"kind": "support.set", "id": "su-1", "job": "j1", "nets": net, "ports": [], "stands_on": [], "state": state})
            elif do == "directory" and rng.random() < 0.3:
                s.apply({"kind": "directory.upsert", "domain": "corp.test", "netbios": "CORP", "hosts": [HOST]})
                domains = DOMAIN
            continue
        seen = s.log.last("login.seen")
        assert seen is not None
        told.append(Told(seen["seq"], do, account, realm, host, place, service, cred, answer, finding, via if do == "word" else None))
        _judged(s, told, hosts, domains)
    holds(s)
    s.rebuild()
    _judged(s, told, hosts, domains)
    directory = s.dir
    s.close()
    with EventStore(directory, readonly=True) as s:
        assert s.verify()
        _judged(s, told, hosts, domains)


@pytest.mark.parametrize("seed_", range(6))
def test_a_record_that_joins_an_address_moves_the_rights_and_no_count_of_logins(tmp_path, clock, seed_):  # noqa: F811 (fixture)
    """Random logins sent, answered and refused under every name of two hosts, one with a second address of its own, and of a
    domain. What an account may still be sent, what its realm refused and which credential it is known to log in with are told
    alike before and after the address is joined, while its rights are the machine's from then on."""
    rng, now = random.Random(seed_), datetime(2026, 11, 1, 12, 0, tzinfo=UTC)
    s = _run(tmp_path, (REF, "CORP\\ann"), ("loot/bob.txt", "bob"))
    s.apply({"kind": "directory.upsert", "domain": "corp.test", "netbios": "CORP", "hosts": [OTHER]})
    for host in (HOST, OTHER, HELD):
        s.apply({"kind": "map.upsert_host", "host": host, "hostnames": {HOST: ["a.corp.test"], OTHER: ["b.corp.test"]}.get(host, [])})
        _policy(s, f"lockout-threshold {rng.choice((3, 5))}, lockout-window 30 minutes", host)
    at = (HOST, OTHER, HELD, "a.corp.test", "b.corp.test")
    for n in range(50):
        clock(f"11:{30 + n // 2}")
        host, realm, account = rng.choice(at), rng.choice(("corp", "corp.test", "")), rng.choice(("ann", "bob"))
        if rng.random() < 0.3:
            s.apply({"kind": "login.try", "realm": realm or host, "accounts": {account: rng.randint(1, 2)}, "at": utc_stamp(now)})
        else:
            s.apply({"kind": "login.seen", "service": "smb", "realm": realm, "cred": rng.choice((REF, "loot/bob.txt")),
                     "answers": {rng.choice(("admin", "opened", "refused", "refused")): {host: [account]}}})

    def told() -> tuple[list, dict[str, list[AC.Right]]]:
        with s.borrowed() as (st, mp):
            access, every = s.projected(AC.ACCESS), cast(list[Any], [AC.lockouts(st, mp, si, now) for si in (*at, None)])
            for to in at:
                for r in AC.realms(st, mp, to, M.TryLimit(tries=4, minutes=60), policy=True):
                    assert r.limit is not None
                    every.append([r, AC.counted(access, r.names, ("ann", "bob", AC.ANY), r.limit, now),
                                  *(AC.proven(st, mp, r, who, (REF, "loot/bob.txt")) for who in ("ann", "bob"))])
            return every, {si: AC.held(st, mp, si) for si in (HOST, HELD)}
    before, apart = told()
    s.apply({"kind": "map.upsert_host", "host": HOST, "addresses": [HELD]})
    after, joined = told()
    assert after == before and any(x[1]["ann"][0] for x in before[len(at) + 1:])
    assert all({r.host for r in held} == {si} for si, held in apart.items())
    assert joined[HOST] == joined[HELD] and {r.host for r in joined[HELD]} == {HOST}
    holds(s)


def test_a_use_keeps_the_account_its_credential_named_then_and_stands_as_a_try_until_an_outcome_answers_it(tmp_path):
    s = _run(tmp_path, (REF, "MERIDIAN\\svc"))
    for target, worker in ((HOST, "w1"), (HOST, "w2"), (None, "w1"), ("a destination the command does not spell", "w2"), ("10.0.0.0/24", "w1")):
        _use(s, target, worker)
    s.apply({"kind": "cred.set", "cred": REF, "username": "MERIDIAN\\renamed"})
    _use(s, "fs02.meridian.lab", "w3")

    def shown() -> set[tuple]:
        with s.borrowed() as (st, mp):
            assert [w["host"] for w in AC.tried(st, mp, "10.0.0.0/24")] == ["10.0.0.0/24"]
            return {(w["account"], w["host"], w["answer"], w["count"]) for w in AC.tried(st, mp)}
    uses = {("svc", HOST, "unseen", 2), ("svc", "", "unseen", 2), ("svc", "10.0.0.0/24", "unseen", 1)}
    assert shown() == {*uses, ("renamed", "fs02.meridian.lab", "unseen", 1)}
    s.apply({"kind": "map.upsert_host", "host": OTHER, "hostnames": ["fs02.meridian.lab"]})
    assert shown() == {*uses, ("renamed", OTHER, "unseen", 1)}
    assert [x[0] for x in _owed(s, where=OTHER)] == [REF] and _owed(s, worker="w2") == [(REF, HOST)]
    _read(s, "opened", OTHER, "renamed", realm="meridian", cred=REF)
    assert _owed(s, where=OTHER) == [] and ("renamed", OTHER, "opened", 1) in shown() and _held(s, OTHER)[0].creds == (REF,)
    assert "destination not recorded" in viewed(s, "planner-chain") and holds(s) is None
    before = shown()
    s.close()
    with EventStore(tmp_path, readonly=True) as s:
        assert shown() == before and s.verify()


def test_a_credential_a_right_stands_by_is_untried_only_where_no_name_of_the_host_was_tried_or_suspected(tmp_path):
    s = _run(tmp_path, (REF, "svc"), suspected_on=["shop.example"])

    def part(head: str) -> str:
        return viewed(s, "planner-chain").split(f"-- {head}", 1)[1].split("\n--", 1)[0]

    def reuse() -> list[str]:
        return [line.strip() for line in part("untried credential reuse").splitlines()[1:]]
    s.apply({"kind": "map.upsert_host", "host": OTHER, "hostnames": ["fs02.meridian.lab"]})
    _use(s, "fs02.meridian.lab")
    assert reuse() == ["none"] and REF in part("unused credentials")        # nothing says that it works anywhere
    seed(s, "10.0.0.7")
    _read(s, "opened", HOST, "svc", cred=REF, realm=HOST)
    assert reuse() == [f"{REF} (svc) works on {HOST} -> untried: 10.0.0.0/24, 10.0.0.7"] and REF not in part("unused credentials")
    _word(s, "refused", HOST, cred=REF, service="smb")
    assert reuse() == ["none"] and REF in part("unused credentials")


def test_a_shell_a_tool_showed_settles_its_use_and_a_refusal_after_it_leaves_the_use_and_the_right_until_the_session_says(tmp_path):
    s = _run(tmp_path, (KEY, "deploy"))
    ssh: dict[str, Any] = {"realm": "web01.test", "service": "ssh", "cred": KEY}
    _use_of(s, KEY, HOST)
    _read(s, "runs", "web01.test", "deploy", job="j1", **ssh)
    assert _owed(s) == [(KEY, HOST)] and _held(s, HOST) == []               # nothing ties the name to the address yet
    s.apply({"kind": "map.upsert_host", "host": HOST, "hostnames": ["web01.test"]})
    (right,) = _held(s, HOST, at=AC.HOST, least=AC.RUNS_COMMANDS)
    assert (right.account, right.realm, right.creds, right.claimed, right.doubt, _owed(s)) == ("deploy", HOST, (KEY,), False, False, [])
    assert _held(s, HOST, least=AC.ADMINISTERS) == _held(s, OTHER) == []
    _use_of(s, KEY, "web01.test")
    _read(s, "refused", HOST, "deploy", job="j2", **{**ssh, "realm": HOST})
    (doubted,) = _held(s, HOST)
    assert doubted.doubt and doubted._replace(refusal=None) == right and _owed(s) == [(KEY, "web01.test")]
    _word(s, "unseen", cred=KEY, service="ssh")
    assert _held(s, HOST)[0].doubt and _owed(s) == []                       # it answers the use and leaves the doubt
    _read(s, "refused", HOST, "deploy", **{**ssh, "realm": HOST})
    assert _owed(s) == []                                                   # and still does once a tool is refused again
    _word(s, "refused", cred=KEY, service="ssh")
    assert _held(s, HOST) == []
    _read(s, "opened", HOST, "deploy", **{**ssh, "realm": HOST})            # less than it once was, and all it is now
    assert _held(s, HOST) == [right._replace(strength=AC.LOGS_IN, shown=AC.LOGS_IN, by=AC.Witness(s.state["last_seq"], HOST))]
    assert "opened" in viewed(s, "access") and "was admin" not in viewed(s, "access")
    holds(s)


def test_an_applications_administrator_holds_the_service_alone_and_is_not_the_hosts_account_of_that_name(tmp_path):
    s, shop = _run(tmp_path, ("ref:alice", "admin"), ("ref:root", "admin"), (TOKEN, None)), "shop.example"
    app: dict[str, Any] = {"service": "443/tcp", "place": "service"}
    _word(s, "admin", shop, cred="ref:alice", by=W1, **app)
    _word(s, "opened", shop, cred=TOKEN, **app)                             # it names no account: it stands for itself
    assert _held(s, shop, at=AC.HOST) == []
    alice, token = _held(s, shop, at=AC.SERVICE)
    assert (alice.account, alice.strength, alice.service, alice.claimed) == ("admin", AC.ADMINISTERS, "443/tcp", True)
    assert (token.account, token.creds, token.strength) == ("", (TOKEN,), AC.LOGS_IN)
    _read(s, "opened", shop, "admin", realm=shop, service="ssh", cred="ref:root")
    assert [(r.place, r.creds) for r in _held(s, shop)] == [("service", ("ref:alice",)), ("service", (TOKEN,)), ("host", ("ref:root",))]
    with pytest.raises(Refused, match="commands run on a host"):
        _word(s, "runs", shop, cred="ref:alice", **app)
    _word(s, "refused", shop, cred="ref:alice", **app)
    assert [r.creds for r in _held(s, shop)] == [(TOKEN,), ("ref:root",)]
    # the shell got through the application has no credential: the account it runs as, by the finding that documents it
    s.apply(finding_event(HOST, "upload", "file-upload"))
    _word(s, "runs", shop, "www-data", finding="F-001")
    assert [(r.account, r.strength) for r in _held(s, shop, at=AC.HOST, least=AC.RUNS_COMMANDS)] == [("www-data", AC.RUNS_COMMANDS)]
    s.apply({"kind": "finding.review", "id": "F-001", "verdict": "reject"})
    assert _held(s, shop, at=AC.HOST, least=AC.RUNS_COMMANDS) == []
    holds(s)


def test_a_spray_with_no_recorded_credential_gives_no_right_below_an_administrators_and_its_session_owes_each_account(tmp_path):
    s = _run(tmp_path, ("ref:frank", "CORP\\frank"), ("ref:local", "frank"))
    names = [f"user{n}" for n in range(30)]
    _read(s, "opened", HOST, *names, "frank", job="j1")
    _read(s, "opened", HOST, *names, "frank", job="j2")                     # the same accounts again are owed once
    _read(s, "admin", HOST, "root", job="j3", realm=HOST)
    assert [r.account for r in _held(s, HOST)] == ["root"]
    assert sorted(_owed(s, worker="w1")) == sorted((n, HOST) for n in (*names, "frank"))
    _word(s, "unseen", HOST, *names, realm="corp")
    _read(s, "opened", HOST, "FRANK", realm="corp.test", service="ldap", place="service", cred="ref:frank")
    assert _owed(s) == [("frank", HOST)]                                    # nothing says that the two realms are one domain
    s.apply({"kind": "directory.upsert", "domain": "corp.test", "netbios": "CORP", "hosts": [HOST]})
    _read(s, "runs", OTHER, "frank", realm=OTHER, service="ssh", cred="ref:local")
    assert _owed(s) == []
    (frank,) = _held(s, "corp.test", at=AC.DIRECTORY)
    assert (frank.realm, frank.strength, frank.creds) == ("corp.test", AC.LOGS_IN, ("ref:frank",))
    assert [(r.realm, r.strength) for r in _held(s, OTHER)] == [(OTHER, AC.RUNS_COMMANDS)]        # the host's own frank is another
    holds(s)


def test_a_word_settles_every_use_before_it_whatever_is_recorded_after_it_and_no_use_after_it(tmp_path):
    """Two sprays of a typed password on one service, by two sessions, and the first one's word between them."""
    s, names = _run(tmp_path), ["ann", "bob", "root"]
    helper_session(s, "screen", HOST)

    def sprayed(worker: str, answer: str = "opened") -> None:
        as_worker(s, {"kind": "login.seen", "job": f"{worker}-{answer}", "realm": HOST, "service": "ssh", "answers": {answer: {HOST: names}}},
                  f"worker:{worker}")
    sprayed("w1")
    _word(s, "unseen", HOST, *names, service="ssh")
    assert _owed(s) == []
    sprayed("screen-1")
    again = [(n, HOST) for n in names]

    def stands() -> None:
        assert (_owed(s, worker="w1"), _owed(s, worker="screen-1"), _owed(s)) == ([], again, again)
    stands()
    sprayed("w1", "refused")                                                # it is no use, and brings none back
    stands()
    holds(s)
    s.rebuild()
    stands()


def test_a_use_on_a_range_is_answered_by_its_own_jobs_answer_there_or_by_a_word_on_the_range(tmp_path):
    s, span = _run(tmp_path, (REF, "CORP\\svc")), "10.0.0.0/24"
    _use(s, span)
    _word(s, "opened", OTHER, cred=REF, service="smb")
    _read(s, "opened", OTHER, "svc", cred=REF)                              # another session's
    assert _owed(s) == [(REF, span)]
    _word(s, "unseen", span, cred=REF)
    assert _owed(s) == []
    _use(s, span)
    _read(s, "refused", "10.0.0.9", "svc", job="j1", cred=REF)
    assert _owed(s) == []
    with pytest.raises(Refused, match="single host"):
        _word(s, "opened", span, cred=REF)
    holds(s)


def test_a_word_is_held_to_the_scope_the_recorded_credential_and_a_helpers_own_target_but_answers_every_use(tmp_path):
    s = _run(tmp_path, (REF, "CORP\\svc"))
    helper_session(s, "scout", "10.0.0.0/24")
    helper_session(s, "screen", HOST)
    s.apply({"kind": "map.upsert_host", "host": HOST, "hostnames": ["fs01.corp.test"]})
    for by, host, fields, why in ((W1, "203.0.113.8", {"cred": REF}, "not in scope"), (W1, HOST, {"cred": "loot/none.txt"}, "record it first"),
                                  (W1, HOST, {"cred": REF, "finding": "F-009"}, "no finding"), (W1, f"{HOST}:445", {"cred": REF}, "no host alone"),
                                  ("worker:screen-1", OTHER, {"cred": REF}, "on that target alone"),
                                  ("worker:scout-1", "shop.example", {"cred": REF}, "on that target alone")):
        with pytest.raises(Refused, match=why):
            _word(s, "opened", host, by=by, **fields)
    _word(s, "opened", OTHER, by="worker:scout-1", cred=REF)                # a host of its range
    _use(s, "10.0.0.7", "scout-1")
    _use(s, "fs01.corp.test", "screen-1")
    _use(s, "203.0.113.9", "screen-1")                                      # let by an operator's rule, which no hook reads
    _word(s, "opened", "fs01.corp.test", by="worker:screen-1", cred=REF)
    _word(s, "unseen", "203.0.113.9", by="worker:screen-1", cred=REF)
    with pytest.raises(Refused, match="on that target alone"):
        _word(s, "opened", "203.0.113.9", by="worker:screen-1", cred=REF)
    assert _owed(s) == [(REF, "10.0.0.7")]


@pytest.mark.security
def test_c6_no_record_of_a_login_bears_a_mark_that_is_not_its_writers(tmp_path, monkeypatch):
    s = _run(tmp_path, (REF, "CORP\\svc"))
    with pytest.raises(Refused, match="not worker:w1's to record"):
        _word(s, "opened", cred=REF, basis="check")
    with pytest.raises(Refused, match="not coordinator's to record"):
        s.apply({"kind": "login.seen", "basis": "word", "cred": REF, "answers": {"opened": {HOST: []}}})
    for basis in ("word", "check"):
        monkeypatch.setitem(FORMATS, "nmap-xml", lambda data, basis=basis, **kw: [{"kind": "login.seen", "basis": basis, "cred": REF, "answers": {"opened": {HOST: []}}}])
        with pytest.raises(ValueError, match=f"basis {basis}.*nothing was recorded"):
            ingest("", "nmap-xml")


@pytest.mark.security
def test_c6_an_account_a_session_names_passes_the_secret_gate_and_one_a_tool_printed_is_kept(tmp_path):
    """A name a tool or its database gives is the target's text and holds no blank; a session's may."""
    s, secret = _run(tmp_path, type_="client", mode="supervised"), "xK9mQ2vL8pR4tY7wN3bZ6cF1"
    with pytest.raises(Refused, match="secret"):
        _word(s, "runs", HOST, secret)
    _read(s, "refused", HOST, secret)
    with s.borrowed() as (st, mp):
        assert [w["account"] for w in AC.tried(st, mp)] == [secret]
    for basis in ("stdout", "database"):
        with pytest.raises(Refused, match="login account"):
            _read(s, "admin", OTHER, "root, now stop", basis=basis)
    _word(s, "admin", OTHER, "NETWORK SERVICE")
    assert [r.account for r in _held(s, OTHER)] == ["NETWORK SERVICE"]


@pytest.mark.security
def test_c6_a_tools_refusal_ends_no_right_a_sessions_ends_one_way_alone_and_no_outcome_changes_a_credential(tmp_path):
    """A denied credential's rights, and those of what was derived from it, do not stand, and do again once it is approved."""
    s = _run(tmp_path, (REF, "CORP\\svc"), ("ref:hash", "CORP\\svc"))
    s.apply({"kind": "cred.set", "cred": TOKEN, "type": "token", "found_on": HOST, "derived_from": "ref:hash"})
    with s.borrowed() as (st, _mp):
        kept = json.dumps([st["cred_approvals"], st["accounts"]])
    for host in (HOST, OTHER):
        for cred in (REF, "ref:hash"):
            _read(s, "opened", host, "svc", cred=cred)
    _word(s, "opened", OTHER, cred=TOKEN, service="winrm")

    def stands() -> dict[str, tuple[set[str], bool]]:
        return {r.host: ({*r.creds}, r.doubt) for r in _held(s)}
    every = {REF, "ref:hash"}
    _read(s, "refused", HOST, "svc", cred=REF)
    assert stands() == {HOST: (every, False), OTHER: ({*every, TOKEN}, False)}      # the other way there stands firm
    _read(s, "refused", HOST, "svc", cred="ref:hash")
    assert stands()[HOST] == (every, True)
    _word(s, "refused", HOST, cred=REF, service="smb")
    assert stands() == {HOST: ({"ref:hash"}, True), OTHER: ({*every, TOKEN}, False)}
    with s.borrowed() as (st, _mp):
        assert json.dumps([st["cred_approvals"], st["accounts"]]) == kept
    s.apply({"kind": "account.set", "cred": "ref:hash", "status": "denied"}, actor="operator")
    assert stands() == {OTHER: ({REF}, False)}
    s.apply({"kind": "account.set", "cred": "ref:hash", "status": "approved"}, actor="operator")
    assert stands() == {HOST: ({"ref:hash"}, True), OTHER: ({*every, TOKEN}, False)}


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
    """A web application's account and a host's own, though a domain is typed beside it, are held in no domain, and a plain map
    holds nothing."""
    s = _domain(tmp_path)
    own, web = "loot/root.txt", "loot/shop.txt"
    s.apply({"kind": "cred.set", "cred": REF, "type": "password", "found_on": HOST, "username": "svc"})
    s.apply({"kind": "cred.set", "cred": own, "type": "password", "found_on": HOST, "identity": {"name": "root", "realm": "MERIDIAN", "kind": "local"}})
    s.apply({"kind": "cred.set", "cred": web, "type": "password", "found_on": HOST, "username": "shop@example.test"})
    for ref, service in ((REF, "ssh"), (own, "ssh"), (web, "http")):
        s.apply(came_of(ref, HOST, service=service))

    def told() -> tuple[list[str], list[str]]:
        with s.borrowed() as (st, mp):
            assert AC.held(st, {}, "meridian.lab", at=AC.DIRECTORY) == []
            return [c["cred"] for c in AC.credentials(st, mp, OTHER)], [r.account for r in AC.held(st, mp, "meridian.lab", at=AC.DIRECTORY)]
    assert told() == ([], [])
    s.apply({"kind": "login.seen", "realm": "MERIDIAN", "service": "smb", "cred": REF, "answers": {"opened": {HOST: ["svc"]}}})
    s.apply({"kind": "login.seen", "realm": "meridian.lab", "service": "ldap", "answers": {"opened": {HOST: ["ann"]}}})
    assert told() == ([REF], ["svc"])               # what no recorded credential did gives no right below an administrator's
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
    asked = GA.shown(GA.gate("noise", OTHER, "a spray", **cast(dict[str, Any], noiseguard.seen(s, OTHER))))
    assert [x["label"] for x in asked] == ["Account lockout"]
    assert all(x in asked[0]["value"] for x in ("meridian.lab: 0 ", "30 minutes"))
