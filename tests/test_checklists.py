"""Checklists as data: the coordinator's scan opens a declared facet on each open row a declaration in force applies
to, records what a content edit or a new record changes, and opens a domain's steps on its controller."""
import json
import random
from collections.abc import Sequence
from typing import Any, cast

import pytest
from fixtures.checklists import Coord, corpus, decl, scan
from fixtures.content import CONTENT
from fixtures.ledger_random import random_run
from fixtures.ledger_seed import (
    ALICE,
    BOB,
    REPO,
    as_worker,
    attempt,
    audited,
    came_of,
    deadend,
    finding_event,
    helper_session,
    host_lead,
    knobs,
    lead_rows,
    looked,
    mk,
    on_a_line,
    provided,
    ret,
    row,
    seed,
    session_says,
    spawn,
    surfaces,
)
from fixtures.owed_ledgers import HOSTS, random_ledger

from magi.coordinator import checklists as CHK
from magi.coordinator import helpers as H
from magi.ingest import ingest
from magi.skills import checklists as CL
from magi.state import EventStore
from magi.state import facets as FC
from magi.state import helpers as HS
from magi.state import lifecycle as LC
from magi.state import models as M
from magi.state import obligations as OB
from magi.state import products as PD
from magi.state import rows as RW
from magi.state import triggers as TG
from magi.state.views import spawn as SP

ROW, OTHER, SHUT = "10.0.0.5", "10.0.0.6", "10.0.0.7"
TCP = decl("tcp-scan", closes={"fact": "tcp-scan", "shape": "one-of", "values": ["all", "partial"]})


def _scoped(s, *hosts: str):
    s.apply_many([{"kind": "scope.add", "section": "in", "entry_kind": "host", "value": si, "source": "engagement.yaml"} for si in hosts])
    return s


def _store(tmp_path, *rows: str):
    s = seed(mk(tmp_path), *rows)
    knobs(s, max_concurrent_handlers=len(rows))
    for n, si in enumerate(rows, 1):
        spawn(s, si, worker_id=f"worker:w{n}")
    return s


def _declared(s, si: str) -> dict[str, tuple[str, str]]:
    """Row `si`'s declared facets: `<declaration> <subject>` to (state, digest)."""
    mp = s.snapshot()[1]
    return {f"{f['decl']['declared']} {f['subject']['key']}".strip(): (FC.standing(s.state, si, f, mp),
                                                                       f["decl"]["digest"])
            for f in FC.of(row(s, si)) if FC.declared(f)}


def _states(s, si: str) -> dict[str, str]:
    return {k: v[0] for k, v in _declared(s, si).items()}


def _logs_in(s, cred: str, username: str | None, *hosts: str, answer: str = "opened", **fields) -> None:
    """`cred` recorded, of `username`, and what came of its logins on `hosts`."""
    s.apply({"kind": "cred.set", "cred": cred, "type": "password", "found_on": OTHER, **({"username": username} if username else {})})
    s.apply(came_of(cred, *hosts, answer=answer, accounts=(username,) if answer not in ("opened", "refused") and username else (), **fields))


def test_an_account_opens_the_steps_of_the_right_it_holds_and_the_host_owes_the_checks_of_one_that_runs_commands(tmp_path):
    s = _scoped(_store(tmp_path, ROW), ROW)
    c = Coord(s, corpus(tmp_path, {"post": [decl("loot", per="account", right="runs", at="host", phase="post-exploitation"),
                                            decl("kernel", phase="post-exploitation"), decl("cloud", phase="post-exploitation", right="logs-in"),
                                            decl("reuse", per="account", phase="post-exploitation")]}, live=["post"]))
    s.apply({"kind": "map.upsert_host", "host": ROW})
    _logs_in(s, "evidence/noah.pw", "noah", ROW)
    scan(c)
    assert _states(s, ROW) == dict.fromkeys(("post/reuse evidence/noah.pw", "post/cloud"), FC.OPEN) and OB.owed(*s.snapshot(), ROW) == []
    as_worker(s, session_says("runs", ROW, accounts=["svc_mail"]), "worker:w1")
    scan(c)
    assert _states(s, ROW) == dict.fromkeys(("post/reuse evidence/noah.pw", "post/cloud", "post/loot svc_mail", "post/kernel",
                                             "post/reuse svc_mail"), FC.OPEN)
    assert {o.identity for o in OB.owed(*s.snapshot(), ROW)} == {"svc_mail"}


@pytest.mark.security
@pytest.mark.parametrize("account", ("svc", "0123456789abcdef0123456789abcdef"))
def test_i5_a_line_with_no_recorded_credential_opens_no_step_below_an_administrators(tmp_path, account):
    """A target's text can hold such a line. One that claims administrative access opens the steps, once, and reopens the host."""
    s = seed(mk(tmp_path, "client", "supervised"), ROW, OTHER)
    c = Coord(s, corpus(tmp_path, {"post": [decl("reuse", per="account", phase="post-exploitation"),
                                            decl("loot", per="account", right="runs", at="host", phase="post-exploitation"),
                                            decl("held", when={"has": "account"})]}, live=["post"]))
    scan(c)
    _shuts(s, ROW)

    def printed(answer: str, realm: str, who: str) -> None:
        s.apply({"kind": "login.seen", "realm": realm, "service": "smb", "answers": {answer: {ROW: [who]}}})
        scan(c)
    for answer in ("opened", "runs"):
        printed(answer, "corp", account)
        assert _reopened(s) == [] and _states(s, ROW) == {}
    printed("admin", "corp", account)
    [(si, reason, key)] = _reopened(s)
    assert (si, reason) == (ROW, "account") and _states(s, ROW) == dict.fromkeys(
        (f"post/reuse {key}", f"post/loot {key}", "post/held"), FC.OPEN)
    labels = {f["subject"]["label"] for f in FC.of(row(s, ROW)) if f["subject"]["key"]}
    assert (key, labels) == ("corp/svc", {"corp\\svc"}) if account == "svc" else account not in key and labels == {"account withheld"}
    _shuts(s, ROW)
    printed("admin", "CORP", account.upper())
    assert len(_reopened(s)) == 1 and row(s, ROW)["state"] == "covered" and s.verify()


ACCOUNTS = [decl("reuse", per="account", phase="post-exploitation"), decl("loot", per="account", right="runs", at="host", phase="post-exploitation")]


def test_the_accounts_that_only_log_in_with_one_credential_share_a_step_that_names_them_until_one_runs_commands(tmp_path):
    """A spray leaves one step, not one an account. One that joins changes its label alone, whether it was answered or not."""
    s = _store(tmp_path, ROW)
    c = Coord(s, corpus(tmp_path, {"post": ACCOUNTS}, live=["post"]))
    s.apply({"kind": "cred.set", "cred": "loot/spray.txt", "type": "password", "found_on": OTHER})

    def step() -> dict:
        scan(c)
        return next(f for f in FC.of(row(s, ROW)) if f["subject"]["key"] == "loot/spray.txt")

    def got_in(answer: str, *who: str) -> None:
        s.apply(came_of("loot/spray.txt", ROW, answer=answer, accounts=who))
    got_in("opened", "ann", "bob")
    first = step()
    assert first["subject"]["label"] == "ann, bob" and _states(s, ROW) == {"post/reuse loot/spray.txt": FC.OPEN}
    _answers(s, "post/reuse loot/spray.txt", "tried on both")
    got_in("opened", "cy")
    assert (step()["id"], step()["subject"]["label"]) == (first["id"], "ann, bob, cy")
    assert _states(s, ROW) == {"post/reuse loot/spray.txt": FC.CLOSED}
    got_in("runs", "bob")
    assert step()["subject"]["label"] == "ann, cy"
    assert _states(s, ROW) == {"post/reuse loot/spray.txt": FC.CLOSED, "post/reuse bob": FC.OPEN, "post/loot bob": FC.OPEN}
    got_in("opened", *(f"a-user-with-a-long-name-{n}" for n in range(30)))
    label = step()["subject"]["label"]
    assert label.startswith("ann, cy, a-user") and label.endswith(" more)") and len(label) <= M.FACET_SUBJECT_MAX
    head = s.state["last_seq"]
    scan(c)
    assert s.state["last_seq"] == head and s.verify()


def test_an_application_a_token_and_a_database_open_the_steps_at_their_service_and_none_of_the_host(tmp_path):
    """Its administrator and the host's account of the same name are two. A tenant's key opens the cloud steps too."""
    s = _scoped(_store(tmp_path, ROW), ROW)
    s.apply({"kind": "map.upsert_host", "host": ROW, "ports": ["443/tcp:https"]})
    c = Coord(s, CONTENT)

    def steps() -> dict[str, set[str]]:
        """The open steps a login or a shell opens, by their subject."""
        scan(c)
        out: dict[str, set[str]] = {}
        for k, state in _states(s, ROW).items():
            name, _, key = k.partition(" ")
            if state == FC.OPEN and name in ("web-recon/as-account", "cloud-methodology/cloud-identity", "internal-methodology/foothold-proof",
                                             "internal-methodology/os-build"):
                out.setdefault(name.partition("/")[2], set()).add(key)
        return out
    for ref in ("ref:admin", "ref:tenant-key"):
        s.apply({"kind": "cred.set", "cred": ref, "type": "token", "found_on": OTHER, **({"username": "admin"} if ref == "ref:admin" else {})})
    web = {"service": "443/tcp", "place": "service"}
    as_worker(s, session_says("opened", ROW, cred="ref:tenant-key", **web), "worker:w1")
    assert steps() == {"as-account": {"ref:tenant-key"}, "cloud-identity": {""}}
    as_worker(s, session_says("admin", ROW, cred="ref:admin", **web), "worker:w1")
    assert steps() == {"as-account": {"ref:tenant-key", "443/tcp/admin"}, "cloud-identity": {""}}
    as_worker(s, session_says("runs", ROW, accounts=["admin"]), "worker:w1")
    assert steps() == {"as-account": {"ref:tenant-key", "443/tcp/admin"}, "cloud-identity": {""}, "foothold-proof": {"admin"}, "os-build": {""}}
    assert {o.identity for o in OB.owed(*s.snapshot(), ROW)} == {"admin"}


ADMIN_REACH = "web-recon/admin-reach"


def _says(s, answer: str, account: str, host: str = ROW, **place) -> None:
    """The word of ROW's session that `account` logged in on `host` with a credential of its own, at the service `place` names."""
    s.apply({"kind": "cred.set", "cred": f"loot/{account}.pw", "type": "password", "found_on": OTHER, "username": account})
    as_worker(s, session_says(answer, host, cred=f"loot/{account}.pw", accounts=[account], **place), "worker:w1")


def test_what_an_applications_administrator_can_do_is_asked_once_an_application_however_many_administer_it(tmp_path):
    """The second application of the host is asked for its own, one on an address the host holds under that address."""
    s = _scoped(_store(tmp_path, ROW), ROW, HELD)
    s.apply_many([_maps(ports=["443/tcp:https", "8080/tcp:http"], addresses=[HELD]),
                  {"kind": "map.upsert_host", "host": HELD, "ports": ["443/tcp:https"]}], actor="coordinator")
    c = Coord(s, CONTENT)
    opened = []
    for account, host, service in (("ada", ROW, "443/tcp"), ("bob", ROW, "443/tcp"), ("cleo", ROW, "8080/tcp"), ("dan", HELD, "443/tcp")):
        _says(s, "admin", account, host, service=service, place="service")
        scan(c)
        opened.append({*_of(s, ADMIN_REACH)})
    assert opened == [{"443/tcp"}, {"443/tcp"}, {"443/tcp", "8080/tcp"}, {"443/tcp", "8080/tcp", f"{HELD}:443/tcp"}] and s.verify()


@pytest.mark.parametrize(("answer", "place"), (
    ("opened", {"service": "443/tcp", "place": "service"}), ("admin", {"service": "3306/tcp", "place": "service"}),
    ("admin", {"service": "ssh"}), ("admin", {"service": "443/tcp"}),
), ids=("logs in alone", "a database beside the web port", "the machine", "the machine, by its web port"))
def test_an_account_that_administers_no_application_opens_no_question_about_one(tmp_path, answer, place):
    """The application's administrator, who comes after, opens it on the same row."""
    s = _scoped(_store(tmp_path, ROW), ROW)
    s.apply(_maps(ports=["22/tcp:ssh", "443/tcp:https", "3306/tcp:mysql"]), actor="coordinator")
    c = Coord(s, CONTENT)
    _says(s, answer, "ada", **place)
    scan(c)
    assert _of(s, ADMIN_REACH) == {}
    _says(s, "admin", "bob", service="443/tcp", place="service")
    scan(c)
    assert _of(s, ADMIN_REACH) == {"443/tcp": FC.OPEN} and s.verify()


@pytest.mark.security
def test_c6_a_tools_refusal_withdraws_no_step_and_a_sessions_withdraws_the_unanswered_ones_of_that_way_alone(tmp_path):
    s = _store(tmp_path, ROW)
    c = Coord(s, corpus(tmp_path, {"post": [*ACCOUNTS, decl("as", per="account", at="service")]}, live=["post"]))
    web = {"service": "443/tcp", "place": "service"}
    for ref, who, at in (("ref:shop", "shop", web), ("ref:deploy", "deploy", {}), ("ref:api", None, web)):
        s.apply({"kind": "cred.set", "cred": ref, "type": "token", "found_on": OTHER, **({"username": who} if who else {})})
        s.apply(came_of(ref, ROW, answer="opened" if at else "runs", accounts=[who] if who else [], **at))
    scan(c)
    every = _states(s, ROW)
    assert set(every) == {"post/reuse ref:shop", "post/as ref:shop", "post/reuse ref:api", "post/as ref:api", "post/reuse deploy", "post/loot deploy"}
    _answers(s, "post/as ref:shop", "the shop's orders")
    every["post/as ref:shop"] = FC.CLOSED
    s.apply(came_of("ref:shop", ROW, answer="refused", accounts=["shop"], **web))
    s.apply(came_of("ref:deploy", ROW, answer="refused", accounts=["deploy"]))
    scan(c)
    assert _states(s, ROW) == every
    as_worker(s, session_says("refused", ROW, cred="ref:shop", **web), "worker:w1")
    scan(c)
    assert _states(s, ROW) == {**every, "post/reuse ref:shop": FC.WITHDRAWN}
    s.apply({"kind": "account.set", "cred": "ref:deploy", "status": "denied"}, actor="operator")
    scan(c)
    assert _states(s, ROW) == {**every, "post/reuse ref:shop": FC.WITHDRAWN, "post/reuse deploy": FC.WITHDRAWN, "post/loot deploy": FC.WITHDRAWN}
    s.apply({"kind": "account.set", "cred": "ref:deploy", "status": "approved"}, actor="operator")
    scan(c)
    assert _states(s, ROW) == {**every, "post/reuse ref:shop": FC.WITHDRAWN} and s.verify()


def test_the_steps_of_a_login_that_rests_on_another_rows_finding_go_once_that_finding_is_rejected(tmp_path):
    s = _store(tmp_path, ROW, OTHER)
    c = Coord(s, corpus(tmp_path, {"post": ACCOUNTS}, live=["post"]))
    s.apply({"kind": "cred.set", "cred": "ref:db", "type": "token", "found_on": OTHER, "username": "db"})
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": ROW, "source": "operator"})
    s.apply(finding_event(OTHER, "sqli", "unescaped-input"))
    finding = s.state["findings"][-1]["id"]
    as_worker(s, session_says("runs", ROW, cred="ref:db", finding=finding), "worker:w1")
    scan(c)
    assert _states(s, ROW) == {"post/reuse db": FC.OPEN, "post/loot db": FC.OPEN}
    scan(c)                                    # reads what the first one opened: the review alone is left to read
    s.apply({"kind": "finding.review", "id": finding, "verdict": "reject"})
    scan(c)
    assert _states(s, ROW) == {"post/reuse db": FC.WITHDRAWN, "post/loot db": FC.WITHDRAWN}


def test_a_checklist_that_does_not_validate_stops_the_run_and_records_nothing_and_the_engagements_list_rules(tmp_path):
    """The engagement's own list of checklists, the empty one included, rules over its work's."""
    s = _store(tmp_path, ROW)
    content = corpus(tmp_path, {"recon": [{**TCP, "phase": "lunch"}], "other": [decl("other-step")]}, live=["recon"])
    c = Coord(s, content)
    head = s.state["last_seq"]
    scan(c)
    assert len(c.faults) == 1 and "content invalid" in c.faults[0] and "phase" in c.faults[0]
    assert s.state["last_seq"] == head
    corpus(tmp_path, {"recon": [TCP]}, live=["recon"])
    scan(Coord(s, content, checklists=["other"]))
    assert sorted(_states(s, ROW)) == ["other/other-step"]
    scan(Coord(s, content, checklists=[]))
    assert _states(s, ROW) == {"other/other-step": FC.WITHDRAWN}           # no checklist in force: withdrawn
    assert s.verify()


def test_a_row_at_its_facet_cap_opens_what_its_room_takes_and_the_scan_says_how_many_it_left_out(tmp_path,
                                                                                                 monkeypatch):
    monkeypatch.setattr(M, "FACETS_MAX", 2)
    s = _store(tmp_path, ROW)
    c = Coord(s, corpus(tmp_path, {"recon": [decl("one"), decl("two"), decl("three")]}, live=["recon"]))
    scan(c)
    assert len(_states(s, ROW)) == 2 and any("1 declared facet(s) not opened" in line for line in c.lines)


def test_a_kind_of_work_gives_its_live_and_its_repository_rows_their_lists_and_its_own_declarations(tmp_path):
    content = corpus(tmp_path, {"recon": [TCP], "audit": [decl("audit-step")]}, live=["recon"], repository=["audit"],
                     facets=[decl("flag-evidence", per="goal", closes={"fact": "flag-evidence", "shape": "path"})])
    live, repo = CL.in_force(content, "flag-hunt", None, {})
    assert ([f.full_id for f in live], [f.full_id for f in repo]) == (["recon/tcp-scan", "flag-hunt/flag-evidence"],
                                                                      ["audit/audit-step", "flag-hunt/flag-evidence"])
    live, repo = CL.in_force(content, "flag-hunt", ["audit"], {})
    assert ([f.full_id for f in live], [f.full_id for f in repo]) == (["audit/audit-step", "flag-hunt/flag-evidence"],
                                                                      ["audit/audit-step", "flag-hunt/flag-evidence"])
    assert [(f.skill, f.ref) for f in live] == [("audit", None), (None, None)]              # the work is no skill
    corpus(tmp_path, {}, facets=[decl("flag-evidence", ref="audit/reading")])
    live, _ = CL.in_force(content, "flag-hunt", [], {})
    assert [(f.skill, f.ref) for f in live] == [("audit", "reading")]


def test_an_audit_surface_takes_its_works_repository_list_and_a_host_its_live_one(tmp_path):
    s = mk(tmp_path)
    audited(s)
    (surface,) = surfaces(s, REPO, "auth-session")
    seed(s, ROW)
    for n, si in enumerate((surface, ROW), 1):
        spawn(s, si, worker_id=f"worker:w{n}")
    content = corpus(tmp_path, {"live": [decl("host-step")], "audit": [decl("code-step")]}, live=["live"],
                     repository=["audit"])
    scan(Coord(s, content))
    assert _states(s, surface) == {"audit/code-step": FC.OPEN}
    assert _states(s, ROW) == {"live/host-step": FC.OPEN}


@pytest.mark.parametrize("text", ("checklists:\n  live: false\n", "checklists:\n  repository: 0\n", "checklists: false\n",
                                  "- checklists\n- facets\n", "facets: false\n"))
def test_a_work_file_that_is_no_mapping_or_holds_no_list_where_a_list_goes_is_a_content_fault(tmp_path, text):
    """`live: false` is no empty list and a sequence at the root is no empty file; nothing is withdrawn or
    recorded."""
    s = _store(tmp_path, ROW)
    content = corpus(tmp_path, {"recon": [TCP]}, live=["recon"])
    c = Coord(s, content)
    scan(c)
    assert _states(s, ROW) == {"recon/tcp-scan": FC.OPEN}
    (content / "work" / "flag-hunt.yaml").write_text(text)
    head = s.state["last_seq"]
    scan(Coord(s, content))
    scan(c)
    assert len(c.faults) == 1 and "work/flag-hunt.yaml" in c.faults[0] and s.state["last_seq"] == head
    assert _states(s, ROW) == {"recon/tcp-scan": FC.OPEN}
    with pytest.raises(CL.ChecklistFault, match=r"work/flag-hunt\.yaml"):
        CL.work_keys(content, "flag-hunt")


def test_the_shipped_checklists_hold_a_linux_hosts_kernel_release_to_a_cve_helper(tmp_path):
    s = _store(tmp_path, ROW)
    s.apply({"kind": "map.upsert_host", "host": ROW, "facts": ["os=Ubuntu 22.04|nmap", "kernel=5.15.0|uname"]},
            actor="coordinator")
    scan(Coord(s, CONTENT))
    assert _states(s, ROW)["cve-research/advisory-lookup linux kernel 5.15.0"] == FC.OPEN
    assert [(f.get("subject") or {}).get("label") for f in FC.open_research(s.state, ROW)] == ["linux kernel 5.15.0"]
    assert s.verify()


def test_every_shipped_step_that_waits_on_an_answer_asks_for_one_its_prerequisite_gives():
    """A step whose `when: facet` asks for a word its prerequisite's `one-of` does not hold never opens, and no rule
    of the corpus reports it."""
    decls = {f"{p.parent.name}/{d.id}": CL.InForce(p.parent.name, p.parent.name, d)
             for p in CL.files(CONTENT) for d in CL.read_skill(CONTENT, p.parent.name)}
    waiting = [(i, f.prerequisite) for i, f in decls.items() if f.prerequisite]
    assert waiting
    assert [(i, want) for i, (pre, want) in waiting
            if (values := decls[pre].decl.closes.values) and want.lower() not in [v.lower() for v in values]] == []


def _researched(s) -> list[str]:
    """The keys of ROW's open facets a cve booking is owed for."""
    return [f["subject"]["key"] for f in FC.open_research(s.state, ROW)]


def test_a_windows_build_is_one_research_and_one_more_once_it_carries_its_revision(tmp_path):
    """Banners showing the build or a version range are not looked up as products, and two spellings of a build are
    one lookup. A helper booked without the revision is told the limit."""
    s = _store(tmp_path, ROW)
    c = Coord(s, CONTENT)

    def host(**kw) -> None:
        s.apply({"kind": "map.upsert_host", "host": ROW, **kw}, actor="coordinator")
        scan(c)

    def booked() -> list[str]:
        """The lines of the build's lookup as its helper reads them."""
        build = [f for f in FC.open_research(s.state, ROW) if f["subject"]["key"].startswith("os ")]
        return H.cve_brief(*s.snapshot(), ROW, HS.listed(build)).splitlines()
    for key in ("os 10.0.19041", "python http.server 3.5 - 3.10"):
        s.apply({"kind": "facet.open", "scope_item": ROW, "declared": "cve-research/advisory-lookup",
                 "subject": {"per": "product", "key": key, "label": key}, "closes": {"record": "research"},
                 "title": "advisories", "phase": "foothold", "do": "look it up", "skill": "cve-research",
                 "digest": "a" * 8})
    host(ports=["445/tcp:microsoft-ds:Windows SMB:Windows 10 19041",
                "3389/tcp:ms-wbt-server:Microsoft Terminal Services:10.0.19041",
                "8000/tcp:http:Python http.server:3.5 - 3.10", "8001/tcp:http:Python http.server:3.5-3.10",
                "22/tcp:ssh:OpenSSH:8.2p1 Ubuntu 4ubuntu0.5"],
         facts=["os-build=10.0.19041|nmap", "service=Microsoft RPC 10.0.19041|nmap"])
    ssh = "openssh 8.2p1 ubuntu 4ubuntu0.5"
    assert _researched(s) == [ssh, "os 19041"]
    limit = PD.BUILDS["os-build"].unrevised
    assert limit and f"  P1: os build 10.0.19041{limit}" in booked()
    host(facts=["os-build=19041|registry"])
    assert _researched(s) == [ssh, "os 19041"]
    states = _states(s, ROW)
    assert {states[f"cve-research/advisory-lookup {k}"] for k in ("os 10.0.19041", "python http.server 3.5 - 3.10")} \
        == {FC.WITHDRAWN}
    host(facts=["os-build=10.0.19041.1234|ver"])
    assert _researched(s) == [ssh, "os 19041.1234"]
    assert _states(s, ROW)["cve-research/advisory-lookup os 19041"] == FC.WITHDRAWN
    assert "  P1: os build 10.0.19041.1234" in booked()
    host(facts=["os-build=19041.1234|registry"])
    host(facts=["os-build=Windows 10.0.19041.1234|systeminfo"])
    assert _researched(s) == [ssh, "os 19041.1234"] and s.verify()


EXACT = ("2.4.41-4ubuntu3.14", "1:8.2p1-4ubuntu0.5", "8.2p1 Ubuntu 4ubuntu0.5", "8.4p1 Debian 5+deb11u1", "1.0.0-rc1",
         "3.0.0~beta1", "for_Windows_8.1", "nginx/1.18.0", "2.4.41 (Ubuntu)", "5.15.0-91.101", "6.12.116-1",
         "1.2.3-1.el9", "8.0.36-0ubuntu0.22.04.1")
INEXACT = ("3.5 - 3.10", "3.5-3.10", "8.0-8.4", "9.6.0 or later", "2.4.49 or 2.4.50", "Windows 10 19041", "3.X - 4.X",
           "9", "2019")


def test_a_port_or_a_product_fact_is_researched_only_at_an_exact_version(tmp_path):
    """A range, a bound or an undotted release is no version; a distribution's package revision is one, though it may
    look like a range."""
    s = _store(tmp_path, ROW)
    s.apply({"kind": "map.upsert_host", "host": ROW,
             "ports": [{"port": n, "proto": "tcp", "state": "open", "service": "http", "product": "Port", "version": v}
                       for n, v in enumerate(EXACT + INEXACT, 8000)],
             "facts": [f"product=Some Fact {v}|reported" for v in EXACT + INEXACT]}, actor="coordinator")
    scan(Coord(s, CONTENT))
    assert set(_researched(s)) == {f"{words} {v}".lower().replace("nginx/1.18.0", "nginx 1.18.0")
                                   for v in EXACT for words in ("port", "some fact")}


def test_a_product_is_one_research_however_the_map_spells_its_name_and_version(tmp_path):
    """A scan may write `nginx/1.26.2` over a port already held as version `1.26.2`; that is the same product."""
    s = _store(tmp_path, ROW)
    c = Coord(s, CONTENT)

    def host(**kw) -> None:
        s.apply({"kind": "map.upsert_host", "host": ROW, **kw}, actor="coordinator")
        scan(c)
    host(ports=["80/tcp:http:nginx:1.26.2"])
    (facet,) = FC.open_research(s.state, ROW)
    assert facet["subject"]["key"] == "nginx 1.26.2"
    host(ports=["80/tcp:http:nginx/1.26.2"])
    host(ports=["81/tcp:http:nginx:nginx/1.26.2", "82/tcp:http:Nginx:nginx/1.26.2",
                "83/tcp:http:nginx/1.26.2:1.26.2"], facts=["product=nginx/1.26.2|curl"])
    assert [f["id"] for f in FC.open_research(s.state, ROW)] == [facet["id"]]
    assert [k for k in _states(s, ROW) if "advisory-lookup" in k] == ["cve-research/advisory-lookup nginx 1.26.2"]


def test_two_products_two_builds_of_one_and_an_appliances_build_keep_keys_of_their_own(tmp_path):
    """A lookup of an upstream build answers no host running a distribution's, so the packager's revision stays."""
    held = [("Apache Tomcat/Coyote JSP engine", "1.1"), ("Apache Tomcat Coyote JSP engine", "1.1"),
            ("Apache httpd", "2.4.41 (Ubuntu)"), ("Apache httpd", "2.4.41"), ("Apache httpd (mod_ssl/2.8)", "2.4.41"),
            ("OpenSSH", "8.2p1 Ubuntu 4ubuntu0.5"), ("OpenSSH", "8.2p1"), ("nginx", "1.26.2"), ("nginx", "1.26.3"),
            ("nginx plus", "1.26.2")]
    s = _store(tmp_path, ROW)
    s.apply({"kind": "map.upsert_host", "host": ROW, "facts": ["os-build=7.2.5|banner"],
             "ports": [{"port": n, "proto": "tcp", "state": "open", "service": "http", "product": p, "version": v}
                       for n, (p, v) in enumerate(held, 8000)]}, actor="coordinator")
    scan(Coord(s, CONTENT))
    assert sorted(_researched(s)) == sorted([*(f"{p} {v}".lower() for p, v in held), "os 7.2.5"])


@pytest.mark.parametrize(("skills", "live", "named", "why"), (
    ({"recon": [decl("x", closes={"record": "tries"})]}, ["recon"], None, "closes.record"),
    ({"recon": [decl("x", closes={"record": "chain-link"})]}, ["recon"], None, "record chain-link closes a facet about account"),
    ({"recon": [decl("x", per="port", closes="attempt")]}, ["recon"], None, "declared only per"),
    ({"recon": [decl("x", needs=["tool:" + "n" * 90])]}, ["recon"], None, "needs"),
    ({"recon": [TCP]}, "recon", None, "live is a list of skill names"),
    ({"recon": [TCP]}, ["recon"], ["recon", "recno"], "no skill keeps a checklist.yaml for recno"),
    ({"recon": [decl("x", when={"os": ["linux", "windows"]})]}, ["recon"], None, "os takes one value"),
    ({"recon": [decl("x", when={"service": []})]}, ["recon"], None, "when.service"),
    ({"recon": [decl("x", when={"has": "credentials"})]}, ["recon"], None, "has is one of account, conditions"),
    ({"recon": [decl("x", per="account", when={"has": "account"})]}, ["recon"], None, "says nothing"),
    ({"recon": [decl("x", per="credential")]}, ["recon"], None, "per"),
    ({"recon": [decl("x", per="port", right="runs")]}, ["recon"], None, "right and at are of a step per account"),
    ({"recon": [TCP, decl("x", when={"facet": "tcp-scan"})]}, ["recon"], None, "facet is `<id> is <value>`"),
    ({"cloud": [decl("identity")], "aws": [decl("caller", when={"facet": "cloud/identity is aws"})]},
     ["cloud", "aws"], ["aws"], "aws/caller reads the answer of cloud/identity, which is not in force"),
))
def test_a_checklist_the_store_would_refuse_to_open_stops_the_run_and_records_nothing(tmp_path, skills, live, named,
                                                                                       why):
    s = _store(tmp_path, ROW)
    head = s.state["last_seq"]
    content = corpus(tmp_path, skills, live=[live] if isinstance(live, str) else live)
    if isinstance(live, str):
        (content / "work" / "flag-hunt.yaml").write_text(f"checklists:\n  live: {live}\n")
    c = Coord(s, content, checklists=named)
    scan(c)
    assert len(c.faults) == 1 and why in c.faults[0] and s.state["last_seq"] == head


# ---------------------------------------------------------------- what a `when` reads

def _web_reply(s, url: str, **reply) -> None:
    """The reply `httpx` read at `url`, recorded as its file is ingested."""
    for ev in ingest(json.dumps({"url": url, "status_code": 200, **reply}), "httpx-json"):
        s.apply(ev, actor="coordinator")


def test_a_ports_step_opens_where_a_listed_name_is_a_word_of_what_the_map_calls_that_port(tmp_path):
    """A name stands in a port's product or in a reply recorded at the port; part of a longer word, another port's
    reply and a product fact, which names no port, open nothing on it."""
    s = _store(tmp_path, ROW)
    s.apply({"kind": "map.upsert_host", "host": ROW, "facts": ["webapp=Jenkins 2.440|banner"],
             "ports": ["502/tcp:mbap:Schneider Modbus bridge", "503/tcp:unknown:modbusd", "80/tcp:http:nginx",
                       "8080/tcp:http:Jetty"]}, actor="coordinator")
    _web_reply(s, f"http://{ROW}:8080/login", title="Sign in [Jenkins]")
    scan(Coord(s, corpus(tmp_path, {"ci": [decl("open", per="port", when={"service": ["modbus", "Jenkins"]})]},
                         live=["ci"])))
    assert _states(s, ROW) == {"ci/open 502/tcp": FC.OPEN, "ci/open 8080/tcp": FC.OPEN}


@pytest.mark.parametrize(("service", "ports", "reply", "component", "opens"), (
    ("dns", ["53/udp:dns"], {}, None, True),
    ("dns", ["53/udp:domain:Microsoft DNS"], {}, None, True),
    ("dns", ["53/udp:domain", "5353/udp:mdns"], {}, None, False),
    (["gitlab", "jenkins"], ["22/tcp:ssh"], {"title": "Dashboard [Jenkins]"}, None, True),
    (["gitlab", "jenkins"], ["22/tcp:ssh"], {"tech": ["Jetty:10.0.18", "Jenkins:2.440"]}, None, True),
    (["gitlab", "jenkins"], ["22/tcp:ssh"], {"title": "Home", "location": "/jenkins/"}, None, False),
    (["gitlab", "jenkins"], [{"port": 8443, "state": "closed"}], {"title": "Dashboard [Jenkins]"}, None, False),
    (["gitlab", "jenkins"], ["22/tcp:ssh"], {}, "webapp=Jenkins 2.440|page", True),
    (["gitlab", "jenkins"], ["22/tcp:ssh"], {}, "note=Jenkins 2.440|page", False),
), ids=("the service", "the product", "neither", "a title", "a technology", "a redirect", "a port closed since",
        "a component's product fact", "a fact of no product"))
def test_a_rows_step_opens_where_an_open_port_a_reply_or_a_product_fact_of_the_row_holds_a_listed_name(
        tmp_path, service, ports, reply, component, opens):
    s = _store(tmp_path, ROW)
    if reply:
        _web_reply(s, f"https://{ROW}:8443/", **reply)
    s.apply({"kind": "map.upsert_host", "host": ROW, "ports": ports}, actor="coordinator")
    if component:
        s.apply({"kind": "map.upsert_component", "component": f"{ROW}/app", "scope_item": ROW, "facts": [component]},
                actor="coordinator")
    scan(Coord(s, corpus(tmp_path, {"map": [decl("named", when={"service": service})]}, live=["map"])))
    assert _states(s, ROW) == ({"map/named": FC.OPEN} if opens else {})


@pytest.mark.parametrize(("held", "build", "opens"), (
    ({}, "Ubuntu 22.04.3", "linux"),
    ({}, "Debian GNU/Linux 12", "linux"),
    ({}, "10.0.19045.2965", "windows"),
    ({}, "22.04", None),
    ({}, "5.15.167", None),
    ({"os": "Linux 5.4"}, "10.0.19045.2965", "linux"),
    ({"facts": ["os=Windows Server 2022|nxc"]}, "Ubuntu 22.04.3", "windows"),
), ids=("a distribution", "a release with no dot", "a Windows build", "a bare number", "a kernel's release",
        "the os field first", "the os fact first"))
def test_a_host_whose_map_holds_no_os_is_of_the_family_its_os_build_answer_names(tmp_path, held, build, opens):
    """The answer closes its step and the pass after it opens the steps of the family it names; what the map says of
    the `os` itself comes first."""
    s = _store(tmp_path, ROW)
    s.apply({"kind": "map.upsert_host", "host": ROW, **held}, actor="coordinator")
    c = Coord(s, corpus(tmp_path, {"host": [
        decl("os-build", closes={"fact": "os-build", "shape": "version"}),
        *(decl(family, when={"os": family}) for family in ("linux", "windows"))]}, live=["host"]))
    scan(c)
    step = next(f for f in FC.of(row(s, ROW)) if f["decl"]["declared"] == "host/os-build")
    as_worker(s, {"kind": "facet.answer", "scope_item": ROW, "facet": step["id"], "value": build,
                  "evidence": "evidence/os.txt", "fact": FC.lays(s.state, ROW, step["id"], build)}, "worker:w1")
    scan(c)
    assert _states(s, ROW) == {"host/os-build": FC.CLOSED, **({f"host/{opens}": FC.OPEN} if opens else {})}


def test_a_step_that_reads_another_checklists_answer_opens_on_it_and_another_answer_withdraws_it(tmp_path):
    """The prerequisite is named by its full id."""
    s = _store(tmp_path, ROW)
    s.apply({"kind": "map.upsert_host", "host": ROW, "facts": ["os=Linux"]}, actor="coordinator")
    c = Coord(s, corpus(tmp_path, {
        "cloud": [decl("identity", when={"os": "linux"},
                       closes={"fact": "cloud-identity", "shape": "one-of", "values": ["none", "aws", "azure"]})],
        "aws": [decl("identity", when={"facet": "cloud/identity is aws"})],
        "azure": [decl("caller", when={"facet": "cloud/identity is azure"})]}, live=["aws", "azure", "cloud"]))
    scan(c)
    assert _states(s, ROW) == {"cloud/identity": FC.OPEN}
    (step,) = FC.of(row(s, ROW))

    def answered(value: str) -> dict[str, str]:
        as_worker(s, {"kind": "facet.answer", "scope_item": ROW, "facet": step["id"], "value": value,
                      "evidence": "evidence/cloud.txt", "fact": "cloud-identity"}, "worker:w1")
        scan(c)
        return _states(s, ROW)
    assert answered("aws") == {"cloud/identity": FC.CLOSED, "aws/identity": FC.OPEN}
    assert answered("azure") == {"cloud/identity": FC.CLOSED, "aws/identity": FC.WITHDRAWN, "azure/caller": FC.OPEN}
    assert s.verify()


def _step(s, name: str) -> str:
    """The id of ROW's step `name`, as `_states` keys it."""
    return next(f["id"] for f in FC.of(row(s, ROW)) if f"{f['decl']['declared']} {f['subject']['key']}".strip() == name)


def _answers(s, name: str, value: str, by: str = "worker:w1") -> None:
    as_worker(s, {"kind": "facet.answer", "scope_item": ROW, "facet": _step(s, name), "value": value,
                  "evidence": "evidence/said.txt"}, by)


def _withdrawn(s) -> list[tuple[str, set[str]]]:
    """(why, step ids) of each withdrawal recorded."""
    return [(e["why"], set(e["ids"])) for e in s.log.events(kinds=("facet.withdraw",))]


def test_a_step_closed_or_ruled_out_before_its_condition_went_stays_and_the_unanswered_ones_are_withdrawn(tmp_path):
    """A step that hangs on the answer of one that stays goes by the same rule. A kept one the operator reopens is
    unanswered, so the next pass withdraws it."""
    s = _store(tmp_path, ROW)
    s.apply({"kind": "map.upsert_host", "host": ROW, "facts": ["os=Linux"]}, actor="coordinator")
    linux = {"os": "linux"}
    c = Coord(s, corpus(tmp_path, {
        "host": [decl("cloud", when=linux, closes={"fact": "cloud-identity", "shape": "one-of", "values": ["none", "aws"]}),
                 *(decl(x, when=linux) for x in ("moot", "asked", "waits")),
                 *(decl(x, when=linux, closes="attempt") for x in ("got-in", "sleeps"))],
        "aws": [decl(x, when={"facet": "host/cloud is aws"}) for x in ("caller", "services")]}, live=["host", "aws"]))
    scan(c)
    _answers(s, "host/cloud", "aws")
    scan(c)
    _answers(s, "aws/caller", "the build role")
    s.apply({"kind": "facet.rule", "scope_item": ROW, "rule_out": [{"id": _step(s, "host/moot"), "reason": "out of the brief"}]},
            actor="operator")
    as_worker(s, {"kind": "facet.waive", "scope_item": ROW, "facet": _step(s, "host/waits"), "why": "absent",
                  "reason": "no such service"}, "worker:w1")
    attempt(s, ROW, _step(s, "host/got-in"), "achieved", not_a_finding="a foothold")
    as_worker(s, deadend(ROW, facets=[_step(s, "host/sleeps")], unless=["an account of the host"], severity="high"), "worker:w1")
    stay = {"host/cloud": FC.CLOSED, "aws/caller": FC.CLOSED, "host/got-in": FC.CLOSED, "host/moot": FC.RULED_OUT}
    go = {"host/asked": FC.OPEN, "aws/services": FC.OPEN, "host/waits": FC.WAITING, "host/sleeps": FC.DORMANT}
    assert _states(s, ROW) == stay | go
    s.apply({"kind": "map.upsert_host", "host": ROW, "facts": ["os=Windows Server 2022"]}, actor="coordinator")
    scan(c)
    assert _states(s, ROW) == stay | dict.fromkeys(go, FC.WITHDRAWN)
    assert _withdrawn(s) == [("condition", {_step(s, x) for x in go})]
    s.apply({"kind": "facet.rule", "scope_item": ROW, "reopen": [{"id": _step(s, "host/cloud"), "reason": "look again"}]},
            actor="operator")
    scan(c)
    assert _states(s, ROW) == stay | dict.fromkeys((*go, "host/cloud"), FC.WITHDRAWN) and s.verify()


WEB = {"port": 80, "state": "open", "service": "http", "product": "nginx", "version": "1.26.2"}


@pytest.mark.parametrize(("per", "key", "why"), (
    ("port", "80/tcp", "condition"), ("product", "nginx 1.26.2", "condition"), ("port", "80/tcp", "content"),
), ids=("its port closed", "its product left", "its checklist left the content"))
def test_a_step_answered_before_its_subject_or_its_checklist_went_stays_and_is_the_same_step_when_that_is_back(
        tmp_path, per, key, why):
    s = _store(tmp_path, ROW)
    content = corpus(tmp_path, {"web": [decl(x, per=per) for x in ("inputs", "forms")]}, live=["web"])
    c = Coord(s, content)

    def pass_(port: dict, there: bool) -> dict[str, str]:
        nonlocal c
        if why == "content":
            c = Coord(s, content, checklists=None if there else [])
        s.apply({"kind": "map.upsert_host", "host": ROW, "ports": [port]}, actor="coordinator")
        scan(c)
        return _states(s, ROW)
    inputs, forms = f"web/inputs {key}", f"web/forms {key}"
    assert pass_(WEB, True) == {inputs: FC.OPEN, forms: FC.OPEN}
    _answers(s, inputs, "q and page")
    left = WEB if why == "content" else {**WEB, "state": "closed"}
    for _ in range(2):                                          # a second pass withdraws nothing more
        assert pass_(left, False) == {inputs: FC.CLOSED, forms: FC.WITHDRAWN}
        assert _withdrawn(s) == [(why, {_step(s, forms)})]
    assert pass_(WEB, True) == {inputs: FC.CLOSED, forms: FC.OPEN}
    assert len(FC.of(row(s, ROW))) == 2 and s.verify()


# ---------------------------------------------------------------- the row that holds a step, a host's or its leads'

def _led(tmp_path, *others: str):
    """ROW and `others`, no session on them, and the row of a lead of ROW with its worker; the lead's row."""
    s = _scoped(seed(mk(tmp_path), ROW, *others), ROW)
    (lead,) = lead_rows(s, ROW, host_lead(s, ROW, "/login"))
    spawn(s, lead, worker_id="worker:lead")
    return s, lead


def test_a_steps_subjects_of_a_host_open_on_its_row_alone_and_none_on_a_leads(tmp_path):
    """Caught: a row opened for one lead asked every step of its host again."""
    s, lead = _led(tmp_path)
    s.apply({"kind": "map.upsert_host", "host": ROW, "ports": ["80/tcp:http:nginx:1.26.2", "443/tcp:https"]})
    _logs_in(s, "evidence/noah.pw", "noah", ROW)
    scan(Coord(s, corpus(tmp_path, {"host": [decl(per, per=per) for per in ("row", "port", "product", "account")]},
                         live=["host"])))
    assert _states(s, ROW) == dict.fromkeys(("host/row", "host/port 80/tcp", "host/port 443/tcp",
                                             "host/product nginx 1.26.2", "host/account evidence/noah.pw"), FC.OPEN)
    assert _states(s, lead) == {}


def test_an_accounts_steps_open_once_whichever_row_logs_in_and_a_secret_of_no_account_keeps_its_own(tmp_path):
    """A renewed session leaves an open step open and an answered one answered."""
    s, lead = _led(tmp_path)
    spawn(s, ROW, worker_id="worker:host")
    provided(s, "alice", "bob", on=ROW, sharing="shared")
    c = Coord(s, corpus(tmp_path, {"host": [decl("as", per="account", at="service")]}, live=["host"]))

    def logs_in(worker: str, ref: str, **source: str) -> None:
        as_worker(s, {"kind": "cred.set", "cred": ref, "type": "token", "found_on": ROW, **source}, worker)
        as_worker(s, session_says("opened", ROW, cred=ref, service="443/tcp", place="service"), worker)
        scan(c)

    scan(c)
    assert _states(s, ROW) == {}                                         # no login worked yet
    logs_in("worker:host", "loot/alice-1.hdr", derived_from=ALICE)
    alice = "host/as loot/alice-1.hdr"
    assert _states(s, ROW) == {alice: FC.OPEN}
    logs_in("worker:lead", "loot/alice-2.hdr", derived_from=ALICE)
    assert _states(s, ROW) == {alice: FC.OPEN}
    _answers(s, alice, "read", "worker:host")
    logs_in("worker:lead", "loot/alice-3.hdr", derived_from=ALICE)
    assert _states(s, ROW) == {alice: FC.CLOSED}
    logs_in("worker:lead", "loot/bob-1.hdr", derived_from=BOB)
    logs_in("worker:lead", "loot/api.key")
    assert _states(s, ROW) == {alice: FC.CLOSED, "host/as loot/bob-1.hdr": FC.OPEN, "host/as loot/api.key": FC.OPEN}
    assert [f["subject"]["label"] for f in FC.of(row(s, ROW))] == ["alice", "bob", "loot/api.key"]
    assert _states(s, lead) == {} and s.verify()


def _reopened(s) -> list[tuple[str, str, str]]:
    """(row, reason, key) of each reopening recorded."""
    return [(e["scope_item"], e["reason"], e["key"]) for e in s.log.events(kinds=("coverage.revisit",))]


def _shuts(s, si: str) -> None:
    s.apply({"kind": "coverage.set", "scope_item": si, "state": "covered", "verdict": "clean"})


def _maps(**given) -> dict:
    return {"kind": "map.upsert_host", "host": ROW, "run": "host-ports", **given}


def _recorded(ref: str, username: str | None = "noah") -> dict:
    return {"kind": "cred.set", "cred": ref, "type": "password", "found_on": OTHER, **({"username": username} if username else {})}


CONTROLLER = _maps(ports=["88/tcp:kerberos-sec", "389/tcp:ldap"], facts=["domain=corp.local"])
NEW = {"port": ({}, [_maps(ports=["80/tcp:http"])], [_maps(ports=["443/tcp:https"])], "surface", "443/tcp"),
       "product": ({}, [_maps(ports=["80/tcp:http:nginx:1.26.2"])], [_maps(ports=["81/tcp:http:apache:2.4.49"])], "surface", "apache 2.4.49"),
       "domain": ({}, [_maps(ports=["88/tcp:kerberos-sec", "389/tcp:ldap"])], [_maps(facts=["domain=corp.local"])], "surface", "corp.local"),
       "account": ({}, [_recorded("loot/old.pw"), came_of("loot/old.pw", ROW)], [_recorded("loot/new.pw", "ada"), came_of("loot/new.pw", ROW)],
                   "account", "loot/new.pw"),
       "account that runs commands": ({"right": "runs"}, [_recorded("loot/old.pw"), came_of("loot/old.pw", ROW)],
                                      [came_of("loot/old.pw", ROW, answer="runs", accounts=["noah"])], "account", "noah"),
       "account of its domain": ({"at": "directory"}, [CONTROLLER], [_recorded("loot/ada.pw", "CORP\\ada"), came_of("loot/ada.pw", OTHER)],
                                 "account", "corp.local/loot/ada.pw")}


@pytest.mark.parametrize("case", NEW)
def test_a_closed_host_reopens_once_on_a_port_a_product_a_domain_or_an_account_no_step_of_it_was_ever_about(tmp_path, case):
    """The record is a neighbour's, so no row of the host is taking work when the scan reads it."""
    asks, first, later, reason, key = NEW[case]
    s = seed(mk(tmp_path), ROW, OTHER)
    c = Coord(s, corpus(tmp_path, {"host": [decl("of-it", per=case.split()[0], **asks)]}, live=["host"]))
    s.apply_many([_maps(), _maps(host=OTHER)])
    s.apply_many(first)
    scan(c)
    _shuts(s, ROW)
    scan(c)
    held = _states(s, ROW)
    assert _reopened(s) == [] and f"host/of-it {key}" not in held
    s.apply_many(later)
    scan(c)
    assert _reopened(s) == [(ROW, reason, key)] and row(s, ROW)["state"] == "revisit"
    assert _states(s, ROW) == {**held, f"host/of-it {key}": FC.OPEN}
    _shuts(s, ROW)
    s.apply_many(later)
    scan(c)
    assert len(_reopened(s)) == 1 and row(s, ROW)["state"] == "covered" and s.verify()


@pytest.mark.parametrize("work", ("flag-hunt", "pentest", "external-surface", "bug-bounty", "red-team"))
def test_a_kind_of_work_that_logs_in_reopens_a_closed_host_for_an_account_new_to_it(tmp_path, work):
    """By the shipped content: a kind of work whose lists hold no step about an account would drop one found
    late."""
    s = seed(mk(tmp_path), ROW, OTHER)
    c = Coord(s, CONTENT, work=work)
    s.apply(_maps())
    scan(c)
    _shuts(s, ROW)
    s.apply_many([_recorded("loot/late.pw"), came_of("loot/late.pw", ROW)])
    scan(c)
    assert _reopened(s) == [(ROW, "account", "loot/late.pw")] and FC.OPEN in {
        state for step, state in _states(s, ROW).items() if step.endswith(" loot/late.pw")}


def test_a_port_that_opens_again_on_a_closed_host_reopens_nothing(tmp_path):
    """The step it had was withdrawn when the port closed: the row held one about it all the same."""
    s = seed(mk(tmp_path), ROW)
    c = Coord(s, corpus(tmp_path, {"host": [decl("of-it", per="port")]}, live=["host"]))
    for state in ("open", "closed"):
        s.apply({"kind": "map.upsert_host", "host": ROW, "ports": [{"port": 80, "state": state, "service": "http"}]})
        scan(c)
    assert _states(s, ROW) == {"host/of-it 80/tcp": FC.WITHDRAWN}
    _shuts(s, ROW)
    s.apply({"kind": "map.upsert_host", "host": ROW, "ports": [{"port": 80, "state": "open", "service": "http"}]})
    scan(c)
    assert _reopened(s) == [] and row(s, ROW)["state"] == "covered"


WAYS = [decl("untested-regions", per="deadend", phase="foothold"),
        decl("condition-ways", per="deadend", phase="foothold", when={"has": "conditions"})]


@pytest.mark.parametrize("kind", ("structural", "transient"))
def test_a_conditional_dead_end_asks_for_the_ways_to_it_on_its_row_until_a_record_meets_it(tmp_path, kind):
    s = _store(tmp_path, ROW)
    c = Coord(s, corpus(tmp_path, {"host": WAYS}, live=["host"]))
    scan(c)
    attempt(s, ROW, "forge the cookie", "failed")
    as_worker(s, deadend(ROW, kind, facet="forge the cookie", unless=["the signing key disclosed"], severity="high"),
              "worker:w1")
    scan(c)
    assert _states(s, ROW) == dict.fromkeys(("host/untested-regions DE-1", "host/condition-ways DE-1"), FC.OPEN)
    s.apply({"kind": "map.upsert_host", "host": ROW, "facts": ["signing-key=in the backup"]})
    s.apply({"kind": "deadend.meet", "deadend": "DE-1", "condition": 1, "fact": "signing-key", "on": ROW}, actor="operator")
    scan(c)
    assert set(_states(s, ROW).values()) == {FC.WITHDRAWN} and s.verify()


def test_a_dead_end_of_a_leads_row_is_asked_of_that_row_and_not_of_its_host(tmp_path):
    """One with no condition asks for the regions it leaves untested alone."""
    s, lead = _led(tmp_path)
    c = Coord(s, corpus(tmp_path, {"host": WAYS}, live=["host"]))
    scan(c)
    as_worker(s, deadend(lead), "worker:lead")
    scan(c)
    assert (_states(s, ROW), _states(s, lead)) == ({}, {"host/untested-regions DE-1": FC.OPEN})


def test_an_account_a_leads_session_gained_opens_its_hosts_steps_and_its_checks_are_owed_by_the_hosts_row(tmp_path):
    """The host's steps per account and those of the phase its first account opens, though no attempt was made on the host's own
    row. The lead's row owes the finding decision alone."""
    s, lead = _led(tmp_path, OTHER)
    c = Coord(s, corpus(tmp_path, {"host": [
        decl("proof", per="account", right="runs", at="host", phase="foothold"), decl("kernel", phase="post-exploitation"),
        decl("audit", phase="foothold"), decl("held", when={"has": "account"})]}, live=["host"]))
    scan(c)
    assert (_states(s, ROW), _states(s, lead)) == ({}, {})
    as_worker(s, {"kind": "attempt", "scope_item": lead, "facet": "shell", "outcome": "achieved"}, "worker:lead")
    as_worker(s, session_says("runs", ROW, accounts=["svc_mail"], realm="CORP"), "worker:lead")
    ret(s, lead, ending="handback")
    scan(c)
    assert _states(s, ROW) == dict.fromkeys(("host/proof corp/svc_mail", "host/kernel", "host/audit", "host/held"), FC.OPEN)
    assert (_states(s, lead), _states(s, OTHER)) == ({}, {})
    st, mp = s.snapshot()
    assert {o.identity for o in OB.owed(st, mp, ROW)} == {"corp\\svc_mail"} and [o.facet for o in OB.owed(st, mp, lead)] == ["shell"]


def test_a_row_with_source_code_is_held_to_its_audits_findings_once_one_is_accepted(tmp_path):
    """The narrowed scan opens it at the pass after the verdict, on the row whose code was audited alone."""
    s = _store(tmp_path, ROW, OTHER)
    audited(s)
    for si, code in ((ROW, {"code": REPO}), (OTHER, {})):
        s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": si, "source": "engagement.yaml",
                 **code})
    c = Coord(s, corpus(tmp_path, {"host": [decl("audit-findings", when={"has": "source"})]}, live=["host"]))
    s.apply(finding_event(REPO, "sqli", "query-joined-from-input", draft="findings/app-sqli.md"))
    scan(c)
    assert _states(s, ROW) == {}
    s.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept"})
    scan(c)
    assert (_states(s, ROW), _states(s, OTHER)) == ({"host/audit-findings": FC.OPEN}, {})


# ---------------------------------------------------------------- the steps of an Active Directory domain

DOM = "corp.local"
DOMAIN_STEPS = {f"{d} {DOM}" for d in ("ad-methodology/directory-collected", "ad-methodology/delegation",
                                       "ad-methodology/gpo", "ad-methodology/lockout-policy",
                                       "adcs-methodology/templates")}
ACCOUNT_STEPS = {f"ad-methodology/acl-edges {DOM}/evidence/bob.pw"}


def _domain(tmp_path, dc_fact: str = f"domain={DOM}"):
    """ROW, a controller by its ports, and OTHER, a member whose map names the domain."""
    s = _store(tmp_path, ROW, OTHER)
    s.apply({"kind": "map.upsert_host", "host": ROW, "ports": ["88/tcp:kerberos-sec", "389/tcp:ldap"],
             "facts": [dc_fact], "run": "host-ports"})
    s.apply({"kind": "map.upsert_host", "host": OTHER, "ports": ["445/tcp:microsoft-ds", "3389/tcp:ms-wbt-server"],
             "facts": [f"domain={DOM}"]})
    return s


def _cred(s, on: Sequence[str] = (), **kw) -> None:
    """A credential, by default one named bob.pw, and the logins it did on the hosts `on`."""
    s.apply({"kind": "cred.set", "cred": "evidence/bob.pw", "type": "password", "found_on": OTHER, **kw})
    if on:
        s.apply(came_of(kw.get("cred", "evidence/bob.pw"), *on))


def _per_domain(s, si: str) -> dict[str, str]:
    return {k: v for k, v in _states(s, si).items() if k.split("/")[0] in ("ad-methodology", "adcs-methodology")}


@pytest.mark.parametrize("username", ("CORP\\bob", f"bob@{DOM}", f"{DOM.upper()}\\bob"))
def test_a_domains_steps_open_on_its_controller_once_an_account_of_it_works_on_a_member(tmp_path, username):
    s = _domain(tmp_path)
    c = Coord(s, CONTENT)
    scan(c)
    assert (_per_domain(s, ROW), _per_domain(s, OTHER)) == ({}, {})
    _cred(s, username=username, on=[OTHER])
    before = json.dumps([s.state["cred_approvals"], s.state["accounts"]])
    scan(c)
    assert (_per_domain(s, ROW), _per_domain(s, OTHER)) == (dict.fromkeys(DOMAIN_STEPS | ACCOUNT_STEPS, FC.OPEN), {})
    assert json.dumps([s.state["cred_approvals"], s.state["accounts"]]) == before
    assert s.verify()


@pytest.mark.parametrize("cred", (
    {"username": "bob", "on": [OTHER]},
    {"identity": {"name": "bob", "realm": "CORP", "kind": "local"}, "on": [OTHER]},
    {"username": "SALES\\bob", "on": [OTHER]},
    {"username": "CORP\\bob"},
    {"username": "bob", "on": [ROW]},
), ids=("no realm", "a local account", "another domain", "works nowhere", "the controller's own"))
def test_a_credential_that_is_no_working_account_of_the_domain_opens_none_of_its_steps(tmp_path, cred):
    s = _domain(tmp_path)
    _cred(s, **cred)
    scan(Coord(s, CONTENT))
    assert _per_domain(s, ROW) == {}


@pytest.mark.parametrize("fact", ("domain-joined=true", "domain=CORP"))
def test_a_fact_that_gives_no_dns_name_names_no_domain_until_the_directory_holds_it(tmp_path, fact):
    s = _domain(tmp_path, fact)
    _cred(s, username="CORP\\bob", on=[ROW])
    c = Coord(s, CONTENT)
    scan(c)
    assert _per_domain(s, ROW) == {}
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": ROW, "source": "engagement.yaml"})
    s.apply({"kind": "directory.upsert", "domain": DOM, "netbios": "CORP", "hosts": [ROW]})
    scan(c)
    assert _per_domain(s, ROW) == dict.fromkeys(DOMAIN_STEPS | ACCOUNT_STEPS, FC.OPEN)


def test_a_controller_whose_fact_says_more_than_the_name_is_a_controller_of_the_domain_it_begins_with(tmp_path):
    s = _domain(tmp_path, f"domain={DOM.upper()} (NetBIOS CORP), forest root; DC01.{DOM}")
    _cred(s, username="CORP\\bob", on=[OTHER])
    scan(Coord(s, CONTENT))
    assert _per_domain(s, ROW) == dict.fromkeys(DOMAIN_STEPS | ACCOUNT_STEPS, FC.OPEN)


@pytest.mark.parametrize(("name", "fact", "held", "declared", "of"), (
    (f"dc01.{DOM}", None, (DOM,), (), DOM),
    (f"dc01.{DOM}", None, (), (DOM,), DOM),
    (f"dc01.child.{DOM}", None, (f"child.{DOM}",), (DOM,), f"child.{DOM}"),
    (f"dc01.child.{DOM}", f"domain={DOM}", (f"child.{DOM}",), (), DOM),
    ("dc01.other.test", None, (DOM,), (DOM,), None),
), ids=("the directory holds it", "scope.in declares it", "the closest one", "its own fact first", "under neither"))
def test_a_controller_no_record_ties_to_a_domain_is_of_the_closest_known_one_over_its_name(tmp_path, name, fact, held,
                                                                                         declared, of):
    s = _store(tmp_path, ROW, OTHER)
    for value in declared:
        s.apply({"kind": "scope.add", "section": "in", "entry_kind": "ad_domain", "value": value,
                 "source": "engagement.yaml"})
    for value in held:
        s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": OTHER, "source": "engagement.yaml"})
        s.apply({"kind": "directory.upsert", "domain": value, "hosts": [OTHER]})
    s.apply({"kind": "map.upsert_host", "host": ROW, "hostnames": [name], "facts": [fact] if fact else [],
             "ports": ["88/tcp:kerberos-sec", "389/tcp:ldap"], "run": "host-ports"})
    s.apply({"kind": "map.upsert_host", "host": OTHER, "hostnames": [f"ws01.{DOM}"], "ports": ["445/tcp:microsoft-ds"]})
    c = Coord(s, corpus(tmp_path, {"dom": [decl("collect", per="domain")]}, live=["dom"]))
    scan(c)
    assert (_states(s, ROW), _states(s, OTHER)) == ({f"dom/collect {of}": FC.OPEN} if of else {}, {})


# ---------------------------------------------------------------- the narrowed scan against the whole one

def test_the_accounts_held_of_a_domain_are_asked_on_its_controller_one_step_a_credential_and_one_an_account_that_administers(tmp_path):
    """What a login said stays with the account it named, and an account whose name reads as a secret is told by no name."""
    s = _domain(tmp_path)
    c = Coord(s, corpus(tmp_path, {"dom": [decl("paths", per="account", at="directory", phase="post-exploitation")]},
                        live=["dom"]))

    def gained(cred: str, username: str) -> dict[str, str]:
        _cred(s, cred=cred, username=username, on=[OTHER])
        scan(c)
        assert _states(s, OTHER) == {}
        return {f["subject"]["key"]: f["subject"]["label"] for f in FC.of(row(s, ROW)) if f.get("state") != FC.WITHDRAWN}
    held = {f"{DOM}/evidence/bob.pw": f"{DOM}\\bob"}
    assert gained("evidence/bob.pw", "CORP\\bob") == held
    assert gained("evidence/bob.hash", f"Bob@{DOM}") == held                     # another way of the same account
    assert gained("evidence/eve.pw", "SALES\\eve") == held
    held[f"{DOM}/evidence/ada.pw"] = f"{DOM}\\ada"
    assert gained("evidence/ada.pw", f"ada@{DOM}") == held
    held[f"{DOM}/evidence/ada.pw"] += f", {DOM}\\zoe"
    assert gained("evidence/ada.pw", "CORP\\zoe") == held
    s.apply(came_of("evidence/ada.pw", OTHER, answer="admin", accounts=["zoe"], realm="CORP"))
    held |= {f"{DOM}/evidence/ada.pw": f"{DOM}\\ada", f"{DOM}/zoe": f"{DOM}\\zoe"}
    assert gained("evidence/cy.pw", "SALES\\cy") == held
    secret = "xK9mQ2vL8pR4tY7wN3bZ6cF1"
    s.apply(came_of("evidence/bob.pw", OTHER, accounts=[secret], realm="CORP"))
    held[f"{DOM}/evidence/bob.pw"] += ", account withheld"
    assert gained("evidence/cy.pw", "SALES\\cy") == held
    assert {v for k, v in _states(s, ROW).items()} == {FC.OPEN} and secret.lower() not in json.dumps(row(s, ROW)).lower() and s.verify()


@pytest.mark.parametrize("seed_", range(12))
def test_a_scan_of_the_rows_a_change_concerns_leaves_a_scan_of_all_rows_nothing_to_open(tmp_path, seed_):
    """Logins by address and by name, under a domain's names before and after the directory tells them, approvals, reviews and
    derived tokens, in any order: each is followed by the scan of its rows, which some of the time reads several at once."""
    s, decls = mk(tmp_path), [
        *(decl(f"{at or 'any'}-{right}", per="account", right=right, **({"at": at} if at else {}))
          for at, right in ((None, "logs-in"), ("host", "runs"), ("service", "administers"), ("directory", "logs-in"), ("directory", "runs"))),
        decl("kernel", phase="post-exploitation"), decl("cloud", phase="post-exploitation", right="logs-in"),
        decl("collect", per="domain", at="directory", when={"has": "account"})]
    content = corpus(tmp_path / "c", {"all": decls}, live=["all"])
    c, partial, often = Coord(s, content), list[int](), random.Random(seed_)
    real = CHK.dirty_rows

    def scanned(*a) -> set[str] | None:
        if (rows := real(*a)) is not None:
            partial.append(len(rows))
        return rows

    def each(_ev: dict, _actor: str | None, _applied: bool) -> None:
        if often.random() < 0.4:
            return
        head = None
        while head != (head := s.state["last_seq"]):
            scan(c)
        with s.borrowed() as (st, mp):
            missed = CHK.wanted(st, mp, CHK._held_to(cast(Any, c), st))
        assert (missed.events, missed.reopens) == ({}, [])
    with pytest.MonkeyPatch.context() as m:
        m.setattr(CHK, "dirty_rows", scanned)
        tally = random_run(s, seed_, 60, each, facets=True, logins=True)
    opened = {e["declared"].partition("/")[2].partition("-")[0] for e in s.log.events(kinds=("facet.open",)) if e["declared"].startswith("all/")}
    assert tally["login.seen"] > 5 and len(partial) > 20 and min(partial) < len(s.state["coverage"])
    assert {"any", "host", "kernel", "cloud"} <= opened and s.verify()


@pytest.mark.parametrize("type_", ("client", "lab"))
def test_the_rows_read_a_few_at_a_time_are_given_what_a_scan_of_all_rows_gives_them(tmp_path, monkeypatch, type_):
    d = random_ledger(tmp_path, 3, type_=type_, events=80, sessions=20)
    with EventStore(d) as s:
        s.apply_many([{"kind": "map.upsert_host", "host": h, "ports": ["80/tcp:http:nginx:1.18.0", "445/tcp:microsoft-ds"][:n % 3],
                       "facts": ["os=Ubuntu 22.04|nmap"]} for n, h in enumerate(HOSTS)], actor="coordinator")
        real, whole = CHK.wanted, list[CHK.Plan]()

        def wanted(st, mp, held_to, rows, tries) -> CHK.Plan:
            plan = real(st, mp, held_to, rows, tries)
            if rows is None:
                every = [r["scope_item"] for r in st["coverage"]]
                parts = [real(st, mp, held_to, {*every[n:n + 7]}, tries) for n in range(0, len(every), 7)]
                assert plan == CHK.Plan({si: evs for x in parts for si, evs in x.events.items()},
                                        {si: n for x in parts for si, n in x.left.items()}, [ev for x in parts for ev in x.reopens])
                whole.append(plan)
            return plan
        monkeypatch.setattr(CHK, "wanted", wanted)
        scan(Coord(s, CONTENT))
        assert sum(map(len, whole[0].events.values())) > 100


def _closed_controller(tmp_path):
    """The shipped content, and ROW a controller that closed with its step about CORP\\bob."""
    s = _domain(tmp_path)
    c = Coord(s, CONTENT)
    _cred(s, username="CORP\\bob", on=[OTHER])
    scan(c)
    _shuts(s, ROW)
    return s, c


def _paths(s) -> set[str]:
    """The accounts whose paths ROW holds an open step about."""
    return {k for k, state in _of(s, "ad-methodology/acl-edges").items() if state == FC.OPEN}


def test_a_closed_controller_reopens_once_for_the_accounts_of_its_domain_won_on_a_member_and_asks_the_paths_of_each(tmp_path):
    s, c = _closed_controller(tmp_path)
    _cred(s, cred="evidence/bob.hash", username=f"Bob@{DOM}", on=[OTHER])
    _cred(s, cred="evidence/eve.pw", username="SALES\\eve", on=[OTHER])
    scan(c)
    assert _reopened(s) == [] and row(s, ROW)["state"] == "covered"      # an account it had a step about, and another domain's
    for name in ("ada", "cy"):
        _cred(s, cred=f"evidence/{name}.pw", username=f"CORP\\{name}", on=[OTHER])
    scan(c)
    assert _reopened(s) == [(ROW, "account", f"{DOM}/evidence/ada.pw")]
    assert _paths(s) == {f"{DOM}/evidence/{name}.pw" for name in ("bob", "ada", "cy")}
    assert on_a_line(SP.spawn_brief(*s.snapshot(), ROW, "handler"), f"{DOM}/evidence/ada.pw", "won after it closed")
    _shuts(s, ROW)
    scan(c)
    assert len(_reopened(s)) == 1 and row(s, ROW)["state"] == "covered" and s.verify()


def test_an_account_recorded_without_its_domain_opens_its_step_and_reopens_the_controller_once_a_login_shows_it(tmp_path):
    s, c = _closed_controller(tmp_path)
    _cred(s, cred="evidence/frank.pw", username="frank", on=[OTHER])
    s.apply(came_of("evidence/frank.pw", OTHER, answer="refused", accounts=["frank"], realm="CORP"))
    scan(c)
    assert _reopened(s) == [] and _paths(s) == {f"{DOM}/evidence/bob.pw"}
    s.apply(came_of("evidence/frank.pw", OTHER, accounts=["frank"], realm="CORP"))
    scan(c)
    assert _reopened(s) == [(ROW, "account", f"{DOM}/evidence/frank.pw")] and f"{DOM}/evidence/frank.pw" in _paths(s)
    _shuts(s, ROW)
    scan(c)
    assert len(_reopened(s)) == 1 and row(s, ROW)["state"] == "covered" and s.verify()


def test_a_guest_session_on_a_member_opens_no_step_of_the_domain_and_reopens_no_controller(tmp_path):
    s, c = _closed_controller(tmp_path)
    before = _states(s, ROW)

    def printed(said: str, mark: str = "") -> None:
        s.apply_many(ingest(f"SMB   {OTHER}   445   FILES   [+] {DOM}\\{said} {mark}\n", "nxc-logins"))
        scan(c)
    printed("guest: (Guest)")
    printed("ada:Winter2026!")                      # what no recorded credential did
    assert _reopened(s) == [] and _states(s, ROW) == before
    printed("ada:Winter2026!", "(Pwn3d!)")
    assert _reopened(s) == [(ROW, "account", f"{DOM}/ada")]


HEX = "9f86d081884c7d659a2feaa0c55ad015"
COMMIT = f"1.22.0+{HEX}a3bf4f1b"                             # a version that holds the commit it was built from
HELD_BACK = {               # a subject whose key reads as a secret, its label by owner, and one beside it whose key does not:
                            # a client's map takes no version that reads as a secret
    "a machine's account beside its domain": (
        {"at": "directory"}, _maps(ports=["88/tcp:kerberos-sec", "389/tcp:ldap"], facts=["domain=corp.internal"]),
        [{"kind": "login.seen", "realm": "corp.internal", "service": "smb",
          "answers": {"admin": {OTHER: ["DESKTOP-AB1C2D3$", "bob"]}}}],
        "corp.internal/sha256:", {"client": "corp.internal\\DESKTOP-AB1C2D3$", "lab": "corp.internal\\DESKTOP-AB1C2D3$"},
        "corp.internal/bob"),
    "an account named like a hash": (
        {}, _maps(ports=["22/tcp:ssh"]),
        [{"kind": "login.seen", "realm": ROW, "service": "ssh", "answers": {"admin": {ROW: [HEX, "bob"]}}}],
        "sha256:", {"client": "account withheld", "lab": "account withheld"}, "bob"),
    "a web session's file": (
        {}, _maps(ports=["443/tcp:https:nginx:1.26.2"]),
        [ev for ref in ("loot/web01-Qx7Zp2Lm9Vt4Kd8s", "loot/ann.txt") for ev in (_recorded(ref, None), came_of(ref, ROW))],
        "sha256:", {"client": "account withheld", "lab": "loot/web01-Qx7Zp2Lm9Vt4Kd8s"}, "loot/ann.txt"),
    "a product built from a commit": (
        {"per": "product"}, _maps(ports=[f"3000/tcp:http:Gitea:{COMMIT}", "80/tcp:http:nginx:1.26.2"]), [_maps()],
        "sha256:", {"lab": f"Gitea {COMMIT}"}, "nginx 1.26.2"),
}


@pytest.mark.parametrize(("case", "owner"), [(case, owner) for case, x in HELD_BACK.items() for owner in x[4]])
def test_a_subject_that_reads_as_a_secret_holds_back_no_other_step_of_its_row_and_is_withheld_where_secrets_are_gated(
        tmp_path, case, owner):
    """Its own step opens under a digest, once, and every other key keeps its form. An account's name is withheld on every
    engagement, any other label only where the owner gates secrets."""
    asks, maps, shown, digest, labels, beside = HELD_BACK[case]
    s = seed(mk(tmp_path, owner, "supervised"), ROW, OTHER)
    s.apply(maps)
    s.apply_many(shown)
    c = Coord(s, corpus(tmp_path, {"host": [decl("about", **{"per": "account", "phase": "post-exploitation", **asks}), decl("port", per="port"),
                                            decl("whole")]}, live=["host"]))
    scan(c)
    steps = _states(s, ROW)
    assert {"host/whole", f"host/about {beside}", *(f"host/port {p.partition(':')[0]}" for p in maps["ports"])} < steps.keys(), c.lines
    [(key, told)] = [(f["subject"]["key"], f["subject"]["label"]) for f in FC.of(row(s, ROW)) if "sha256:" in f["subject"]["key"]]
    assert key.startswith(digest) and told == labels[owner]
    s.apply_many(shown)
    scan(c)
    assert _states(s, ROW) == steps and s.verify()


def test_a_labs_product_whose_version_holds_a_commit_is_named_to_its_lookup_and_its_session_and_its_step_closes(tmp_path):
    """Its closed host, reopened by the product, says which one it was."""
    s = seed(mk(tmp_path), ROW, OTHER)
    c = Coord(s, CONTENT)
    s.apply(_maps(ports=["80/tcp:http:nginx:1.26.2"]))
    scan(c)
    _shuts(s, ROW)
    s.apply(_maps(ports=[f"3000/tcp:http:Gitea:{COMMIT}"]))
    scan(c)
    assert on_a_line(SP.spawn_brief(*s.snapshot(), ROW, "handler"), f"Gitea {COMMIT}", "found on it after it closed")
    [step] = [f for f in FC.open_research(s.state, ROW) if f["subject"]["label"].startswith("Gitea")]
    assert f"  P1: Gitea {COMMIT}" in H.cve_brief(*s.snapshot(), ROW, HS.listed([step])).splitlines()
    looked(s, ROW, [step["id"]])
    assert FC.label_state(s.state, ROW, step["id"]) == FC.CLOSED


def test_a_domain_whose_name_reads_as_a_secret_keeps_its_steps_and_the_record_that_closes_one(tmp_path):
    """A key too long for a step is told by its digest too, so two that begin alike stay two."""
    domain = "d-9f86d081884c7d659a2feaa0.example"
    s = seed(mk(tmp_path), ROW, OTHER)
    s.apply(_maps(ports=["88/tcp:kerberos-sec", "389/tcp:ldap"], facts=[f"domain={domain}"]))
    long = [f"loot/{'a/' * 100}{n}.txt" for n in (1, 2)]
    s.apply_many([ev for ref in long for ev in (_recorded(ref, None), came_of(ref, ROW))])
    s.apply(came_of(long[0], OTHER, accounts=["bob"], realm=domain))
    c = Coord(s, corpus(tmp_path, {"dom": [decl("collect", per="domain", when={"has": "account"}, at="directory", closes={"record": "directory"}),
                                           decl("use", per="account")]}, live=["dom"]))
    scan(c)
    states = _states(s, ROW)
    assert sorted(k.partition(":")[0] for k in states) == ["dom/collect sha256", "dom/use sha256", "dom/use sha256"]
    s.apply({"kind": "directory.upsert", "domain": domain, "hosts": [ROW], "users": [{"name": "bob"}], "groups": [{"name": "staff"}]})
    assert [v for k, v in _states(s, ROW).items() if "collect" in k] == [FC.CLOSED]


@pytest.mark.parametrize("works_on", ([[OTHER, ROW]], [[OTHER], [ROW]], [[ROW], [OTHER]]),
                         ids=("one pass", "the member first", "the controller first"))
def test_an_account_that_works_on_a_member_and_on_the_closed_controller_reopens_it_once(tmp_path, works_on):
    s, c = _closed_controller(tmp_path)
    for hosts in works_on:
        _cred(s, cred="evidence/ada.pw", username="CORP\\ada", on=hosts)
        scan(c)
    assert [why for _, why, _ in _reopened(s)] == ["account"] and f"{DOM}/evidence/ada.pw" in _paths(s)
    assert _of(s, "internal-methodology/reuse-tried") == {"evidence/ada.pw": FC.OPEN}
    _shuts(s, ROW)
    scan(c)
    assert len(_reopened(s)) == 1 and row(s, ROW)["state"] == "covered"


@pytest.mark.parametrize("word", (LC.keep_closed_event(ROW), LC.defer_event(ROW, "out of hours")),
                         ids=("kept closed", "set aside"))
def test_an_account_won_later_reopens_no_controller_the_operator_closed_or_set_aside(tmp_path, word):
    s, c = _closed_controller(tmp_path)
    s.apply(word, actor="operator")
    state = row(s, ROW)["state"]
    _cred(s, cred="evidence/ada.pw", username="CORP\\ada", on=[OTHER])
    scan(c)
    assert _reopened(s) == [] and row(s, ROW)["state"] == state


# ------------------------------------------------------------------------------- the certificate and the name of a host

def _of(s, declared: str) -> dict[str, str]:
    """The steps `declared` of ROW that are not withdrawn, by subject, with their state."""
    return {k.removeprefix(declared).strip(): v for k, v in _states(s, ROW).items() if k.split()[0] == declared and v != FC.WITHDRAWN}


def test_the_step_of_a_ports_certificate_is_closed_by_whatever_read_it_on_that_port_and_by_nothing_else(tmp_path):
    """A port whose certificate nothing read keeps its step; one that names nobody is read all the same. A UDP port is
    no web port and speaks no TLS the steps read."""
    s = _store(tmp_path, ROW)
    s.apply({"kind": "map.upsert_host", "host": ROW, "ports": ["443/tcp:https", "636/tcp:ldap", "993/tcp:imaps", "8443/tcp:https", "443/udp:https"],
             "facts": ["tls:443=issuer R11, subject-cn www.box.test|nmap", "tls:993=issuer Box|tlsx",
                       f"https://{ROW}:8443/=status 200, cert-issuer R11|httpx"]}, actor="coordinator")
    scan(Coord(s, CONTENT))
    assert _of(s, "web-recon/tls-names") == {"443/tcp": FC.CLOSED, "636/tcp": FC.OPEN, "993/tcp": FC.CLOSED, "8443/tcp": FC.CLOSED}
    assert _of(s, "web-recon/inputs-listed").keys() == {"443/tcp", "8443/tcp"}


def test_the_look_for_virtual_hosts_opens_once_the_map_holds_a_domain_of_the_host(tmp_path):
    s = _store(tmp_path, ROW)
    c = Coord(s, CONTENT)
    for facts, opens in (([], set()), (["redirect:80=http://box.test/|nmap"], {"80/tcp"})):
        s.apply({"kind": "map.upsert_host", "host": ROW, "ports": ["80/tcp:http:nginx", "22/tcp:ssh"], "facts": facts}, actor="coordinator")
        scan(c)
        assert _of(s, "web-recon/vhosts").keys() == opens


def test_a_build_a_service_tells_is_researched_and_the_exact_build_is_asked_of_who_got_in(tmp_path):
    """The step opens with the first account, and a build with no update revision leaves it open."""
    s = _scoped(_store(tmp_path, ROW), ROW)
    c = Coord(s, CONTENT)

    def exact() -> list[str]:
        scan(c)
        return [*_of(s, "internal-methodology/os-build").values()]
    s.apply({"kind": "map.upsert_host", "host": ROW, "os": "Windows", "facts": ["windows-build=17763|nmap"]}, actor="coordinator")
    assert exact() == [] and _researched(s) == ["os 17763"]
    as_worker(s, session_says("runs", ROW, accounts=["svc_mail"]), "worker:w1")
    assert exact() == [FC.OPEN]
    s.apply({"kind": "map.upsert_host", "host": ROW, "facts": ["os-build=10.0.17763.2114|ver"]}, actor="coordinator")
    assert exact() == [FC.CLOSED] and _researched(s) == ["os 17763.2114"]


# ---------------------------------------------------------------- the types of business object

OBJECT = "web-business-logic/object"


def test_a_web_host_is_asked_once_about_each_type_of_business_object_its_code_or_its_map_names(tmp_path):
    """A host that names no type, one with no web port and the repository get no step."""
    s = _store(tmp_path, ROW, OTHER, SHUT)
    audited(s)
    for si, code in ((ROW, {"code": REPO}), (OTHER, {}), (SHUT, {})):
        s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": si, "source": "engagement.yaml", **code})
    s.apply({"kind": "map.upsert_host", "host": ROW, "ports": ["80/tcp:http", "443/tcp:https"]}, actor="coordinator")
    s.apply({"kind": "map.upsert_host", "host": OTHER, "ports": ["80/tcp:http"]}, actor="coordinator")
    s.apply({"kind": "map.upsert_host", "host": SHUT, "ports": ["22/tcp:ssh"], "facts": ["object:order=named"]}, actor="coordinator")
    c = Coord(s, CONTENT)
    scan(c)
    scan(c)                                    # reads what the first wrote: the scout's record is the next one's alone
    assert _of(s, OBJECT) == {}
    helper_session(s, "scout", REPO, "code")
    as_worker(s, {"kind": "map.upsert_component", "component": "src/models", "scope_item": REPO,
                  "facts": ["object:order=named|models/order.py", "object:coupon=named|models/coupon.py"]}, "worker:code")
    scan(c)
    assert _of(s, OBJECT) == {"order": FC.OPEN, "coupon": FC.OPEN}
    as_worker(s, {"kind": "map.upsert_host", "host": ROW, "facts": [
        "object:order=created|POST /orders as alice", "object:coupon=named|/cart", "object:invoice=named|/invoices"]}, "worker:w1")
    scan(c)
    scan(c)
    assert _of(s, OBJECT) == {"order": FC.OPEN, "coupon": FC.OPEN, "invoice": FC.OPEN}
    assert [e for e in s.log.events(kinds=("facet.open",)) if e["scope_item"] != ROW and e["declared"] == OBJECT] == []
    assert len([e for e in s.log.events(kinds=("facet.open",)) if e["declared"] == OBJECT]) == 3 and s.verify()


def test_a_type_named_once_its_host_is_closed_opens_and_reopens_nothing(tmp_path):
    s = _store(tmp_path, ROW)
    s.apply({"kind": "map.upsert_host", "host": ROW, "ports": ["80/tcp:http"]}, actor="coordinator")
    ret(s, ROW, ending="handback")
    s.apply({"kind": "coverage.set", "scope_item": ROW, "state": "covered", "verdict": "clean"})
    c = Coord(s, corpus(tmp_path, {"logic": [decl("object", per="object", when={"web": True})]}, live=["logic"]))
    scan(c)
    s.apply({"kind": "map.upsert_host", "host": ROW, "facts": ["object:order=named"]}, actor="coordinator")
    scan(c)
    assert _states(s, ROW) == {} and row(s, ROW)["state"] == "covered"


HELD = "10.0.1.5"


def test_what_is_open_on_an_address_the_host_holds_is_the_rows_work_until_the_address_is_a_row(tmp_path):
    """Each address's port is a step of its own, closed by what was read at that address. A promotion of the address hands
    its steps over, and both rows are read again for it."""
    s = _store(tmp_path, ROW, OTHER)
    c = Coord(s, CONTENT)
    s.apply({"kind": "map.upsert_host", "host": ROW, "ports": ["443/tcp:https"], "addresses": [HELD]}, actor="coordinator")
    scan(c)
    assert _of(s, "web-recon/tls-names") == {"443/tcp": FC.OPEN}
    s.apply({"kind": "map.upsert_host", "host": HELD, "ports": ["443/tcp:https:nginx:1.26.2", "5432/tcp:postgresql"],
             "facts": ["tls:443=issuer R11, subject-cn inner.box.test|nmap"]}, actor="coordinator")
    scan(c)
    assert _of(s, "web-recon/tls-names") == {"443/tcp": FC.OPEN, f"{HELD}:443/tcp": FC.CLOSED}
    st, mp = s.snapshot()
    assert _of(s, "web-recon/inputs-listed").keys() == {"443/tcp", f"{HELD}:443/tcp"}
    assert RW.ports_in(ROW, RW.machine(st, mp, ROW), f"https://{HELD}:443/x") == {f"{HELD}:443/tcp"}
    assert RW.ports_in(ROW, RW.machine(st, mp, ROW), "443/tcp") == {"443/tcp"}
    s.apply({"kind": "map.upsert_host", "host": HELD, "scope_item": ROW}, actor="coordinator")     # as a session may record it
    scan(c)
    assert _of(s, "web-recon/tls-names") == {"443/tcp": FC.OPEN, f"{HELD}:443/tcp": FC.CLOSED}
    st, mp = s.snapshot()
    assert [x.trigger for x in TG.attachments(st, mp, (ROW,)) if "postgres" in x.trigger]
    brief = SP.spawn_brief(st, mp, ROW)
    assert f"surface: {ROW} " in brief and f"surface: {HELD} " in brief and "5432/tcp" in brief
    s.apply({"kind": "coverage.seed", "items": [HELD]})
    scan(c)
    assert _of(s, "web-recon/tls-names") == {"443/tcp": FC.OPEN}
    assert _of(s, "web-recon/inputs-listed").keys() == {"443/tcp"}
    assert "web-recon/inputs-listed 443/tcp" in _states(s, HELD) and s.verify()


def test_a_login_on_any_address_of_the_machine_opens_the_steps_of_its_rows_whenever_the_address_is_joined(tmp_path):
    """A second address that was a row before it was joined stays one, and each of the two gets the steps of the machine's
    accounts."""
    s = _scoped(_store(tmp_path, ROW, OTHER), ROW, OTHER)
    c = Coord(s, corpus(tmp_path, {"post": [decl("loot", per="account", right="runs", at="host", phase="post-exploitation")]}, live=["post"]))

    def opened(*records: dict) -> set[tuple[str, str]]:
        since = s.state["last_seq"]
        s.apply_many([*records], actor="coordinator")
        scan(c)
        return {(e["scope_item"], e["subject"]["key"]) for e in s.log.events(since, ("facet.open",))}

    def runs(account: str, host: str) -> dict:
        return came_of("loot/id_rsa", host, answer="runs", accounts=[account])

    def joins(address: str) -> dict:
        return {"kind": "map.upsert_host", "host": ROW, "addresses": [address]}
    s.apply({"kind": "cred.set", "cred": "loot/id_rsa", "type": "ssh-key", "found_on": OTHER})
    assert opened(joins(HELD)) == set() and opened(runs("noah", HELD)) == {(ROW, "noah")}
    assert opened(runs("mia", "10.0.1.6")) == set() and opened(joins("10.0.1.6")) == {(ROW, "mia")}
    assert opened(runs("ada", OTHER)) == {(OTHER, "ada")}
    assert opened(joins(OTHER)) == {(ROW, "ada"), (OTHER, "noah"), (OTHER, "mia")}
    assert opened(runs("eve", OTHER)) == {(ROW, "eve"), (OTHER, "eve")} and s.verify()
