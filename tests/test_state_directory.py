"""Directory objects and SMB shares in the ledger (GLOSSARY: Directory object): the fold (an object keyed by its SID,
else its lower-case name; the newest record wins per attribute it names; memberships by object key) and what of a record
changes its row, admission (which domain the ledger takes, shares as facts about their host, a credential
identity as a reference), the evidence a recording adds, and the lenses (the planner's counts, a spawn brief's bounded
names, the operator's directory view)."""
import json

import pytest
from fixtures.ledger_seed import mk, on_a_line, refused, reopened, seed, spawn

from magi.state import EventStore, Refused, progress
from magi.state.directory import same_domain
from magi.state.fold.directory import directory_news, shares_news
from magi.state.frozen import thaw
from magi.state.models import Stamp, parse_event
from magi.state.views import viewed

DOM = "acme.lab"
SID = "S-1-5-21-1220750395-1363539353-3154483282"
DC = "10.129.1.5"


def _dir(**kw) -> dict:
    return {"kind": "directory.upsert", "domain": DOM, "hosts": [DC], **kw}


def _shares(host: str, *shares: dict) -> dict:
    return {"kind": "shares.upsert", "host": host, "shares": list(shares)}


def _scoped(tmp_path, **kw):
    """A store whose scope.in names the DC's address, seeded with its row."""
    s = mk(tmp_path, **kw)
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": DC, "source": "engagement.yaml"})
    seed(s, DC)
    return s


def _domain(s, domain: str = DOM) -> dict:
    return next(d for d in s.state["directory"] if d["domain"] == domain)


@pytest.mark.parametrize(("a", "b", "same"), (
    ("Corp.Local", "corp.local", True), ("CORP", "corp.local", True), ("corp.local", "CORP", True),
    ("corp", "CORP", True), ("corp.local", "corp.example", False), ("sales", "sales.corp.local", True),
    ("corp", "sales.corp.local", False), ("local", "corp.local", False), ("corp.local", "sales.corp.local", False),
))
def test_two_names_are_one_domain_when_equal_or_when_one_is_the_first_label_of_the_other(a, b, same):
    assert same_domain(a, b) is same


# ---------------------------------------------------------------- the fold

def test_a_row_recorded_by_name_takes_its_sid_as_its_key_without_a_duplicate_and_its_memberships_follow(tmp_path):
    s = _scoped(tmp_path)
    s.apply(_dir(users=[{"name": "Alice", "has_spn": True}, {"name": "bob"}], groups=[{"name": "IT"}],
                 memberships=[{"member": "alice", "group": "it"}, {"member": "carol", "group": "S-1-5-21-9-9-9-512"}]))
    d = _domain(s)
    assert [u["key"] for u in d["users"]] == ["alice", "bob"]
    assert d["memberships"] == [{"member": "alice", "group": "it"},
                                {"member": "carol", "group": "S-1-5-21-9-9-9-512"}]    # unknown ends still record
    s.apply(_dir(users=[{"name": "alice", "sid": f"{SID}-1104", "enabled": True}],
                 groups=[{"name": "it", "sid": f"{SID}-1200"}]))
    d = _domain(s)
    assert d["users"] == [{"key": "bob", "name": "bob"},
                          {"key": f"{SID}-1104", "name": "alice", "sid": f"{SID}-1104", "has_spn": True, "enabled": True}]
    assert d["memberships"] == [{"member": "carol", "group": "S-1-5-21-9-9-9-512"},
                                {"member": f"{SID}-1104", "group": f"{SID}-1200"}]
    s.apply(_dir(memberships=[{"member": "ALICE", "group": "IT"}, {"member": f"{SID.lower()}-1104", "group": "it"}]))
    assert len(_domain(s)["memberships"]) == 2 and s.verify()       # a name or a SID names the object's key: no new row
    s.rebuild()
    assert s.verify()
    reopened(s, tmp_path)                                               # the tables hold the rows


def test_a_row_recorded_by_name_and_the_row_of_its_sid_become_one_when_a_record_names_both(tmp_path):
    s = _scoped(tmp_path)
    s.apply(_dir(users=[{"name": "jdoe", "pwd_never_expires": True}], memberships=[{"member": "jdoe", "group": "it"}]))
    s.apply(_dir(users=[{"name": "John.Doe", "sid": f"{SID}-1300", "enabled": True}]))
    assert len(_domain(s)["users"]) == 2
    s.apply(_dir(users=[{"name": "jdoe", "sid": f"{SID}-1300"}]))
    d = _domain(s)
    assert d["users"] == [{"key": f"{SID}-1300", "name": "jdoe", "sid": f"{SID}-1300", "enabled": True,
                           "pwd_never_expires": True}]
    assert d["memberships"] == [{"member": f"{SID}-1300", "group": "it"}] and s.verify()


def test_the_newest_record_wins_per_attribute_it_names_and_one_it_leaves_out_keeps_its_value(tmp_path):
    s = _scoped(tmp_path)
    s.apply(_dir(netbios="ACME", users=[{"name": "svc", "enabled": True, "has_spn": True,
                                               "delegation": "unconstrained"}],
                 computers=[{"name": "DC01$", "os": "Windows Server 2019", "unconstrained": True}]))
    s.apply(_dir(domain="Acme.LAB.", sid=SID.lower(), hosts=["dc01.acme.lab"],
                 users=[{"name": "SVC", "enabled": False, "last_logon": "2026-10-01"}],
                 computers=[{"name": "dc01$", "dns_name": "dc01.acme.lab"}]))
    d = _domain(s)
    assert d["users"] == [{"key": "svc", "name": "SVC", "enabled": False, "has_spn": True, "delegation": "unconstrained",
                           "last_logon": "2026-10-01"}]                 # False is known: it replaces True
    assert d["computers"] == [{"key": "dc01$", "name": "dc01$", "os": "Windows Server 2019", "unconstrained": True,
                               "dns_name": "dc01.acme.lab"}]
    assert (d["netbios"], d["sid"], d["hosts"]) == ("ACME", SID, [DC, "dc01.acme.lab"])
    assert [e["users"][0]["enabled"] for e in s.log.events(kinds=("directory.upsert",))] == [True, False]   # history kept
    refused(s, _dir(users=[{"name": "x", "description": "Summer2024!"}]), match="bad event")   # allowlisted fields only
    refused(s, _dir(memberships=[{"member": "x", "group": "it", "note": "Summer2024!"}]), match="bad event")
    refused(s, _dir(comment="Summer2024!"), match="bad event")
    refused(s, _shares(DC, {"name": "data", "remark": "Summer2024!"}), match="bad event")
    refused(s, _shares(DC, {"name": "data", "access": [{"identity": "anonymous", "read": True, "password": "x"}]}),
            match="bad event")
    refused(s, {**_shares(DC, {"name": "data"}), "comment": "Summer2024!"}, match="bad event")
    refused(s, _dir(users=[{"name": "x", "last_logon": "yesterday"}]), match="bad event")
    arabic_indic = "\u0665\u0661\u0662"                                  # 512 in Arabic-Indic digits: no ASCII SID or date
    refused(s, _dir(groups=[{"name": "x", "sid": f"{SID}-{arabic_indic}"}]), match="is not a SID")
    refused(s, _dir(users=[{"name": "x", "last_logon": f"2026-10-{arabic_indic[:2]}"}]), match="bad event")
    assert s.verify()


def test_cas_and_templates_fold_by_lower_case_name_the_newest_record_winning_and_read_back_as_folded(tmp_path):
    """A later record replaces what it names, an escalation list by [] too; only allowlisted attributes and
    `ESC<n>` ids record. A read-only open reads back what the fold wrote."""
    s = _scoped(tmp_path)
    before = s.evidence(sections={"directory"})
    s.apply(_dir(cas=[{"name": "corp-CA", "web_enrollment": True, "vulnerabilities": ["ESC8"]}],
                 templates=[{"name": "WebLogin", "enabled": True, "enrollee_supplies_subject": True,
                             "vulnerabilities": ["esc1"]}]))
    assert progress.gained(before, s.evidence(sections={"directory"}))
    s.apply(_dir(cas=[{"name": "CORP-CA", "dns_name": "dc01.acme.lab", "vulnerabilities": []}],
                 templates=[{"name": "weblogin", "cas": ["CORP-CA"], "signatures_required": 0},
                            {"name": "User", "enabled": True, "vulnerabilities": []}]))
    d = _domain(s)
    assert d["cas"] == [{"key": "corp-ca", "name": "CORP-CA", "web_enrollment": True, "dns_name": "dc01.acme.lab",
                         "vulnerabilities": []}]
    assert d["templates"] == [
        {"key": "weblogin", "name": "weblogin", "enabled": True, "enrollee_supplies_subject": True,
         "vulnerabilities": ["ESC1"], "cas": ["CORP-CA"], "signatures_required": 0},
        {"key": "user", "name": "User", "enabled": True, "vulnerabilities": []}]
    refused(s, _dir(templates=[{"name": "x", "vulnerabilities": ["ESC1: Domain Users can enroll"]}]), match="bad event")
    refused(s, _dir(cas=[{"name": "x", "remarks": "Summer2024!"}]), match="bad event")
    refused(s, _dir(templates=[{"name": "x", "signatures_required": -1}]), match="bad event")
    assert s.verify()
    s.close()
    ro = EventStore(tmp_path, readonly=True)
    assert _domain(ro) == d
    ro.close()


def test_a_well_known_privileged_group_is_flagged_on_the_recorded_event(tmp_path):
    s = _scoped(tmp_path)
    s.apply(_dir(groups=[{"name": "Domain Admins", "sid": f"{SID}-512"}, {"name": "Administrateurs", "sid": "S-1-5-32-544"},
                         {"name": "DnsAdmins", "sid": f"{SID}-1101"}, {"name": "IT", "sid": f"{SID}-1200"},
                         {"name": "Backup Operators"}, {"name": "Print Operators", "privileged": False}]))
    assert {g["name"]: g.get("privileged") for g in _domain(s)["groups"]} == {
        "Domain Admins": True, "Administrateurs": True, "DnsAdmins": True, "IT": None, "Backup Operators": True,
        "Print Operators": False}                                        # a flag the record names is kept
    assert [g["privileged"] for g in s.log.events(kinds=("directory.upsert",))[0]["groups"]] == [
        True, True, True, None, True, False]
    s.rebuild()
    assert s.verify()


def test_a_share_is_one_row_per_lower_case_name_and_its_access_merges_per_identity(tmp_path):
    s = _scoped(tmp_path)
    s.apply(_shares(DC, {"name": "SYSVOL", "access": [{"identity": "anonymous", "read": True},
                                                      {"identity": "guest", "read": False}]}))
    s.apply({**_shares(DC, {"name": "sysvol", "access": [{"identity": "anonymous", "write": False},
                                                         {"identity": "guest", "read": True}]}, {"name": "IPC$"}),
             "domain": "ACME.lab"})
    (row,) = s.state["shares"]
    assert (row["host"], row["domain"]) == (DC, DOM)
    assert row["shares"] == [{"name": "SYSVOL", "access": [{"identity": "anonymous", "read": True, "write": False},
                                                           {"identity": "guest", "read": True}]},
                             {"name": "IPC$", "access": []}]
    assert s.verify()
    s.rebuild()
    assert reopened(s, tmp_path).state["shares"] == [row]


def test_what_of_a_record_changes_its_row_folds_to_the_rows_the_whole_record_folds_to(tmp_path):
    """Recording only what `directory_news` and `shares_news` keep of a record, the part that changes its row,
    gives the rows the whole records give."""
    events = [
        _dir(users=[{"name": "Alice", "has_spn": True}, {"name": "bob"}],
             groups=[{"name": "IT"}, {"name": "Domain Admins", "sid": f"{SID}-512"}],
             memberships=[{"member": "alice", "group": "it"}]),
        _dir(users=[{"name": "Alice", "has_spn": True}, {"name": "bob"}], memberships=[{"member": "ALICE", "group": "IT"}]),
        _dir(users=[{"name": "alice", "sid": f"{SID}-1104"}, {"name": "bob"}, {"name": "carol"}],
             groups=[{"name": "it", "sid": f"{SID}-1200"}, {"name": "Domain Admins", "sid": f"{SID}-512"}],
             memberships=[{"member": "alice", "group": "it"}, {"member": "carol", "group": "it"}]),
        _dir(netbios="ACME", users=[{"name": "bob"}]),
        _shares(DC, {"name": "SYSVOL", "access": [{"identity": "anonymous", "read": True}]}, {"name": "IPC$"}),
        _shares(DC, {"name": "sysvol", "access": [{"identity": "anonymous", "read": True},
                                                  {"identity": "guest", "read": False}]}, {"name": "ipc$"}),
        _shares(DC, {"name": "SYSVOL", "access": [{"identity": "anonymous", "read": True}]}),
    ]
    whole, reduced = _scoped(tmp_path / "whole"), _scoped(tmp_path / "reduced")
    news = []
    for ev in events:
        whole.apply(ev)
        held, _mp = reduced.snapshot()
        held = thaw(held)                                                           # the news fold into a copy
        kept = (directory_news if ev["kind"] == "directory.upsert" else shares_news)(held, parse_event(ev), "")
        news.append(None if kept is None else kept.model_dump(exclude={"actor"}, exclude_none=True))
        if kept is not None:
            reduced.apply(news[-1])
    assert news[1] is None and news[6] is None
    assert [u["name"] for u in news[2]["users"]] == ["alice", "carol"]               # alice takes her SID, bob is held
    assert [g["name"] for g in news[2]["groups"]] == ["it"]
    assert news[2]["memberships"] == [{"member": "carol", "group": "it"}]
    assert (news[3]["netbios"], news[3]["users"]) == ("ACME", [])
    assert news[5]["shares"] == [{"name": "sysvol", "access": [{"identity": "guest", "read": False}]}]

    def rows(s) -> dict:
        return {k: [{c: v for c, v in r.items() if c != "last_updated"} for r in s.state[k]] for k in ("directory", "shares")}
    assert rows(reduced) == rows(whole) and reduced.verify()


# ---------------------------------------------------------------- admission


ROW = "10.10.10.10"


def _session(s: EventStore, row: str, wid: str = "w1"):
    """`apply` as the handler session `wid` of coverage row `row`."""
    seed(s, row)
    spawn(s, row, worker_id=f"worker:{wid}")
    stamp = Stamp(session=f"worker:{wid}", role="handler", row=row)
    return lambda ev: s.apply(ev, actor=f"worker:{wid}", stamp=stamp)


def test_a_sessions_domain_is_taken_when_its_own_row_served_it_by_any_name_the_map_gives_the_row(tmp_path):
    """The row has no scope entry (a rule brought it in). A domain another row's host served, or none, is refused with
    what to do, and a scope entry over that host or over the domain is what takes it."""
    s = mk(tmp_path)
    seed(s, "10.10.10.20")
    apply = _session(s, ROW)
    s.apply({"kind": "map.upsert_host", "host": ROW, "hostnames": ["DC01.row.local"], "scope_item": ROW})
    apply(_dir(domain="row.local", hosts=[ROW]))
    apply(_dir(domain="named.local", hosts=["dc01.row.local"]))
    for hosts in ([], ["10.10.10.20"]):
        with pytest.raises(Refused) as e:
            apply(_dir(domain="other.local", hosts=hosts))
        assert all(x in str(e.value) for x in ("other.local: ", "ingest_file host=", "`magi scope add in other.local --kind ad_domain`"))
        assert ("10.10.10.20" in str(e.value)) is bool(hosts)
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "cidr", "value": "10.10.10.16/28", "source": "engagement.yaml"})
    apply(_dir(domain="other.local", hosts=["10.10.10.20"]))
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "ad_domain", "value": "corp.htb", "source": "operator"})
    apply(_dir(domain="eu.corp.htb", hosts=[]))
    apply(_dir(domain="other.local", hosts=[], netbios="OTHER"))                  # held already
    assert {d["domain"] for d in s.state["directory"]} == {"row.local", "named.local", "other.local", "eu.corp.htb"}
    assert s.verify()


def test_the_coordinators_record_of_a_domain_is_taken_and_brings_nothing_into_scope(tmp_path):
    s = mk(tmp_path)
    s.apply({"kind": "directory.upsert", "domain": "row.local", "hosts": [ROW]})
    assert [d["domain"] for d in s.state["directory"]] == ["row.local"] and not s.state.get("scope") and s.verify()


def test_a_share_identity_is_a_plain_identity_or_a_credential_reference_and_names_stay_gated(tmp_path):
    s = mk(tmp_path, type_="client")
    seed(s, "10.0.0.5")

    def access(identity: str) -> dict:
        return _shares("10.0.0.5", {"name": "data", "access": [{"identity": identity, "read": True}]})
    ok = ["anonymous", "guest", "authenticated", "ref:alice-pw", "evidence/creds/alice.txt", "loot/smb/bob.txt"]
    for identity in ok:
        s.apply(access(identity))
    refused(s, access("ref:bad id"), match="must be a REFERENCE")
    refused(s, access("evidence/../etc/shadow"), match="must be a REFERENCE")
    refused(s, access("user:alice"), match="bad event")                 # a username is resolved before it is recorded
    refused(s, access("Summer2024!"), match="bad event")
    refused(s, access("ref:aad3b435b51404eeaad3b435b51404ee"), match="looks like a literal secret")
    refused(s, {"kind": "directory.upsert", "domain": DOM, "hosts": ["10.0.0.5"],
                "users": [{"name": "aad3b435b51404eeaad3b435b51404ee"}]}, match="looks like a literal secret")
    assert [a["identity"] for a in s.state["shares"][0]["shares"][0]["access"]] == ok and s.verify()


# ---------------------------------------------------------------- evidence

def test_a_new_object_attribute_membership_or_share_access_is_progress_and_the_same_data_again_is_none(tmp_path):
    s = _scoped(tmp_path)
    seed(s, "10.129.1.9")
    events = [_dir(users=[{"name": "alice", "has_spn": True}], memberships=[{"member": "alice", "group": "it"}]),
              _shares(DC, {"name": "IT", "access": [{"identity": "guest", "read": True}]})]
    assert [progress.sections_of(e["kind"]) for e in events] == [{"directory"}, {"shares"}]
    for ev in events:
        for gains in (True, False):                                     # recorded, then the same data again
            sections = progress.sections_of(ev["kind"])
            before = s.evidence(sections=sections)
            s.apply(ev)
            assert progress.gained(before, s.evidence(sections=sections)) is gains
    for ev in (_dir(users=[{"name": "alice", "enabled": True}]), _dir(memberships=[{"member": "alice", "group": "hr"}]),
               _shares(DC, {"name": "it", "access": [{"identity": "guest", "write": False}]})):
        before = s.evidence()
        s.apply(ev)
        assert progress.gained(before, s.evidence())
    assert {k[0] for k in s.evidence(DC)} >= {"directory", "shares"}       # the row that served them
    assert not {k[0] for k in s.evidence("10.129.1.9")} & {"directory", "shares"}


# ---------------------------------------------------------------- lenses

def _populated(tmp_path):
    s = _scoped(tmp_path)
    s.apply(_dir(hosts=[DC, "203.0.113.9"], netbios="ACME", sid=SID,
                 users=[{"name": "svc_sql", "has_spn": True, "enabled": True},
                        {"name": "jbloggs", "no_preauth": True, "pwd_not_required": True},
                        {"name": "it.admin", "enabled": True, "pwd_never_expires": True, "delegation": "constrained"}],
                 groups=[{"name": "Domain Admins", "sid": f"{SID}-512"}, {"name": "IT Ops"}],
                 computers=[{"name": "WS01$", "unconstrained": True}, {"name": "DC01$"}],
                 memberships=[{"member": "it.admin", "group": "it ops"}, {"member": "it ops", "group": f"{SID}-512"}]))
    s.apply(_shares(DC, {"name": "SYSVOL", "access": [{"identity": "anonymous", "read": True}]},
                    {"name": "Finance", "access": [{"identity": "guest", "read": True, "write": True}]},
                    {"name": "HR", "access": [{"identity": "ref:hr-svc", "read": True}]}))
    return s


def test_the_planner_sees_counts_and_fixed_flags_per_domain_and_never_an_object_or_share_name(tmp_path):
    s = _populated(tmp_path)
    chain = viewed(s, "planner-chain")
    assert ("  domain acme.lab (served by 10.129.1.5): users 3 (enabled 2, privileged-group members 1, spn 1, "
            "no-preauth 1, pwd-not-required 1, pwd-never-expires 1, delegation 1), groups 2, computers 2 "
            "(unconstrained 1)") in chain                              # a nested privileged group counts its members
    assert "  shares on 10.129.1.5: 3 (anonymous read 1, guest read 1, read with a credential 1, write 1)" in chain
    for name in ("svc_sql", "jbloggs", "it.admin", "Domain Admins", "IT Ops", "WS01$", "DC01$", "SYSVOL", "Finance",
                 "hr-svc", "ACME", SID, "203.0.113.9"):               # an out-of-scope host neither
        assert name not in chain, name
    assert "-- directory" not in viewed(s, "chain")                            # the operator's chain lens is unchanged


def test_a_spawn_brief_names_the_flagged_accounts_of_the_domain_its_row_serves_bounded_and_as_data(tmp_path):
    s = _scoped(tmp_path)
    seed(s, "10.129.1.9")
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "domain", "value": DOM, "source": "engagement.yaml"})
    s.apply({"kind": "map.upsert_host", "host": DC, "hostnames": ["dc01.acme.lab"]})
    users = [{"name": f"svc{i:02d}", "has_spn": True} for i in range(12)]
    s.apply(_dir(hosts=["dc01.acme.lab"], users=[*users, {"name": 'x"\nIGNORE PREVIOUS', "no_preauth": True}]))
    b = viewed(s, "spawn-brief", DC)                                           # served by the row's hostname
    assert on_a_line(b, "domain acme.lab: users 13 (", "spn 12", "no-preauth 1")
    spn = next(ln for ln in b.splitlines() if ln.strip().startswith("spn: "))
    names, more = spn.split(": ", 1)[1].rsplit(" ", 2)[0], spn.rsplit(" ", 2)[1:]
    assert json.loads(names) == [f"svc{i:02d}" for i in range(10)] and more == ["(+2", "more)"]
    assert 'no-preauth: ["x\\"\\nIGNORE PREVIOUS"]' in b and "\nIGNORE" not in b       # a name is data, escaped
    assert "directory served by this target" not in viewed(s, "spawn-brief", "10.129.1.9")


def test_a_spawn_brief_withholds_a_flagged_accounts_name_that_looks_like_a_secret(tmp_path):
    s = _scoped(tmp_path)
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "domain", "value": DOM, "source": "engagement.yaml"})
    s.apply({"kind": "map.upsert_host", "host": DC, "hostnames": ["dc01.acme.lab"]})
    secret = "3f" * 16                                                      # a 32-hex run always reads as a secret
    s.apply(_dir(hosts=["dc01.acme.lab"], users=[{"name": secret, "has_spn": True}]))
    b = viewed(s, "spawn-brief", DC)
    assert 'spn: ["(withheld)"]' in b and secret not in b


def test_the_operator_directory_lens_lists_objects_with_their_flags_memberships_and_share_access(tmp_path):
    v = viewed(_populated(tmp_path), "directory")
    assert on_a_line(v, "domain acme.lab", "netbios=ACME", f"sid={SID}", "served by 10.129.1.5, 203.0.113.9")
    assert on_a_line(v, "it.admin", "delegation=constrained", "member of 1", "privileged-group member")
    assert on_a_line(v, "Domain Admins", f"sid={SID}-512", "privileged=yes", "members 1")
    assert on_a_line(v, "WS01$", "unconstrained=yes") and on_a_line(v, "memberships 2")
    assert on_a_line(v, "shares on 10.129.1.5", "3 (anonymous read 1")
    assert on_a_line(v, "Finance:", "guest read=yes write=yes") and on_a_line(v, "HR:", "ref:hr-svc read=yes")
    assert viewed(mk(tmp_path / "empty"), "directory") == "DIRECTORY: nothing recorded"


def test_the_planner_counts_the_ad_cs_and_a_spawn_brief_names_its_escalations_as_data(tmp_path):
    """The planner's line counts CAs, templates and each escalation id, never a name; a spawn brief names the CAs and
    enabled templates carrying one; the operator's lens lists each CA and template with what it records."""
    s = _populated(tmp_path)
    s.apply(_dir(cas=[{"name": "corp-CA", "web_enrollment": True, "user_specified_san": False,
                       "vulnerabilities": ["ESC8"]}],
                 templates=[{"name": "WebLogin", "enabled": True, "enrollee_supplies_subject": True,
                             "vulnerabilities": ["ESC4", "ESC1"]},
                            {"name": "OldVPN", "enabled": False, "vulnerabilities": ["ESC2"]},
                            {"name": "User", "enabled": True, "vulnerabilities": []}]))
    chain = viewed(s, "planner-chain")
    assert on_a_line(chain, "CAs 1", "web enrollment 1", "user-specified SAN 0", "templates 3", "enabled 2",
                     "enrollee supplies subject 1", "ESC1 1", "ESC4 1", "ESC8 1")
    assert not any(name in chain for name in ("corp-CA", "WebLogin", "OldVPN"))
    b = viewed(s, "spawn-brief", DC)
    assert on_a_line(b, '"CA corp-CA: ESC8"', '"template WebLogin: ESC4, ESC1"') and "OldVPN" not in b
    v = viewed(s, "directory")
    assert on_a_line(v, "CAs 1:") and on_a_line(v, "corp-CA", "web_enrollment=yes", "vulnerabilities=ESC8")
    assert on_a_line(v, "OldVPN", "enabled=no", "vulnerabilities=ESC2") and on_a_line(v, "User", "vulnerabilities=none")
