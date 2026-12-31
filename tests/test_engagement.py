import fcntl
import os
import re
import threading

import pytest
from fixtures.coordinator import scope_values
from fixtures.engyaml import (
    amend_engagement,
    doc_of,
    edit_doc,
    engagement_model,
    new_engagement,
    set_scope,
    text_of,
)
from fixtures.frozen import frozen_cfg
from fixtures.perms import mode_of as _mode
from fixtures.profiles import profiles
from fixtures.scope import scope_check
from fixtures.worker import scaffolded
from pydantic import ValidationError

from magi.config.defaults import BUDGETS
from magi.engagement import intake as IN
from magi.engagement import loader as LD
from magi.engagement.intake import BriefIntake, apply_intake, current_brief, to_read
from magi.engagement.layout import ENGAGEMENT_LOCK
from magi.engagement.loader import (
    EngagementError,
    edit_engagement,
    load_engagement,
    load_owner,
    parse_scope_line,
    scaffold,
    scope_entry_for,
    validate_engagement,
)
from magi.engagement.models import ScopeEntry
from magi.engagement.profile import check_against_profiles
from magi.engagement.settings import change_settings, recorded_engagement
from magi.state import EventStore
from magi.state.models import NO_TARGET


@pytest.mark.parametrize("entry", [
    {"kind": "host", "value": "10.0.0.5"}, {"kind": "host", "value": "web01.lab.local"},
    {"kind": "cidr", "value": "10.10.11.0/24"}, {"kind": "domain", "value": "*.example.com"},
    {"kind": "url", "value": "https://app.example.com/api"},
    {"kind": "repo", "value": "github.com/org/proj", "commit": "2fd4e1c"}, {"kind": "repo", "value": "github.com/org/proj"},
    {"kind": "local_instance", "value": "http://127.0.0.1:8080"}, {"kind": "local_instance", "value": "http://10.77.3.10/"},
])
def test_valid_scope_entries(entry):
    got = ScopeEntry.model_validate(entry)
    assert (got.kind, got.value) == (entry["kind"], entry["value"])


@pytest.mark.parametrize("entry", [
    {"kind": "host", "value": "not a host!"}, {"kind": "cidr", "value": "10.0.0.0/99"},
    {"kind": "domain", "value": "nodots"}, {"kind": "url", "value": "ftp://x"},
    {"kind": "repo", "value": "github.com/org/proj", "commit": "-x"}, {"kind": "repo", "value": "github.com/org/proj",
                                                                      "commit": "a..b"},
    {"kind": "repo", "value": "github.com/org/proj", "commit": "v1 && id"},
    {"kind": "local_instance", "value": "https://vendor.example.com"},  # not local
    {"kind": "local_instance", "value": "https://10.10.11.20/app"},    # private, outside 10.77.0.0/16
])
def test_invalid_scope_entries(entry):
    with pytest.raises(ValidationError):
        ScopeEntry.model_validate(entry)


@pytest.mark.parametrize(("line", "value", "commit"), [
    ("repo github.com/org/proj", "github.com/org/proj", None),
    ("github.com/org/proj", "github.com/org/proj", None),
    ("github.com/org/proj@2fd4e1c", "github.com/org/proj", "2fd4e1c"),
    ("repo https://github.com/org/proj@v1.2.0", "https://github.com/org/proj", "v1.2.0"),
    ("repo git@github.com:org/proj.git", "git@github.com:org/proj.git", None),
    ("repo git@github.com:org/proj.git@2fd4e1c", "git@github.com:org/proj.git", "2fd4e1c"),
    ("repo https://ci@git.example/org/proj", "https://ci@git.example/org/proj", None),
])
def test_a_repo_line_is_its_default_branch_head_unless_a_trailing_at_pins_a_commit(line, value, commit):
    ent = parse_scope_line(line)
    assert (ent["kind"], ent["value"], ent.get("commit")) == ("repo", value, commit)
    ScopeEntry.model_validate(ent)


def test_scope_add_repins_a_listed_repo_and_the_ledger_and_the_workers_follow(tmp_path):
    from magi.engagement.loader import add_scope_entry, edit_engagement, scope_drifted
    from magi.runtime.prompt import roe_block
    cfg = frozen_cfg()
    d = new_engagement(tmp_path / "src", "src", "codeaudit", scope=[parse_scope_line("repo github.com/org/app")],
                       cfg=cfg)
    s = EventStore(d)
    assert "default branch" in roe_block(load_engagement(d), "handler")

    def add(line: str, repin: bool = True) -> tuple[str, str | None]:
        with edit_engagement(d, s, cfg=cfg, source="operator") as ed:
            out = add_scope_entry(ed.doc, ScopeEntry.model_validate(parse_scope_line(line)), "in", work=ed.work, repin=repin)
        (row,) = s.state["scope"]
        assert not scope_drifted(load_engagement(d), s.state)
        return out, row.get("commit")

    assert add("repo github.com/org/app@v2.4.1", repin=False) == ("present", None)      # the agent's paths never re-pin
    assert add("repo github.com/org/app@v2.4.1") == ("repinned", "v2.4.1")
    assert "v2.4.1" in roe_block(load_engagement(d), "handler")
    assert add("repo github.com/org/app@v2.4.1") == ("present", "v2.4.1")
    assert add("repo github.com/org/app") == ("repinned", None)
    assert load_engagement(d).scope.in_[0].commit is None


@pytest.mark.parametrize(("line", "kind"), [
    ("https://10.10.11.20/app", "url"), ("http://192.168.1.5:8080", "url"), ("https://app.example.com/", "url"),
    ("http://127.0.0.1:8080", "local_instance"), ("http://localhost:3000/", "local_instance"),
    ("http://10.77.3.10:8080", "local_instance"), ("http://svc@127.0.0.1:8080/", "local_instance"),
])
def test_a_bare_url_is_a_local_instance_only_on_loopback_or_the_local_instance_network(line, kind):
    ent = parse_scope_line(line)
    assert ent["kind"] == kind
    ScopeEntry.model_validate(ent)


def test_a_bare_dotted_name_is_that_host_on_every_entry_path_and_only_a_domain_entry_covers_subdomains():
    assert parse_scope_line("app.example.com") == {"kind": "host", "value": "app.example.com"}
    assert scope_entry_for("App.Example.com.", "").kind == "host"                 # scope rules, gates, promote
    assert parse_scope_line("*.example.com")["kind"] == scope_entry_for("*.example.com", "").kind == "domain"
    assert parse_scope_line("domain app.example.com") == {"kind": "domain", "value": "app.example.com"}
    host = scope_check("host app.example.com")
    assert host.classify("app.example.com") == "in" and host.classify("dev.app.example.com") == "unknown"
    domain = scope_check("domain app.example.com")
    assert domain.classify("dev.app.example.com") == "in"


def test_scope_entries_covering_names_the_exact_entry_and_every_wider_one():
    """What stays in force once a scope rule goes: every entry that covers the host, scope.out first, never a narrower one."""
    from magi.commands.ops import scope_entries_covering
    doc = {"scope": {"in": [{"kind": "domain", "value": "example.com"}, {"kind": "host", "value": "app.example.com"},
                            {"kind": "domain", "value": "app.example.com"}, {"kind": "cidr", "value": "10.0.0.0/24"},
                            {"kind": "host", "value": "other.test"}, {"kind": "bogus"}],
                     "out": [{"kind": "domain", "value": "*.legacy.example.com"}]}}
    assert scope_entries_covering(doc, "app.example.com") == [
        ("in", "domain:example.com"), ("in", "host:app.example.com"), ("in", "domain:app.example.com")]
    assert scope_entries_covering(doc, "example.com") == [("in", "domain:example.com")]
    assert scope_entries_covering(doc, "*.example.com") == [("in", "domain:example.com")]
    assert scope_entries_covering(doc, "x.legacy.example.com") == [
        ("out", "domain:*.legacy.example.com"), ("in", "domain:example.com")]
    assert scope_entries_covering(doc, "10.0.0.5") == [("in", "cidr:10.0.0.0/24")]
    assert scope_entries_covering(doc, "elsewhere.test") == [] and scope_entries_covering(doc, "intranet") == []
    assert scope_entries_covering({}, "app.example.com") == []


def test_scope_host_portion():
    assert ScopeEntry(kind="url", value="https://app.example.com:8443/x").host == "app.example.com"
    assert ScopeEntry(kind="url", value="https://svc:pw@app.example.com/x").host == "app.example.com"
    assert ScopeEntry(kind="domain", value="*.example.com").host == "example.com"
    assert ScopeEntry(kind="repo", value="github.com/o/p", commit="abc").host is None


def _provided(*entries):
    return engagement_model(roe={"provided_credentials": list(entries)})


def test_provided_credentials_hold_a_secret_file_never_the_secret(tmp_path):
    with pytest.raises(ValidationError):                       # a bare string is not an entry: no inline secret
        _provided("hunter2")
    for escape in ("/etc/shadow", "../other/creds/a"):
        with pytest.raises(ValidationError, match=r"credentials\.0\.secret_file"):
            _provided({"username": "u", "secret_file": escape})
    with pytest.raises(ValidationError, match="collide"):     # both map to evidence/provided/a_b.password
        _provided({"username": "a b", "secret_file": "creds/1"}, {"username": "a_b", "secret_file": "creds/2"})
    with pytest.raises(ValidationError):                       # an entry has a name or a username
        _provided({"type": "token", "secret_file": "creds/t"})
    with pytest.raises(ValidationError, match=r"credentials\.0\.use"):
        _provided({"name": "api", "type": "token", "secret_file": "creds/t",
                   "use": "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.Zx8qL2vB7nR4tYp1mK9sW3dF"})
    assert _provided({"username": "CORP\\jdoe", "type": "ssh-key", "secret_file": "creds/k"}).roe.provided_credentials[0].ref \
        == "evidence/provided/CORP_jdoe.ssh-key"
    assert _provided({"name": "bearer-admin", "type": "token", "secret_file": "creds/t"}).roe.provided_credentials[0].ref \
        == "evidence/provided/bearer-admin.token"

    d = scaffolded(tmp_path / "e", mode=None, scope_in=("10.0.0.5",))
    with edit_doc(d) as doc:
        doc["roe"]["provided_credentials"] = [
            {"username": "jdoe", "secret_file": "creds/jdoe", "targets": ["10.0.0.9"]}]
    problems = validate_engagement(d, frozen_cfg())[-1]
    assert any("creds/jdoe" in p for p in problems) and any("10.0.0.9" in p for p in problems)
    (d / "creds").mkdir()
    (d / "creds" / "jdoe").write_text("pw")
    with edit_doc(d) as doc:
        doc["roe"]["provided_credentials"][0]["targets"] = ["10.0.0.5"]
    assert validate_engagement(d, frozen_cfg())[-1] == []


def test_an_engagement_file_naming_one_username_in_two_account_entries_is_refused(tmp_path):
    """An account is its username in any letter case: a second password or hash entry of one is refused, naming both; a token, or
    a hash with no username, is no second account."""
    for twin in ({"name": "b", "username": "Bob", "secret_file": "creds/2"},
                 {"username": "bob", "type": "hash", "secret_file": "creds/2"}):
        with pytest.raises(ValidationError, match=r"evidence/provided/bob\.password and evidence/provided/\S+ are one account"):
            _provided({"username": "bob", "secret_file": "creds/1"}, twin)
    kept = _provided({"username": "bob", "secret_file": "creds/1"},
                     {"name": "bob-api", "username": "bob", "type": "token", "secret_file": "creds/2"},
                     {"name": "bob-nt", "type": "hash", "secret_file": "creds/3"})
    assert len(kept.roe.provided_credentials) == 3
    entries = [{"name": "a", "username": "bob", "secret_file": "creds/1"}, {"name": "b", "username": "bob", "secret_file": "creds/2"}]
    d = amend_engagement(scaffolded(tmp_path), roe=lambda cur: {**cur, "provided_credentials": entries})
    with pytest.raises(EngagementError, match="are one account, bob"):
        load_engagement(d)


def _entries(doc: dict) -> list[dict]:
    return doc["roe"]["provided_credentials"]


def _sharing(d) -> list[tuple[str | None, str]]:
    """Each provided account of `d` with how rows share it on its engagement's target."""
    eng = load_engagement(d)
    return [(pc.username, pc.sharing_on(load_owner(eng.owner))) for pc in eng.roe.provided_credentials]


def test_an_engagement_that_provides_an_account_the_client_reserves_is_refused_naming_both(tmp_path):
    """The account of the entry's name, and where the entry gives a realm that one's alone."""
    d = scaffolded(tmp_path)
    for reserved, username, target, loads in (("bob", "Bob", "10.0.0.5", False), ("CORP\\bob", "corp\\bob", "10.0.0.5", False),
                                              ("bob@10.0.0.5", "bob", "10.0.0.5", False), ("bob@10.0.0.5", "bob", "10.0.0.6", True)):
        entry = {"username": username, "secret_file": "creds/1", "targets": [target]}
        amend_engagement(d, roe=lambda cur, r=reserved, e=entry: {**cur, "reserved_accounts": [r], "provided_credentials": [e]})
        if loads:
            assert load_engagement(d).roe.reserved_accounts == [reserved]
        else:
            with pytest.raises(EngagementError, match=re.escape(f"{username} is one the client reserves (roe.reserved_accounts: {reserved})")):
                load_engagement(d)


def test_an_engagement_file_holding_a_shared_key_is_refused_naming_it_and_left_as_it_is(tmp_path):
    """A file whose account entry holds a `shared` key is refused by a load and by a locked edit, naming entry and key, and
    neither writes it."""
    for flag in (True, False):
        entries = [{"username": "alice", "secret_file": "creds/alice", "shared": flag}]
        d = amend_engagement(scaffolded(tmp_path / str(flag)), roe=lambda cur, e=entries: {**cur, "provided_credentials": e})
        was = (d / "engagement.yaml").read_bytes()
        with pytest.raises(EngagementError, match=r"roe\.provided_credentials\.0\.shared"):
            load_engagement(d)
        with (pytest.raises(EngagementError, match=r"roe\.provided_credentials\.0\.shared"),
              edit_engagement(d, cfg=frozen_cfg(), source="engagement.yaml") as ed):
            ed.doc["roe"]["rate_limit_rps"] = 2
        assert (d / "engagement.yaml").read_bytes() == was


def test_an_edit_waits_for_the_engagement_lock_a_bounded_time_then_fails_with_a_timeout_and_changes_nothing(tmp_path, monkeypatch):
    """A holder that never lets go of the engagement lock (a stuck process) costs a request `TimeoutError`, never a hang;
    the file and the ledger stay as they were, and the next edit lands once the lock is free."""
    d = scaffolded(tmp_path)
    monkeypatch.setattr(LD, "ENGAGEMENT_LOCK_WAIT_S", 0.05)
    was = (d / "engagement.yaml").read_bytes()
    holder = os.open(d / ENGAGEMENT_LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(holder, fcntl.LOCK_EX)
    with pytest.raises(TimeoutError), edit_engagement(d, cfg=frozen_cfg(), source="operator") as ed:
        ed.doc["roe"] = {"rate_limit_rps": 2}
    assert (d / "engagement.yaml").read_bytes() == was
    os.close(holder)
    with edit_engagement(d, cfg=frozen_cfg(), source="operator") as ed:
        ed.doc["roe"] = {"rate_limit_rps": 2}
    assert doc_of(d)["roe"]["rate_limit_rps"] == 2


def test_an_entry_that_names_no_sharing_takes_its_owners_default_and_saving_the_file_never_writes_it(tmp_path):
    """A provided account whose entry names no `sharing` is shared on a lab and single-session on a client engagement;
    an entry that names one keeps it on both. Opening and saving the engagement leaves the entry without the key."""
    entries = [{"username": "bob", "secret_file": "creds/bob"},
               {"username": "erin", "secret_file": "creds/erin", "sharing": "single-session"}]
    d = amend_engagement(scaffolded(tmp_path), roe=lambda cur: {**cur, "provided_credentials": entries})
    assert _sharing(d) == [("bob", "shared"), ("erin", "single-session")]
    change_settings(d, EventStore(d), {"roe.rate_limit_rps": "2"}, source="cli", cfg=frozen_cfg())
    assert _entries(doc_of(d)) == entries
    client = amend_engagement(scaffolded(tmp_path / "c", type_="client", mode=None),
                              roe=lambda cur: {**cur, "provided_credentials": entries})
    assert _sharing(client) == [("bob", "single-session"), ("erin", "single-session")]


BRIEF = ("# box\nYou start with contractor / Contractor2026! on the host. The panel login is admin / admin.\n"
         "API bearer token: tok_Ab12Cd34Ef56Gh78. In scope: 10.0.0.0/24, legacy.example.com and api.example.com. "
         "Do not touch 10.0.0.9. Contact soc@example.com before anything loud. No denial of service.\n")


def test_brief_intake_keeps_only_what_the_brief_states_and_no_secret(tmp_path):
    d = scaffolded(tmp_path / "e", mode=None)
    (d / "brief.md").write_text(BRIEF)
    assert to_read(d, load_engagement(d)).due and current_brief(d) == BRIEF
    got = BriefIntake.model_validate({
        "credentials": [
            {"username": "contractor", "secret": "Contractor2026!"},
            {"username": "admin", "secret": "admin"},
            {"name": "api", "type": "token", "secret": "tok_Ab12Cd34Ef56Gh78",
             "use": "Authorization: Bearer header", "targets": ["api.example.com", "elsewhere.example.com"]},
            {"username": "root", "secret": "toor"}],                                           # not in the brief
        "scope_in": [{"kind": "cidr", "value": "10.0.0.0/24"}, {"kind": "domain", "value": "api.example.com"},
                     {"kind": "host", "value": "10.0.0.9"},                                   # also excluded: out wins
                     {"kind": "host", "value": "10.6.6.6"},                                   # not in the brief
                     {"kind": "domain", "value": "legacy.example.com"}],                      # operator deny rule
        "scope_out": [{"kind": "host", "value": "10.0.0.9"}],
        "roe": {"prohibited": ["denial of service"], "contacts": ["soc@example.com", "ghost@example.com"]},
        "about": [{"sentence": "API bearer token: tok_Ab12Cd34Ef56Gh78."}]})                   # a sentence that holds a secret
    s = EventStore(d)
    res = apply_intake(d, got, *profiles("lab"), cfg=frozen_cfg(), denied=frozenset({"legacy.example.com"}), store=s)
    assert res.scope_in == ["10.0.0.0/24", "api.example.com"]
    assert _scope_events(s) == [("scope.add", "in", "10.0.0.0/24", "intake"), ("scope.add", "in", "api.example.com", "intake"),
                                ("scope.add", "out", "10.0.0.9", "intake")]                # recorded with the brief as source
    assert _ledger_scope(d) == _scope(d) and s.verify()

    doc = doc_of(d)
    assert scope_values(d) == ["10.0.0.0/24", "api.example.com"]
    assert scope_values(d, "out") == ["10.0.0.9"]
    assert doc["roe"]["prohibited"] == ["denial of service"] and doc["roe"]["contacts"] == ["soc@example.com"]
    by_label = {e.get("name") or e["username"]: e for e in doc["roe"]["provided_credentials"]}
    assert sorted(by_label) == ["admin", "api", "contractor"]
    assert by_label["api"]["targets"] == ["api.example.com"] and by_label["api"]["use"] == "Authorization: Bearer header"
    assert (d / "creds" / "contractor.password").read_text() == "Contractor2026!"
    assert _mode(d / "creds" / "api.token") == 0o600
    text = text_of(d)
    assert "Contractor2026" not in text and "tok_Ab12" not in text
    assert doc["roe"]["about"] == ["API bearer token: [secret: evidence/provided/api.token]."]
    assert any("root" in x for x in res.dropped) and any("10.6.6.6" in x for x in res.dropped)
    assert any("legacy.example.com" in x for x in res.dropped)

    assert (d / "brief.md").read_text() == BRIEF                                       # the operator's text is never written
    assert to_read(d, load_engagement(d)).fresh                        # read again until what is the operator's was put to him
    IN.mark(d, brief=IN.sha256_of(BRIEF))
    assert not to_read(d, load_engagement(d)).fresh
    shown = current_brief(d)
    assert "evidence/provided/contractor.password" in shown and "evidence/provided/api.token" in shown
    assert "admin / admin" in shown                                   # a secret equal to its username stays
    assert "Contractor2026" not in shown and "tok_Ab12" not in shown
    (d / "brief.md").write_text(BRIEF + "Also in scope: 10.1.0.0/24.\n")
    assert to_read(d, load_engagement(d)).due                          # changed: due again


def test_brief_intake_keeps_the_egress_addresses_the_brief_states(tmp_path):
    """`roe.egress_allow` takes from intake only an address or CIDR written in the brief: a host name and an address
    the brief does not hold are left out."""
    d = scaffolded(tmp_path / "e", mode=None, scope_in=("10.0.0.5",))
    (d / "brief.md").write_text("# box\nTesting comes from 203.0.113.7 and 2001:db8:1::/48, through vpn.example.com.\n")
    got = BriefIntake.model_validate({"roe": {"egress_allow": ["203.0.113.7", "2001:db8:1::/48", "vpn.example.com",
                                                               "198.51.100.1"]}})
    res = apply_intake(d, got, *profiles("lab"), cfg=frozen_cfg(), store=EventStore(d))
    assert doc_of(d)["roe"]["egress_allow"] == ["203.0.113.7", "2001:db8:1::/48"] and res.roe == ["egress_allow"]
    assert load_engagement(d).roe.egress_allow == ["203.0.113.7", "2001:db8:1::/48"]


def test_brief_intake_orders_live_testing_after_the_source_audit_and_drops_a_cycle_or_a_stray_value(tmp_path):
    """A client's source tree in the pod joins scope.in as a repo, and the brief's "audit first" becomes `after` on the
    live entry already listed; an order that would close a cycle, or that names no scope.in value, is dropped."""
    live, src = "https://www.acme-app.example/demo/", "/workspace/API_AcmeApp"
    d = scaffolded(tmp_path / "e", type_="client", mode=None, scope={"in": [{"kind": "url", "value": live}]})
    (d / "brief.md").write_text(f"Source code is in {src}. Audit it before testing {live} live.\n")
    got = BriefIntake.model_validate({
        "scope_in": [{"kind": "repo", "value": src}],
        "order": [{"value": live, "after": [src]}, {"value": src, "after": [live]},
                  {"value": live, "after": ["https://elsewhere.example/"]}]})
    res = apply_intake(d, got, *profiles("client"), cfg=frozen_cfg())
    assert res.scope_in == [src] and res.order == [f"{live} after {src}"]
    assert any("cycle" in x for x in res.dropped) and any("elsewhere" in x for x in res.dropped)
    entries = {e["value"]: e for e in doc_of(d)["scope"]["in"]}
    assert entries[live]["after"] == [src] and "after" not in entries[src]


def test_brief_intake_keeps_the_order_of_a_url_the_brief_writes_with_a_fragment(tmp_path):
    """The entry is admitted without the fragment, and the brief's order names it as the brief writes it."""
    src, page = "/workspace/app", "https://app.example/#/login"
    d = scaffolded(tmp_path / "e", type_="client", mode=None, scope={"in": [{"kind": "repo", "value": src}]})
    (d / "brief.md").write_text(f"Source code is in {src}. Audit it before testing {page} live.\n")
    got = BriefIntake.model_validate({"scope_in": [{"kind": "url", "value": page}],
                                      "order": [{"value": page, "after": [src]}]})
    res = apply_intake(d, got, *profiles("client"), cfg=frozen_cfg())
    assert res.dropped == []
    assert [(e.value, e.after) for e in load_engagement(d).scope.in_] == [(src, None), ("https://app.example/", [src])]


DC, CORP = "10.0.0.10", "corp.lab"


def _brief_of_a_domain(tmp_path, type_: str, order=(), **read):
    """The intake of a brief that names the AD domain CORP.LAB, its controller and a source tree, `order` its order:
    (directory, result)."""
    d = scaffolded(tmp_path / "e", type_=type_, mode=None)
    (d / "brief.md").write_text(f"Test the Active Directory domain CORP.LAB; its controller is {DC}. The tools' source "
                                "is in /workspace/app. Log in as jdoe / Winter-2026.\n")
    got = BriefIntake.model_validate({
        "scope_in": [{"kind": "ad_domain", "value": "CORP.LAB"}, {"kind": "host", "value": DC},
                     {"kind": "repo", "value": "/workspace/app"}], "order": list(order), **read})
    with EventStore(d) as s:
        return d, apply_intake(d, got, *profiles(type_), cfg=frozen_cfg(), store=s)


def test_brief_intake_declares_an_ad_domain_beside_its_controller(tmp_path):
    """The entry joins in lower case. A credential the brief ties to the domain names no target: it is offered on
    every one, never on the domain, whose name is no row, alone."""
    d, res = _brief_of_a_domain(tmp_path, "client", credentials=[
        {"username": "jdoe", "secret": "Winter-2026", "targets": [CORP]}])
    assert _scope(d) == {("in", "ad_domain", CORP), ("in", "host", DC), ("in", "repo", "/workspace/app")}
    assert res.left_out == [] and _ledger_scope(d) == _scope(d)
    (cred,) = load_engagement(d).roe.provided_credentials
    assert cred.label == "jdoe" and cred.targets == []
    assert validate_engagement(d, frozen_cfg())[-1] == []


def test_brief_intake_sets_no_order_and_no_code_on_an_ad_domain_and_says_why(tmp_path):
    """What the brief orders on the domain is left to the operator with the reason and what to order instead; the
    controller's own order stands, and the file still runs."""
    d, res = _brief_of_a_domain(tmp_path, "client", order=[
        {"value": "CORP.LAB", "after": ["/workspace/app"], "code": "/workspace/app"},
        {"value": DC, "after": ["CORP.LAB"]}, {"value": DC, "after": ["/workspace/app"]}])
    assert res.order == [f"{DC} after /workspace/app"]
    code, after, through = res.left_out
    assert code.startswith(f"source code of {CORP} in /workspace/app (") and "`code` does not apply to an ad_domain" in code
    assert after.startswith(f"order {CORP} after /workspace/app (") and "`after` does not apply to an ad_domain" in after
    assert through.startswith(f"order {DC} after {CORP} (") and "never closes" in through
    assert all("domain controllers" in x and "cycle" not in x for x in res.left_out)
    assert [(e.value, e.after, e.code) for e in load_engagement(d).scope.in_] == [
        (CORP, None, None), (DC, ["/workspace/app"], None), ("/workspace/app", None, None)]
    assert validate_engagement(d, frozen_cfg())[-1] == []


def test_brief_intake_leaves_out_an_ad_domain_the_kind_of_work_does_not_take_and_keeps_the_rest(tmp_path):
    d, res = _brief_of_a_domain(tmp_path, "bugbounty")
    assert _scope(d) == {("in", "host", DC), ("in", "repo", "/workspace/app")}
    assert len(res.left_out) == 1 and "ad_domain:CORP.LAB" in res.left_out[0] and "bug-bounty" in res.left_out[0]


def test_brief_intake_orders_the_target_of_a_name_two_kinds_hold(tmp_path):
    """The name declared as a web domain and as an AD domain: the brief's order goes on the web domain, the one that
    is worked, whichever is listed last."""
    web, ad = {"kind": "domain", "value": CORP}, {"kind": "ad_domain", "value": CORP}
    for n, pair in enumerate(([web, ad], [ad, web])):
        d = scaffolded(tmp_path / str(n), type_="client", mode=None,
                       scope={"in": [*pair, {"kind": "repo", "value": "/workspace/app"}]})
        (d / "brief.md").write_text("Audit /workspace/app, the source of corp.lab, before testing corp.lab live.\n")
        got = BriefIntake.model_validate({"order": [{"value": CORP, "after": ["/workspace/app"], "code": "/workspace/app"}]})
        assert apply_intake(d, got, *profiles("client"), cfg=frozen_cfg()).left_out == []
        held = {e.kind: (e.after, e.code) for e in load_engagement(d).scope.in_}
        assert held["domain"] == (["/workspace/app"], "/workspace/app") and held["ad_domain"] == (None, None)


@pytest.mark.parametrize("entry", [{"kind": "ad_domain", "value": CORP}, {"kind": "asn", "value": "AS64496"}],
                         ids=lambda e: e["kind"])
def test_an_entry_that_is_no_target_takes_no_after_and_no_code_and_no_after_or_credential_names_it(entry):
    """It is no coverage row: it can wait for nothing, what waits for it would never start, and no row is offered a
    credential tied to it."""
    client = profiles("client")
    host, repo = {"kind": "host", "value": "app.acme.test"}, {"kind": "repo", "value": "/workspace/app"}

    def problems(*entries, **keys):
        eng = engagement_model("client", "c", scope={"in": list(entries)}, **keys)
        return check_against_profiles(eng, *client)

    kind, value = entry["kind"], entry["value"]
    for key, to in (("after", ["app.acme.test"]), ("code", "/workspace/app"), ("first", True)):
        (on,) = problems(host, repo, entry | {key: to})
        assert on.startswith(f"scope entry {value}: `{key}` does not apply to an {kind} entry"), on
    (through,) = problems(host | {"after": [value]}, entry)
    assert through.startswith(f"scope entry app.acme.test: after {value} — an {kind} entry")
    (cred,) = problems(host, entry, roe={"provided_credentials": [
        {"username": "jdoe", "secret_file": "creds/jdoe", "targets": [value]}]})
    assert cred.startswith(f"provided credential jdoe: targets {value} ")
    assert problems(host, entry, repo, {"kind": "cidr", "value": "192.0.2.0/24", "after": ["app.acme.test"]}) == []


def test_every_kind_that_is_no_target_says_what_is_worked_for_it():
    from magi.engagement import models
    assert models.WORKED_FOR.keys() == NO_TARGET
    assert all(worked in LD.host_name_hint(kind, "x") for kind, worked in models.WORKED_FOR.items())


def test_the_order_of_a_name_held_as_a_web_domain_and_as_an_ad_domain_is_the_web_domains():
    """`after` may name it, since the web domain's row closes, and the web domain's own `after` counts whichever entry
    comes last: here it closes a cycle."""
    client, host = profiles("client"), {"kind": "host", "value": "app.acme.test"}
    web, ad = {"kind": "domain", "value": CORP}, {"kind": "ad_domain", "value": CORP}
    for pair in ([web, ad], [ad, web]):
        fine = engagement_model("client", "c", scope={"in": [*pair, host | {"after": [CORP]}]})
        assert check_against_profiles(fine, *client) == []
        tied = [e | {"after": ["app.acme.test"]} if e is web else e for e in pair]
        cyc = engagement_model("client", "c", scope={"in": [*tied, host | {"after": [CORP]}]})
        (problem,) = check_against_profiles(cyc, *client)
        assert "cycle" in problem


def test_the_scope_read_back_from_the_ledger_keeps_each_entrys_own_order(tmp_path):
    """One name under two kinds, the AD domain written in capitals by hand: the ledger holds it as admitted, and the
    web domain's `after` stays on the web domain."""
    d = scaffolded(tmp_path / "e", type_="client", mode=None, scope={"in": [
        {"kind": "repo", "value": "/workspace/app"}, {"kind": "domain", "value": CORP, "after": ["/workspace/app"]},
        {"kind": "ad_domain", "value": "CORP.LAB"}]})
    with EventStore(d) as s:
        LD.sync_ledger(d, s, cfg=frozen_cfg())
        eng = load_engagement(d)
        got = recorded_engagement(eng, s.state, {}, scope=True, settings=False)
        assert {(x["kind"], x["value"]) for x in s.state["scope"]} >= {("domain", CORP), ("ad_domain", CORP)}
    assert {(e.kind, e.value): e.after for e in got.scope.in_} == {
        ("repo", "/workspace/app"): None, ("domain", CORP): ["/workspace/app"], ("ad_domain", CORP): None}


def test_a_hand_edit_of_first_is_recorded_and_leaves_an_entry_what_the_ledger_holds_it_as(tmp_path):
    """Set and taken off in the file: the ledger's row and the engagement read back from it follow, and a vhost, a prefix
    of an autonomous system and a destination a scope gate admitted stay one."""
    values = {"asn": "AS64496", "cidr": "192.0.2.0/24", "host": "v.acme.test", "url": "https://gate.acme.test/"}
    came = {"cidr": {"source": "asn", "parent": "AS64496"}, "host": {"source": "new-host", "vhost_of": "app.acme.test"},
            "url": {"source": "scope-gate"}}
    d = scaffolded(tmp_path / "e", type_="client", mode=None, scope={"in": [{"kind": "asn", "value": "AS64496"}]})
    with EventStore(d) as s:
        LD.sync_ledger(d, s, cfg=frozen_cfg())
        for kind, how in came.items():
            s.apply({"kind": "scope.add", "section": "in", "entry_kind": kind, "value": values[kind], **how})
        for mark in ({"first": True}, {}):
            amend_engagement(d, scope={"in": [{"kind": k, "value": v} | (mark if k != "asn" else {})
                                              for k, v in values.items()]})
            assert LD.scope_drifted(load_engagement(d), s.state)
            LD.sync_ledger(d, s, cfg=frozen_cfg())
            rows = {r["kind"]: {k: v for k, v in r.items() if k not in ("id", "section", "kind", "value")}
                    for r in s.state["scope"]}
            assert {k: rows[k] for k in came} == {k: how | mark for k, how in came.items()}
            eng = load_engagement(d)
            assert not LD.scope_drifted(eng, s.state)
            bare = eng.model_copy(update={"scope": eng.scope.model_copy(update={"in_": []})})
            got = recorded_engagement(bare, s.state, {}, scope=True, settings=False)
            assert {e.kind: e.first for e in got.scope.in_} == {k: bool(mark) and k != "asn" for k in values}
        assert s.verify()


def test_scope_order_problems_name_a_stray_value_and_a_cycle():
    client = profiles("client")
    out = engagement_model("client", "acme", scope={"in": [{"kind": "host", "value": "app.example"}],
                                                    "out": [{"kind": "host", "value": "x.example", "first": True}]})
    [why] = check_against_profiles(out, *client)
    assert "scope.out" in why and "x.example" in why and "`first`" in why
    a, b = "/workspace/app", "https://app.example/"
    stray = engagement_model("client", "acme", mode="auto",
                             scope={"in": [{"kind": "url", "value": b, "after": ["/workspace/x"]}]})
    assert any("/workspace/x" in p for p in check_against_profiles(stray, *client))
    cyc = engagement_model("client", "acme", mode="auto", scope={"in": [{"kind": "repo", "value": a, "after": [b]},
                                                                        {"kind": "url", "value": b, "after": [a]}]})
    assert any("cycle" in p for p in check_against_profiles(cyc, *client))
    ok = engagement_model("client", "acme", mode="auto", scope={"in": [{"kind": "repo", "value": a},
                                                                       {"kind": "url", "value": b, "after": [a]}]})
    assert check_against_profiles(ok, *client) == []
    with pytest.raises(ValidationError):
        ScopeEntry(kind="repo", value="/workspace/../etc")


def test_profile_cross_checks():
    client = profiles("client")
    e = engagement_model("client", "acme", mode="ctf")
    probs = check_against_profiles(e, *client)
    assert sorted(p.split()[0] for p in probs) == ["mode", "scope.in"]
    ca = profiles("codeaudit")
    e2 = engagement_model("codeaudit", "src", scope={"in": [{"kind": "host", "value": "10.0.0.5"}]})
    probs = check_against_profiles(e2, *ca)
    # the host entry is refused for its kind and again as a remote target
    assert len(probs) == 2 and all("10.0.0.5" in p for p in probs)
    good = engagement_model("lab", "lab1", mode="ctf", scope={"in": [{"kind": "host", "value": "10.10.11.5"}]})
    assert check_against_profiles(good, *profiles("lab")) == []


def test_scaffold_creates_engagement_and_store(tmp_path):
    d = new_engagement(tmp_path / "labs" / "box1", "box1", "lab")
    assert (d / "engagement.yaml").exists() and (d / "brief.md").exists() and (d / "magi.db").exists()
    assert (d / "findings").is_dir() and (d / "transcripts").is_dir()
    with EventStore(d) as s:
        assert s.state["engagement"] == {"slug": "box1", "container": "", "work": "flag-hunt", "owner": "lab",
                                         "dir": str(d.resolve()), "mode": "ctf", "dead_end_claims": "structural"}
    eng, *_, problems = validate_engagement(d, frozen_cfg())
    assert eng.mode == "ctf" and len(problems) == 1 and problems[0].startswith("scope.in")
    set_scope(d, "10.10.11.5")
    assert validate_engagement(d, frozen_cfg())[-1] == []
    with pytest.raises(EngagementError):
        new_engagement(d, "box1", "lab")


def test_scaffold_runs_the_owners_default_mode(tmp_path):
    d = new_engagement(tmp_path / "c1", "c1", "client")
    # the file holds what was given and no default: no mode chosen, the owner's runs
    assert doc_of(d) == {"version": 1, "slug": "c1", "work": "pentest", "owner": "client"}
    assert load_engagement(d).mode == "supervised" and EventStore(d).state["engagement"]["mode"] == "supervised"
    for pair in (("nope", "lab"), ("pentest", "nope")):
        with pytest.raises(EngagementError, match="nope"):
            scaffold(tmp_path / "zz", "zz", *pair, cfg=frozen_cfg())
    with pytest.raises(EngagementError, match="ctf"):
        new_engagement(tmp_path / "acme", "acme", "client", mode="ctf")
    assert not (tmp_path / "acme").exists()


def test_scaffold_records_the_budgets_in_force_and_validates_overrides(tmp_path):
    cfg = frozen_cfg()
    cfg["budgets"] |= {"max_cost_usd": 12.5, "max_handlers_per_host": 9}
    d = new_engagement(tmp_path / "e", "e", "lab", mode="ctf", cfg=cfg)
    s = EventStore(d)
    c = s.state["control"]
    assert (c["max_cost_usd"], c["max_handlers_per_host"]) == (12.5, 9)
    assert {(e["key"], e["origin"], e["source"]) for e in s.log.events() if e["kind"] == "setting.set"} == {
        ("budgets.max_cost_usd", "harness", "harness.yaml"), ("budgets.max_handlers_per_host", "harness", "harness.yaml"),
        ("budgets.target_budget", "harness", "harness.yaml"),            # its default, which no ledger starts at
        ("budgets.max_concurrent_handlers", "harness", "harness.yaml")} and s.verify()
    assert "budgets" not in doc_of(d)                     # harness defaults are not copied into the file
    with edit_doc(d) as doc:
        doc["budgets"] = {"max_handlers_per_host": 0}
    with pytest.raises(EngagementError, match="budgets.max_handlers_per_host"):
        load_engagement(d)


def test_the_defaults_in_force_are_recorded_over_the_start_every_ledger_of_this_schema_replays_from(tmp_path):
    """A new ledger records each default its control row does not start at; that start stays fixed, or no older ledger would
    equal its replay."""
    d = new_engagement(tmp_path, "e", "lab", mode="supervised", cfg=frozen_cfg() | {"budgets": {}})
    held: list[dict] = []
    with EventStore(d) as s:
        s.replay(before=lambda _e, st, _mp: held.append(dict(st["control"])))
        moved = {"max_concurrent_handlers": 4, "max_handlers_per_host": 2, "target_budget": 60}
        assert {k: held[0][k] for k in moved} == moved
        assert {k: s.state["control"][k] for k in BUDGETS} == {k: kn.default for k, kn in BUDGETS.items()} and s.verify()
        assert {e["key"] for e in s.log.events(kinds=("setting.set",))} == {f"budgets.{k}" for k in moved}


def test_scaffold_refuses_a_bad_slug_before_creating_anything(tmp_path):
    """A traversal or malformed slug is refused before the first mkdir: no directory is left anywhere."""
    for bad in ("../outside", "a b", "A-B", "a'b"):
        with pytest.raises(EngagementError, match="slug"):
            new_engagement(tmp_path / "labs" / bad, bad, "lab")
    assert list(tmp_path.iterdir()) == [], "a refused scaffold must not leave a directory behind"


# ---------------------------------------------------------------- scope changes as ledger events
def _scope(d):
    doc = doc_of(d)["scope"]
    return {(sec, e["kind"], e["value"]) for sec in ("in", "out") for e in doc.get(sec) or []}


def _ledger_scope(d):
    return {(r["section"], r["kind"], r["value"]) for r in EventStore(d).state.get("scope", [])}


def _scope_events(s, after=0):
    """The scope changes the ledger recorded after `after`: (kind, section, value, source)."""
    return [(e["kind"], e["section"], e["value"], e["source"]) for e in s.log.events(after)
            if e["kind"] in ("scope.add", "scope.remove")]


def test_concurrent_scope_writers_lose_no_update(tmp_path):
    """Threads (each with its own store) and another process write engagement.yaml at once; every rule lands in
    the file and in the ledger, and the ledger's scope equals the file."""
    import subprocess
    import sys

    from magi.engagement.loader import record_scope_rule
    d = scaffolded(tmp_path / "e", mode=None, scope_in=("10.0.0.5",))
    code = ("import sys; from magi.state import EventStore; from magi.engagement.loader import record_scope_rule\n"
            "from magi.config.paths import harness_path; from magi.config.schema import load_harness\n"
            "cfg = load_harness(harness_path())\n"
            "for i in range(5): record_scope_rule(sys.argv[1], EventStore(sys.argv[1]), f'p{i}.lab.example', 'allow', "
            "cfg=cfg, source='operator', actor='operator')")
    proc = subprocess.Popen([sys.executable, "-c", code, str(d)])
    errors: list[BaseException] = []

    def writer(t: int) -> None:
        try:
            store = EventStore(d)
            for i in range(5):
                record_scope_rule(d, store, f"t{t}-{i}.lab.example", "allow", cfg=frozen_cfg(), source="operator",
                                  actor="operator")
        except BaseException as e:  # noqa: BLE001
            errors.append(e)
    threads = [threading.Thread(target=writer, args=(t,)) for t in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert proc.wait(60) == 0 and not errors
    want = {("in", "host", f"t{t}-{i}.lab.example") for t in range(3) for i in range(5)} | \
           {("in", "host", f"p{i}.lab.example") for i in range(5)} | {("in", "host", "10.0.0.5")}
    assert _scope(d) == want and _ledger_scope(d) == want
    s = EventStore(d)
    assert len(s.state["scope_rules"]) == len(want) - 1 and s.verify()          # every rule, the scope entry aside
