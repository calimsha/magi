import os

import pytest
import yaml
from fixtures.coordinator import coordinator, idle_runtime
from fixtures.engyaml import (
    amend_engagement,
    doc_of,
    engagement_model,
    new_engagement,
    text_of,
    with_provided,
)
from fixtures.frozen import frozen_cfg
from fixtures.perms import mode_of as _mode
from fixtures.profiles import profiles, sides
from fixtures.worker import scaffolded
from pydantic import ValidationError

from magi.engagement.intake import BriefIntake, apply_intake, current_brief, mark, sha256_of, unread_brief
from magi.engagement.layout import INTAKE_MARKER
from magi.engagement.loader import (
    EngagementError,
    add_scope_entry,
    load_engagement,
    record_scope_rule,
    scope_entry_for,
)
from magi.engagement.profile import check_against_profiles
from magi.exec.scope import ScopeCheck
from magi.state import EventStore, Refused

# The key and the token are split so no literal of their shape sits in the source.
_AWS = "AKIA" + "IOSFODNN7EXAMPLE"
_JWT = "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiJzdmMtYmFja3VwIn0" + ".c2lnbmF0dXJlLXZhbHVl"
GATED_BRIEF = ("# acme\nYou start with contractor / Contractor2026! on the jump host.\n"
               f"Backup service password: Svc-Backup-77. Cloud key {_AWS}, API bearer {_JWT}.\n"
               "Intranet: https://ops:Ops-Pass-31@intranet.acme.example/ (read-only).\n"
               "In scope: 10.0.0.0/24. Contact soc@acme.example before anything loud.\n")


@pytest.mark.security
@pytest.mark.parametrize("type_", ["client", "lab"])
def test_c3_a_prompt_carries_the_brief_as_written_but_a_provided_credential_as_its_reference(tmp_path, type_):
    """C3: a prompt's brief shows a provided credential as its reference, never its value, and every other word as
    written, an unregistered password too. The planner's session reads it always, any other only while nobody has."""
    d, value = new_engagement(tmp_path / type_, type_, type_), "Contractor2026!"
    (d / "brief.md").write_text(GATED_BRIEF)
    assert current_brief(d) == GATED_BRIEF                              # nothing is provided yet
    got = BriefIntake.model_validate({
        "credentials": [{"username": "contractor", "secret": value}], "scope_in": [{"kind": "cidr", "value": "10.0.0.0/24"}]})
    old = os.umask(0o022)
    try:
        apply_intake(d, got, *profiles(type_), cfg=frozen_cfg())
        shown = GATED_BRIEF.replace(value, "[secret: evidence/provided/contractor.password]")
        assert current_brief(d) == unread_brief(d) == shown != GATED_BRIEF
        mark(d, brief=sha256_of(GATED_BRIEF))
    finally:
        os.umask(old)
    assert (current_brief(d), unread_brief(d)) == (shown, "") and _mode(d / INTAKE_MARKER) == 0o600
    more = "Also in scope: 10.1.0.0/24.\n"
    (d / "brief.md").write_text(GATED_BRIEF + more)                                    # the operator's edit: nobody has read it
    assert unread_brief(d) == shown + more


def test_an_intake_the_ledger_refuses_leaves_no_secret_file(tmp_path):
    d = new_engagement(tmp_path / "acme", "acme", "client")
    (d / "brief.md").write_text(GATED_BRIEF)
    got = BriefIntake.model_validate({"credentials": [{"username": "contractor", "secret": "Contractor2026!"}],
                                      "scope_in": [{"kind": "cidr", "value": "10.0.0.0/24"}]})
    with EventStore(d, readonly=True) as closed, pytest.raises(Refused):
        apply_intake(d, got, *profiles("client"), cfg=frozen_cfg(), store=closed)
    assert "provided_credentials" not in (doc_of(d).get("roe") or {}) and not list((d / "creds").glob("*"))
    with EventStore(d) as store:
        apply_intake(d, got, *profiles("client"), cfg=frozen_cfg(), store=store)
    assert (d / "creds" / "contractor.password").read_text() == "Contractor2026!"


def test_a_reference_in_a_brief_stands_whatever_word_of_it_is_a_provided_secret(tmp_path):
    """One account's password is `password` and another's `secret`, words a reference is written with: each is
    replaced once, and the references in the brief are the ones the pod holds."""
    d = with_provided(new_engagement(tmp_path / "e", "e", "lab"), {"username": "admin", "secret_file": "creds/admin"}, secret="password")
    amend_engagement(d, roe=lambda cur: {**cur, "provided_credentials": [
        *cur["provided_credentials"], {"username": "bob", "secret_file": "creds/bob"}]})
    (d / "creds" / "bob").write_text("secret")
    (d / "brief.md").write_text("admin / password, bob / secret, see evidence/provided/admin.password\n")
    assert current_brief(d) == ("admin / [secret: evidence/provided/admin.password], bob / [secret: evidence/provided/bob.password], "
                                "see evidence/provided/admin.password\n")


# ---------------------------------------------------------------- retention: private files, log redaction, purge
@pytest.mark.security
def test_engagement_files_and_dirs_are_private_from_creation(tmp_path, monkeypatch):
    """Directories are 0700 and files 0600 whatever the umask. `restrict_tree` tightens an older engagement but not
    the pod's `workspace/`, and reports an entry it may not chmod."""
    import os
    from pathlib import Path

    from magi.engagement.loader import restrict_tree, save_provided_creds, write_engagement
    from magi.engagement.models import ProvidedSecret
    old = os.umask(0o022)
    try:
        d = new_engagement(tmp_path / "clients" / "acme", "acme", "client")
        assert _mode(d) == 0o700 and _mode(d / "findings") == 0o700 and _mode(d / "transcripts") == 0o700
        for f in ("engagement.yaml", "brief.md", "magi.db"):
            assert _mode(d / f) == 0o600, f
        doc = yaml.safe_load((d / "engagement.yaml").read_text())
        save_provided_creds(d, doc, [ProvidedSecret(label="bob", type="password", secret="pw-1")])
        write_engagement(d, doc)
        assert _mode(d / "engagement.yaml") == 0o600 and _mode(d / "creds") == 0o700 and _mode(d / "creds" / "bob.password") == 0o600
        EventStore(d).apply({"kind": "journal", "category": "operator", "text": "after creation"})
        for f in d.glob("magi.db*"):                         # SQLite's -wal/-shm take the database file's mode
            assert _mode(f) == 0o600, f.name

        legacy = tmp_path / "old"
        (legacy / "findings").mkdir(parents=True)
        (legacy / "findings" / "F-1.md").write_text("finding")
        (legacy / "coordinator.log").write_text("{}\n")
        (legacy / "link").symlink_to(tmp_path / "outside.txt")
        (tmp_path / "outside.txt").write_text("not ours")
        (legacy / "workspace" / "jobs").mkdir(parents=True)
        (legacy / "workspace" / "jobs" / "out.txt").write_text("the pod's")
        (legacy / "workspace" / "jobs" / "out.txt").chmod(0o644)
        (legacy / "foreign.txt").write_text("another owner's")
        real_chmod = Path.chmod

        def chmod(self, mode, **kw):
            if self.name == "foreign.txt":
                raise PermissionError(1, "Operation not permitted", str(self))
            real_chmod(self, mode, **kw)
        monkeypatch.setattr(Path, "chmod", chmod)
        assert restrict_tree(legacy) == [str(legacy / "foreign.txt")]
        monkeypatch.undo()
        assert _mode(legacy) == 0o700 and _mode(legacy / "findings") == 0o700
        assert _mode(legacy / "findings" / "F-1.md") == 0o600 and _mode(legacy / "coordinator.log") == 0o600
        assert _mode(tmp_path / "outside.txt") == 0o644                    # a symlink target is never touched
        assert _mode(legacy / "workspace" / "jobs" / "out.txt") == 0o644   # the pod's workspace is left to its users
    finally:
        os.umask(old)


def test_a_coordinator_start_re_tightens_what_an_older_engagement_left_readable_but_the_pods_workspace(tmp_path):
    d = scaffolded(tmp_path / "e", scope_in=("10.0.0.5",))
    (d / "findings" / "F-1.md").write_text("finding")
    (d / "workspace" / "jobs").mkdir(parents=True)
    (d / "workspace" / "jobs" / "out.txt").write_text("the pod's")
    tree = [d, *(p for p in d.rglob("*") if not p.is_symlink())]
    for p in tree:
        p.chmod(0o755 if p.is_dir() else 0o644)
    coordinator(d, idle_runtime())
    ours = [p for p in tree if "workspace" not in p.relative_to(d).parts]
    assert d / "brief.md" in ours and d / "findings" / "F-1.md" in ours
    assert {str(p.relative_to(d)): oct(_mode(p)) for p in ours if _mode(p) != (0o700 if p.is_dir() else 0o600)} == {}
    assert (_mode(d / "workspace"), _mode(d / "workspace" / "jobs" / "out.txt")) == (0o755, 0o644)


def test_gated_coordinator_log_redacts_worker_free_text(tmp_path):
    """On a type that gates secrets, worker text reaching coordinator.log is redacted, also where the kept prefix cuts
    a secret in two. A lab logs it as written."""
    import asyncio
    import json
    from types import SimpleNamespace

    from magi.coordinator.telemetry import Telemetry
    from magi.engagement.layout import LOG_FILE
    jwt = "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "SflKxwRJSMeKKF2QT4fwpM"
    events = [("text", "logged in with password: Hunter2pass! as admin"), ("thought", f"the session token {jwt} works"),
              ("tool_result", "DB_PASSWORD=S3cr3tValue99\nuid=0(root)"), ("tool_result", "x" * 590 + " password: Hunter2pass!"),
              ("tool_call", "sshpass -p Hunter2pass! ssh admin@10.0.0.5")]
    secrets = ("Hunter2pass", "Hun", jwt[:20], "S3cr3tValue99")

    def logged(redact: bool) -> list[str]:
        d = tmp_path / ("gated" if redact else "lab")
        d.mkdir()
        sink = Telemetry(d, lambda m: None, redact_secrets=redact).sink("handler-1")

        async def turn() -> None:
            for kind, text in events:
                sink(SimpleNamespace(kind=kind, text=text, data={}))
        asyncio.run(turn())
        assert _mode(d / LOG_FILE) == 0o600
        return [json.loads(ln)["text"] for ln in (d / LOG_FILE).read_text().splitlines()]

    gated = logged(True)
    assert not [t for t in gated for s in secrets if s in t], gated
    assert gated[0] == "logged in with password: [secret: redacted] as admin" and "uid=0(root)" in gated[2]
    assert len(gated[3]) == 600 and gated[4] == "sshpass -p *** ssh admin@10.0.0.5"
    lab = logged(False)
    assert lab[:3] == [t for _k, t in events[:3]] and "Hunter2pass" in lab[4]


def test_a_login_check_holds_no_secret_and_egress_allow_holds_addresses_only():
    """engagement.yaml and the ledger carry `roe.login_check`, so nothing in it may read as a secret. A type that
    contacts nothing refuses to run with one."""
    ok = {"url": "https://app.example.com:8443/login?next=%2F", "success": "Location: /home"}
    lc = engagement_model("client", roe={"login_check": ok}).roe.login_check
    assert lc is not None and (lc.host, lc.username_field, lc.password_field) == ("app.example.com", "username", "password")
    v6 = engagement_model(roe={"login_check": {**ok, "url": "http://[2001:db8::1]/login"}}).roe.login_check
    assert v6 is not None and v6.host == "2001:db8::1"
    for bad in ({"url": "https://svc:pw@app.example.com/login"}, {"url": "ftp://app.example.com/login"},
                {"url": "app.example.com/login"}, {"url": f"https://app.example.com/login?token={_JWT}"},
                {"username_field": "user=admin"}, {"password_field": "p@ss"}, {"success": " "}, {"success": "a\nb"},
                {"success": _AWS}):
        with pytest.raises(ValidationError, match=r"roe\.login_check"):
            engagement_model(roe={"login_check": {**ok, **bad}})
    assert engagement_model(roe={"egress_allow": ["203.0.113.7", " 2001:db8::/48 "]}).roe.egress_allow == [
        "203.0.113.7", "2001:db8::/48"]
    for bad in ("the office", "203.0.113.0/40", "vpn.example.com"):
        with pytest.raises(ValidationError, match=r"roe\.egress_allow"):
            engagement_model(roe={"egress_allow": [bad]})
    osint = engagement_model("osint", roe={"login_check": ok})
    assert any("roe.login_check" in p for p in check_against_profiles(osint, *profiles("osint")))
    client = engagement_model("client", roe={"login_check": ok})
    assert not any("roe.login_check" in p for p in check_against_profiles(client, *profiles("client")))


def test_a_login_only_host_that_scope_in_names_or_covers_is_refused_at_load(tmp_path):
    """`scope.login_only` takes hostnames, addresses and `*.suffix` values, compared as hostnames are. A scope.in that
    names or covers one is refused at load; scope.out may name one."""
    d = new_engagement(tmp_path / "c1", "c1", "client")
    for (kind, value), login_only in ((("host", "sso.idp.test"), "SSO.idp.test."),
                                      (("domain", "*.idp.test"), "sso.idp.test"),
                                      (("domain", "idp.test"), "sso.idp.test"),
                                      (("domain", "*.lab.test"), "*.idp.lab.test"),
                                      (("host", "app.idp.test"), "*.idp.test"),
                                      (("cidr", "203.0.113.0/24"), "203.0.113.20"),
                                      (("url", "https://sso.idp.test/app"), "sso.idp.test"),
                                      (("host", "2001:db8::5"), "2001:DB8:0::5"),
                                      (("host", "10.0.0.9"), "::ffff:10.0.0.9"),
                                      (("cidr", "10.0.0.0/24"), "::ffff:10.0.0.9")):
        amend_engagement(d, scope={"in": [{"kind": kind, "value": value}], "login_only": [login_only]})
        with pytest.raises(EngagementError, match="a host in scope for testing is an ordinary target"):
            load_engagement(d)
    # a `host` entry written `*.suffix` is no wildcard: refused whatever login_only holds (`addresses.entry_term`)
    amend_engagement(d, scope={"in": [{"kind": "host", "value": "*.idp.test"}], "login_only": ["sso.idp.test"]})
    with pytest.raises(EngagementError, match=r"write a wildcard as `domain: \*\.idp\.test`"):
        load_engagement(d)
    for bad in ("203.0.113.0/24", "sso", "https://sso.idp.test/"):
        with pytest.raises(ValidationError, match=r"scope\.login_only"):
            engagement_model("client", scope={"login_only": [bad]})
    amend_engagement(d, scope={"in": [{"kind": "host", "value": "app.acme.test"},
                                      {"kind": "cidr", "value": "10.0.0.0/24"}],
                               "out": [{"kind": "host", "value": "sso.idp.test"}],
                               "login_only": ["sso.idp.test", "*.idp2.test", "10.0.1.5"]})
    assert load_engagement(d).scope.login_only == ["sso.idp.test", "*.idp2.test", "10.0.1.5"]


def test_an_allow_of_a_login_only_host_records_no_rule_and_no_entry_and_a_deny_still_excludes_it(tmp_path):
    """An allow of a login-only host records nothing and says why, and scope.in takes no entry for it. A deny records
    its rule and excludes the host from the declared scope and every worker's."""
    cfg = frozen_cfg()
    d = new_engagement(tmp_path / "c1", "c1", "client", cfg=cfg)
    amend_engagement(d, scope={"in": [{"kind": "host", "value": "app.acme.test"}], "login_only": ["*.idp.test"]})
    store = EventStore(d)
    before = text_of(d)
    deltas, outcome = record_scope_rule(d, store, "SSO.idp.test", "allow", cfg=cfg, source="operator", actor="operator")
    assert "sso.idp.test" in outcome and "scope.login_only" in outcome
    assert deltas and all(dl.endswith("engagement.yaml)") and "sso" not in dl.lower() for dl in deltas)  # the hand edit, read
    assert text_of(d) == before and store.state.get("scope_rules", []) == []
    assert ScopeCheck.from_engagement(load_engagement(d), rules=store).classify("sso.idp.test") == "login-only"
    doc = doc_of(d)
    assert add_scope_entry(doc, scope_entry_for("sso.idp.test", ""), "in", work="pentest") == "login-only" and doc == doc_of(d)
    deltas, outcome = record_scope_rule(d, store, "sso.idp.test", "deny", cfg=cfg, source="operator", actor="operator")
    assert deltas and outcome == "added"
    eng = load_engagement(d)
    worker = ScopeCheck.from_engagement(eng, *sides("client"), cfg["pods"], rules=store)
    assert worker is not None and worker.verdict("curl https://login.idp.test/") is None
    for sc in (worker, ScopeCheck.from_engagement(eng, rules=store)):
        assert sc.classify("sso.idp.test") == "excluded"
        v = sc.verdict("curl https://sso.idp.test/login")
        assert v is not None and (v.host, v.explicit) == ("sso.idp.test", True)
