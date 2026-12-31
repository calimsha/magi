"""Typed accounts (`state/accounts.py`): records carry a typed account beside the text describing it; one
account owes its foothold checks once however it is worded, and a facet keeps every account it achieved."""

from fixtures.ledger_seed import as_worker, mk, seed, session_says, spawn

from magi.state import obligations as OB
from magi.state.accounts import Account, key, named

# one account as sessions word it in `access`, and the typed form each gives beside it
SVC_WEB = (
    ("north\\svc_web (domain service account) interactive PowerShell on DC01", "NORTH\\svc_web"),
    (("NORTH\\svc_web (domain service account) on DC01 — code execution as the web server's process "
      "identity via its upload form"),
     {"name": "svc_web", "realm": "NORTH", "kind": "service"}),
    ("NORTH\\svc_web interactive PowerShell on DC01 (medium integrity, Domain Users only)",
     "svc_web@NORTH"),
)
REALM_FORMS = ("NORTH\\svc_web", "svc_web@NORTH", "svc_web")


def test_one_account_name_in_any_form_has_one_key_and_its_text_keys_back():
    for text in REALM_FORMS:
        account = named(text)
        assert account is not None and key(account) == "svc_web"
        assert key(account.text) == key(account)
    for text in ("NT AUTHORITY\\SYSTEM", "NETWORK SERVICE", "ACME\\svc_mail"):
        account = named(text)
        assert account is not None and key(account.text) == key(account)
    assert Account.model_validate({"name": "CORP\\bob"}) == Account(name="bob", realm="CORP")
    assert named("ACME\\") is None and named("a@b@c") is None and named("two lines\nname") is None
    assert named("x" * 201) is None
    assert Account(name="Administrator").text == "Administrator"
    assert Account(name="svc", realm="CORP", kind="service").text == "CORP\\svc"


def test_an_account_that_runs_commands_owes_its_checks_once_answered_by_facts_that_name_its_realm(tmp_path):
    """R4: each account that runs commands on the host owes its foothold checks, once however a session words it and whichever
    credential gave it; a Windows builtin is one too. The host's own account and its domain's of one name are two, and a fact of
    one answers nothing of the other."""
    s = mk(tmp_path)
    seed(s, "h1")
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": "h1", "source": "engagement.yaml"})
    s.apply({"kind": "directory.upsert", "domain": "north.test", "netbios": "NORTH", "hosts": ["h1"]})
    spawn(s, "h1", worker_id="worker:w1")

    def owing() -> set[tuple[str | None, str | None]]:
        return {(o.identity, o.check) for o in OB.owed(*s.snapshot(), "h1")}

    def answers(who: str) -> None:
        as_worker(s, {"kind": "map.upsert_host", "host": "h1", "facts": [f"foothold.{check}={who}|checked" for check, _ in OB.CHECKS]}, "worker:w1")
    as_worker(s, session_says("runs", "h1", accounts=["svc_web"], realm="NORTH"), "worker:w1")
    as_worker(s, session_says("runs", "h1", accounts=["svc_web"], realm="north.test"), "worker:w1")
    as_worker(s, session_says("admin", "h1", accounts=["svc_web"]), "worker:w1")
    as_worker(s, session_says("runs", "h1", accounts=["NT AUTHORITY SYSTEM"]), "worker:w1")
    as_worker(s, session_says("admin", "h1", accounts=["shop"], service="443/tcp", place="service"), "worker:w1")
    owed = {who for who, _ in owing()}
    assert owed == {"north.test\\svc_web", "svc_web", "NT AUTHORITY SYSTEM"}
    assert owing() == {(who, check) for who in owed for check, _ in OB.CHECKS}
    answers("NORTH\\Svc_Web")
    assert {who for who, _ in owing()} == owed - {"north.test\\svc_web"}
    answers("svc_web")
    answers("h1\\NT AUTHORITY SYSTEM")
    assert owing() == set()
