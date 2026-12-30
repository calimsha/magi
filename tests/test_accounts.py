"""Typed accounts (`state/accounts.py`): records carry a typed account beside the text describing it; one
account owes its foothold checks once however it is worded, and a facet keeps every account it achieved."""

from fixtures.ledger_seed import as_worker, mk, refused, seed, spawn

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


def test_an_account_owes_its_checks_once_however_a_session_words_it_and_one_in_words_alone_is_refused(tmp_path):
    """R4: each identity a row gained owes its foothold checks, once however it is worded or typed; a Windows
    builtin is an identity too, which facts answer."""
    s = mk(tmp_path)
    seed(s, "h1")
    spawn(s, "h1", worker_id="worker:w1")
    record = {"kind": "attempt", "scope_item": "h1", "facet": "code execution", "outcome": "achieved",
              "not_a_finding": "a milestone of the chain its finding documents"}

    def owing() -> set[tuple[str | None, str | None]]:
        return {(o.identity, o.check) for o in OB.owed(*s.snapshot(), "h1")}
    refused(s, {**record, "access": "interactive shell\nas the web service", "actor": "worker:w1"},
            match="account is not given")
    assert owing() == set()
    gained = [*({"access": text, "account": account} for text, account in SVC_WEB),
              *({"access": form} for form in REALM_FORMS), {"access": "NT AUTHORITY\\SYSTEM"},
              {"account": {"name": "CORP\\bob"}}]
    for given in gained:
        as_worker(s, {**record, **given}, "worker:w1")
    owed = {who for who, _ in owing()}
    assert owed == {"NORTH\\svc_web", "NT AUTHORITY\\SYSTEM", "CORP\\bob"}
    assert owing() == {(who, check) for who in owed for check, _ in OB.CHECKS}
    as_worker(s, {"kind": "map.upsert_host", "host": "h1", "facts": [
        f"foothold.{check}={who}|checked" for who in owed for check, _ in OB.CHECKS]}, "worker:w1")
    assert owing() == set()
