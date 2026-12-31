"""The `nxc-logins` format (`magi.ingest.nxc.parse_nxc_logins`) over the lines NetExec prints for each login (its commit
b81f90d: `nxc/logger.py`, `nxc/connection.py` and `nxc/protocols/`): what each service's line answers for its account,
which lines are no login, and in which order the answers are kept. The secret stands in the line and in no event."""
import json

import pytest

from magi.ingest import ingest
from magi.state import models as M

HOST, NAME = "10.0.0.5", "FS01"
SECRET = "Winter2026!"
NT = "c7a03c565c68c6fac5f8913fab576ebd"


def line(label: str, said: str, host: str = HOST) -> str:
    """`said` as nxc's logger prints it for one host of a protocol."""
    return f"{label:<24} {host:<15} {445:<6} {NAME:<16} {said}"


def logins(*lines: str) -> list[dict]:
    """The events of `lines`, each one the ledger's model takes."""
    events = ingest("\n".join(lines) + "\n", "nxc-logins")
    for e in events:
        M.LoginSeen.model_validate(e)
    return events


def answer(label: str, said: str) -> tuple[str, str, str, str] | None:
    """(service, realm, account, answer) of one line; None when it is no login."""
    events = logins(line(label, said))
    if not events:
        return None
    (event,) = events
    ((said_, hosts),) = event["answers"].items()
    ((host, (account,)),) = hosts.items()
    assert host == HOST
    return event["service"], event["realm"], account, said_


@pytest.mark.parametrize("label, said, service, expected", [
    ("SMB", f"[+] CORP.lab\\jdoe:{SECRET} (Pwn3d!)", "smb", "admin"),
    ("SMB", f"[+] CORP.lab\\jdoe:{NT} ", "smb", "opened"),
    ("SMB", "[+] CORP.lab\\jdoe from ccache (Pwn3d!)", "smb", "admin"),
    ("LDAP", f"[+] CORP.lab\\jdoe:{SECRET} (Pwn3d!)", "ldap", "admin"),
    ("LDAPS", "[+] CORP.lab\\jdoe from certificate ", "ldap", "opened"),
    ("LDAPS", "[+] CORP.lab\\jdoe ", "ldap", "opened"),
    ("LDAPS", "[+] CORP.lab\\jdoe (Pwn3d!)", "ldap", "admin"),
    ("MSSQL", f"[+] CORP.lab\\jdoe:{SECRET} (Pwn3d!)", "mssql", "admin"),
    ("WMI", f"[+] CORP.lab\\jdoe:{SECRET} (Pwn3d!)", "wmi", "admin"),
    ("WMI", f"[+] CORP.lab\\jdoe:{SECRET} ", "wmi", "opened"),
    # the mark follows every WinRM login, and over RDP says that a session opened
    ("WINRM", f"[+] CORP.lab\\jdoe:{SECRET} (Pwn3d!)", "winrm", "opened"),
    ("WINRM-SSL", f"[+] CORP.lab\\jdoe:{SECRET} (Pwn3d!)", "winrm", "opened"),
    ("RDP", f"[+] CORP.lab\\jdoe:{SECRET} (Pwn3d!)", "rdp", "opened"),
    ("RDP", f"[+] CORP.lab\\jdoe:{SECRET} ", "rdp", "restricted"),
    ("RDP", "[+] CORP.lab\\jdoe from ccache", "rdp", "restricted"),
    # a secret that ends as the mark does, and a mark the operator renamed
    ("SMB", "[+] CORP.lab\\jdoe:x (Pwn3d!) ", "smb", "opened"),
    ("SMB", f"[+] CORP.lab\\jdoe:{SECRET} (owned)", "smb", "opened"),
])
def test_a_login_that_passed_gives_the_right_its_service_tested(label, said, service, expected):
    assert answer(label, said) == (service, "corp.lab", "jdoe", expected)


@pytest.mark.parametrize("label, tail, expected", [
    ("SMB", " STATUS_LOGON_FAILURE ", "refused"),
    ("SMB", " KDC_ERR_PREAUTH_FAILED ", "refused"),                 # magenta, as a restriction is, and a wrong secret
    ("SMB", " STATUS_ACCOUNT_LOCKED_OUT ", "locked"),
    ("SMB", " STATUS_PASSWORD_MUST_CHANGE ", "restricted"),
    ("SMB", " STATUS_ACCESS_DENIED ", "unseen"),
    ("SMB", " KDC_ERR_CLIENT_REVOKED ", "unseen"),
    ("SMB", " STATUS_LOGON_FAILURE The NETBIOS connection with the remote host timed out.", "unseen"),
    ("LDAP", " STATUS_ACCOUNT_DISABLED", "restricted"),
    ("LDAP", " USER_ACCOUNT_LOCKED", "locked"),
    ("LDAP", " ", "unseen"),
    ("LDAP", " STATUS_ACCOUNT_DISABLED ", "unseen"),                # the end of a secret, before an empty status
    ("LDAP", " Error connecting to the domain, are you sure LDAP service is running on the target? ", "unseen"),
    ("RDP", " (STATUS_WRONG_PASSWORD )", "refused"),
    ("RDP", " (STATUS_ACCOUNT_LOCKED_OUT)", "locked"),
    ("RDP", " (User valid but cannot connect)", "unseen"),
    ("WMI", " (STATUS_LOGON_TYPE_NOT_GRANTED)", "restricted"),
    ("WMI", " (DCERPC RUNTIME ERROR: CODE: 0X5 - RPC_S_ACCESS_DENIED )", "unseen"),
    ("WINRM", "", "refused"),
    ("WINRM", " HTTPConnectionPool(host='10.0.0.5', port=5985): Read timed out.", "unseen"),
    ("MSSQL", " (Login failed for user 'CORP\\jdoe'. Please try again with or without '--local-auth')", "refused"),
    ("MSSQL", (" (Login failed for user 'jdoe' because the account is currently locked out. The system administrator can "
               "unlock it. Please try again with or without '--local-auth')"), "locked"),
    ("MSSQL", (" (Login failed for user 'jdoe'.  Reason: The password of the account has expired. Please try again with or "
               "without '--local-auth')"), "restricted"),
    ("MSSQL", (" (Login failed. The login is from an untrusted domain and cannot be used with Integrated authentication. "
               "Please try again with or without '--local-auth')"), "unseen"),
    ("MSSQL", " ", "unseen"),
])
def test_a_login_that_failed_is_refused_only_where_the_server_said_the_secret_is_wrong(label, tail, expected):
    found = answer(label, f"[-] corp.lab\\jdoe:{SECRET}{tail}")
    assert found is not None and found[1:] == ("corp.lab", "jdoe", expected)


@pytest.mark.parametrize("label, said, expected", [
    ("SSH", f"[+] root:{SECRET} (Pwn3d!) Linux - Shell access!", "admin"),
    ("SSH", f"[+] root:{SECRET} (Pwn3d!) with UAC - Windows - Shell access!", "admin"),
    # two blanks stand where the mark would: a shell without the administrator's right
    ("SSH", f"[+] root:{SECRET}  Linux - Shell access!", "runs"),
    ("SSH", f"[+] root:{SECRET} (keyfile: /workspace/id_rsa)  Network Devices - Shell access!", "runs"),
    ("SSH", f"[+] root:{SECRET}  Linux", "opened"),
    ("SSH", "[+] root:x - Shell access!  Linux", "opened"),
    ("SSH", "[+] root:x  Shell access!  Windows", "opened"),
    ("SSH", f"[+] root:{SECRET} (keyfile: /workspace/id_rsa)  Network Devices", "opened"),
    ("SSH", "[+] root:x (Pwn3d!)  Linux - Shell access!", "runs"),
    ("SSH", f"[-] root:{SECRET}", "refused"),
    ("SSH", f"[-] root:{SECRET} Could not decrypt private key, invalid password", "unseen"),
    ("SSH", f"[-] root:{SECRET} Could not load private key, error: Private key file is encrypted", "unseen"),
    ("SSH", f"[-] root:{SECRET} Key type rejected by server (pubkey algorithm not allowed)", "unseen"),
    ("SSH", f"[-] root:{SECRET} Connection timed out", "unseen"),
    ("FTP", f"[+] root:{SECRET}", "opened"),
    ("FTP", "[+] root:x (Pwn3d!)", "opened"),
    ("FTP", "[+] anonymous: - Anonymous Login!", "opened"),
    ("FTP", f"[-] root:{SECRET} (Response:530 Login incorrect.)", "refused"),
    ("FTP", f"[-] root:{SECRET} (Response:421 Too many connections.)", "unseen"),
])
def test_an_account_of_ssh_and_ftp_is_the_hosts_own(label, said, expected):
    account = "anonymous" if "anonymous" in said else "root"
    assert answer(label, said) == (label.lower(), HOST, account, expected)


@pytest.mark.parametrize("said, realm", [
    (f"[+] {NAME}\\Administrator:{SECRET} (Pwn3d!)", HOST), (f"[+] \\Administrator:{SECRET} (Pwn3d!)", HOST),
    (f"[+] CORP\\Administrator:{SECRET} (Pwn3d!)", "corp")])
def test_a_domain_that_is_the_hosts_own_name_or_none_is_the_host(said, realm):
    assert answer("SMB", said) == ("smb", realm, "Administrator", "admin")


def test_a_guest_session_is_the_hosts_own_and_says_nothing_of_another_accounts_secret():
    assert answer("SMB", f"[+] CORP.lab\\jdoe:{SECRET} (Guest)") == ("smb", HOST, "jdoe", "unseen")
    assert answer("SMB", "[+] CORP.lab\\guest: (Guest)") == ("smb", HOST, "guest", "opened")


@pytest.mark.parametrize("text", [
    line("SMB", "[*] Windows Server 2019 Build 17763 x64 (name:FS01) (domain:corp.lab) (signing:False) (SMBv1:False)"),
    line("SMB", f"corp.lab\\jdoe:{SECRET} (Pwn3d!)"),
    line("SMB", f"Administrator:500:aad3b435b51404eeaad3b435b51404ee:{NT}:::"),
    f"[10:22:31] INFO     {line('SMB', f'[+] corp.lab\\jdoe:{SECRET} (Pwn3d!)')}",
    f"           DEBUG    Adding credential: corp.lab/jdoe:{SECRET}",
    f"[10:22:31] ERROR    Internal Paramiko error for root:{SECRET}, Error reading SSH protocol banner",
    line("SMB", "[+] corp.lab\\: "),
    line("SMB", "[+] corp.lab\\jdoe account vulnerable to asreproast attack"),
    line("LDAP", "[+] corp.lab\\jdoe account vulnerable to asreproast attack "),
    line("SMB", "[+] corp.lab\\Administrator through S4U with svc_web (Pwn3d!)"),
    line("SMB", "[-] CCache Error: No such file"),
    line("SMB", "[-] Broken Pipe Error while attempting to login"),
    line("SMB", r"[+] Enumerated users of local groups: BUILTIN\Administrators"),
    line("SMB", r"[+] ST saved to: C:\tickets\jdoe"),
    line("SSH", '[+] Created file "a:b" on "/tmp/a:b"'),
    line("SSH", "[-] Execute command failed, error: EOF"),
    line("FTP", "[+] Downloaded: notes.txt"),
    line("FTP", "[+] Uploaded: a.txt to b.txt"),
    line("FTP", "[-] Failed to change directory. Response: (550 Failed to change directory.)"),
    line("FTP", "[-] 450: no transfer"),
    line("VNC", f"[+] {SECRET} (Pwn3d!)"),
    line("SPIDER_PLUS", f"[+] corp.lab\\jdoe:{SECRET} "),
    line("SMB", f"[+] corp.lab\\{'a' * 257}:{SECRET} "),
    line("SMB", f"[+] corp.lab\\jd\x07oe:{SECRET} "),
    "",
])
def test_a_line_that_names_no_account_the_login_was_made_with_is_no_login(text):
    assert logins(text) == []


@pytest.mark.parametrize("label, place", [
    ("SMB", "host"), ("WINRM", "host"), ("RDP", "host"), ("WMI", "host"), ("LDAP", "service"), ("MSSQL", "service")])
def test_a_directorys_or_a_databases_administrator_holds_the_service_and_not_its_host(label, place):
    (event,) = logins(line(label, f"[+] corp.lab\\jdoe:{SECRET} (Pwn3d!)"))
    assert event["place"] == place


def test_colours_and_a_terminals_line_ends_change_nothing():
    said = f"\x1b[1m\x1b[34mSMB\x1b[0m         {HOST}  445    FS01   \x1b[1m\x1b[32m[+]\x1b[0m corp.lab\\jdoe:{SECRET} \x1b[33m(Pwn3d!)\x1b[0m\r"
    (event,) = logins(said)
    assert event["answers"] == {"admin": {HOST: ["jdoe"]}}


def test_an_account_shaped_as_a_token_is_kept_whole():
    assert answer("SMB", f"[-] corp.lab\\{NT}:{SECRET} STATUS_LOGON_FAILURE ") == ("smb", "corp.lab", NT, "refused")


def test_a_pair_met_again_starts_another_event_so_each_refusal_and_the_success_after_it_are_kept_in_order():
    def tried(account: str, tail: str, host: str = HOST) -> str:
        return line("SMB", f"[{'-' if tail else '+'}] corp.lab\\{account}:{SECRET} {tail}", host)
    refused = "STATUS_LOGON_FAILURE "
    events = logins(tried("ann", refused), tried("bob", refused), tried("ann", refused, "10.0.0.6"),
                    tried("ann", refused), tried("bob", ""),
                    tried("ann", ""), tried("ann", refused))
    assert [e["answers"] for e in events] == [
        {"refused": {HOST: ["ann", "bob"], "10.0.0.6": ["ann"]}},
        {"refused": {HOST: ["ann"]}, "opened": {HOST: ["bob"]}},
        {"opened": {HOST: ["ann"]}},
        {"refused": {HOST: ["ann"]}}]


def test_a_change_of_service_or_realm_starts_another_event():
    events = logins(line("SMB", f"[+] corp.lab\\ann:{SECRET} "), line("LDAP", f"[+] corp.lab\\ann:{SECRET} "),
                    line("LDAP", f"[+] dev.lab\\ann:{SECRET} "), line("SMB", f"[+] corp.lab\\bob:{SECRET} "))
    assert [(e["service"], e["realm"]) for e in events] == [
        ("smb", "corp.lab"), ("ldap", "corp.lab"), ("ldap", "dev.lab"), ("smb", "corp.lab")]


def test_a_spray_of_more_accounts_than_one_event_holds_keeps_every_account():
    accounts = [f"user{n}" for n in range(4001)]
    events = logins(*(line("SMB", f"[-] corp.lab\\{a}:{SECRET} STATUS_LOGON_FAILURE ") for a in accounts))
    kept = [e["answers"]["refused"][HOST] for e in events]
    assert [len(k) for k in kept] == [2000, 2000, 1] and [a for batch in kept for a in batch] == accounts


@pytest.mark.timeout(2)
def test_a_long_mssql_failure_message_is_read_without_backtracking():
    rest = " (Login failed for user '" * 40000 + "'."
    events = logins(line("MSSQL", f"[-] corp.lab\\ann:Winter2026!{rest}"))
    assert events == [{"kind": "login.seen", "service": "mssql", "place": "service", "realm": "corp.lab",
                       "answers": {"unseen": {HOST: ["ann"]}}}]


@pytest.mark.security
@pytest.mark.parametrize("secret", [
    SECRET, NT, f"aad3b435b51404eeaad3b435b51404ee:{NT}", "zanzi bar", "zanzi:bar", "zanzi\\bar:x", "zanzi (Pwn3d!)",
    "zanzi STATUS_LOGON_FAILURE", "zanzi from ccache", "zanzi (Response:530 x)", "zanzi [+] corp.lab\\zanzi:x"])
def test_login_values_never_enter_observations(secret):
    """Of each line of each service that prints a secret, passed or failed, the events hold the account and no part of the
    secret, whatever it is shaped as."""
    domain = [line(label, f"[{mark}] corp.lab\\jdoe:{secret}{tail}")
              for label in ("SMB", "LDAP", "LDAPS", "MSSQL", "WINRM", "WINRM-SSL", "RDP", "WMI")
              for mark, tail in (("+", " "), ("+", " (Pwn3d!)"), ("+", " (Guest)"), ("-", ""), ("-", " "),
                                 ("-", " STATUS_LOGON_FAILURE "), ("-", " (STATUS_LOGON_FAILURE)"), ("-", " timed out"))]
    local = [line("SSH", f"[+] jdoe:{secret} (Pwn3d!) Linux - Shell access!"), line("SSH", f"[-] jdoe:{secret}"),
             line("SSH", f"[-] jdoe:{secret} Connection timed out"), line("FTP", f"[+] jdoe:{secret}"),
             line("FTP", f"[-] jdoe:{secret} (Response:530 Login incorrect.)")]
    events = logins(*domain, *local)
    assert {e["service"] for e in events} == {"smb", "ldap", "mssql", "winrm", "rdp", "wmi", "ssh", "ftp"}
    assert {a for e in events for hosts in e["answers"].values() for names in hosts.values() for a in names} == {"jdoe"}
    assert {e["realm"] for e in events} == {"corp.lab", HOST}
    text = json.dumps(events)
    for part in (secret, SECRET, NT, "zanzi", "aad3b435"):
        assert part not in text, part
