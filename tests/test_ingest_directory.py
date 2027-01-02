"""The directory parsers of `magi.ingest` (ldif, enum4linux-ng-json, smbmap-csv, nxc-db, nxc-anonymous,
ldap-anonymous) over realistic output of one domain's tools (tests/fixtures/ingest/: acme.lab, DC01 at
10.129.231.15): each yields exactly the directory, share and map observations its file holds, in the shape the
ledger's models record; none of the secrets or free text the files carry (passwords in descriptions and comments,
the run's password, NT hashes, userPassword, unicodePwd, LAPS passwords, nxc's password column) reaches an event; a
text not of the format is refused (ValueError); the run's identity reaches only the parsers that read it, and a
parse is still refused whole when it yields a kind that is no observation. A BloodHound collection is no parsed
format: it is the `bloodhound-zip` artifact kind (tests/test_artifacts_bloodhound.py)."""
import json
import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from magi import ingest as I
from magi.ingest.nxc import NXC_QUERY
from magi.state import models as M

FIXTURES = Path(__file__).parent / "fixtures" / "ingest"
SOURCE = "dc01.acme.lab"
DOMAIN_SID = "S-1-5-21-1111111111-2222222222-3333333333"


def sid(rid: int) -> str:
    return f"{DOMAIN_SID}-{rid}"


def builtin(rid: int) -> str:
    return f"S-1-5-32-{rid}"


def flags(*, enabled=True, no_preauth=False, never_expires=False, not_required=False, delegation=None) -> dict:
    """A user's account-control flags as a parser reads them off a known userAccountControl / acb / BloodHound."""
    out = {"enabled": enabled, "no_preauth": no_preauth, "pwd_never_expires": never_expires,
           "pwd_not_required": not_required}
    return {**out, "delegation": delegation} if delegation else out


def user(rid: int, name: str, **attrs) -> dict:
    return {"sid": sid(rid), "name": name, **attrs}


def group(group_sid: str, name: str) -> dict:
    return {"sid": group_sid, "name": name}


def member(m: str, g: str) -> dict:
    return {"member": m, "group": g}


def directory(**fields) -> dict:
    return {"kind": "directory.upsert", "domain": "acme.lab", "hosts": [], "source": SOURCE,
            "confidence": "high", "users": [], "groups": [], "computers": [], "memberships": [], "cas": [],
            "templates": [], **fields}


def read(name: str) -> str:
    return (FIXTURES / name).read_text()


def parse(data, fmt: str, **kw) -> list[dict]:
    """`ingest` as its callers call it, each event checked to be one the ledger's models record once the apply step
    has resolved a `user:<name>` identity."""
    events = I.ingest(data, fmt, source=SOURCE, **kw)
    for ev in events:
        resolved = json.loads(re.sub(r'"identity": "user:[^"]+"', '"identity": "authenticated"', json.dumps(ev)))
        M.parse_event(resolved)
    return events


# ---------------------------------------------------------------- the domain as LDIF sees it

DC01 = {"sid": sid(1000), "name": "DC01$", "dns_name": "dc01.acme.lab", "os": "Windows Server 2019 Standard",
        "enabled": True, "unconstrained": True}
WS01 = {"sid": sid(1109), "name": "WS01$", "dns_name": "ws01.acme.lab", "os": "Windows 10 Pro",
        "enabled": True, "unconstrained": False}

LDIF_EVENT = directory(
    sid=DOMAIN_SID,
    users=[user(500, "Administrator", **flags(never_expires=True), admincount=True, last_logon="2026-10-27"),
           user(501, "Guest", **flags(enabled=False, never_expires=True, not_required=True)),
           user(502, "krbtgt", **flags(enabled=False), admincount=True, has_spn=True),
           user(1103, "svc_sql", **flags(never_expires=True), has_spn=True, last_logon="2026-10-20"),
           user(1104, "svc_backup", **flags(no_preauth=True, never_expires=True)),
           user(1105, "j.doe", **flags(delegation="unconstrained"), last_logon="2026-10-28"),
           user(1106, "svc_web", **flags(never_expires=True, delegation="constrained"), has_spn=True),
           user(1107, "helpdesk", **flags(not_required=True)),
           user(1108, "gmsa_sql$", **flags())],
    groups=[group(builtin(544), "Administrators"), group(sid(512), "Domain Admins"), group(sid(513), "Domain Users"),
            group(sid(1101), "DnsAdmins"), group(builtin(551), "Backup Operators"),
            group(builtin(580), "Remote Management Users"), group(sid(1110), "IT Support")],
    computers=[DC01, WS01],
    memberships=[member(sid(500), sid(512)), member(sid(500), builtin(544)), member(sid(512), builtin(544)),
                 member(sid(1104), builtin(551)), member(sid(1110), builtin(580)), member(sid(1105), builtin(580)),
                 member(sid(1105), sid(1110)), member(sid(1107), sid(1110))])


def test_an_ldapsearch_dump_records_the_domain_its_users_groups_computers_and_memberships():
    """A managed service account counts as a user; a membership is recorded once and only between objects of the file,
    and containers, OUs and contacts record nothing."""
    assert parse(read("dc01-ldap.ldif"), "ldif") == [LDIF_EVENT]


def test_ldif_reads_the_same_with_ldapsearchs_comments_version_and_result_records_crlf_or_unwrapped_lines():
    """ldapsearch's extended output (header comments, a comment per entry, `ref:` records, the search result) and
    -L's `version: 1` hold the same entries as -LLL; so do CRLF line ends and `-o ldif-wrap=no` lines."""
    text = read("dc01-ldap.ldif")
    extended = ("# extended LDIF\n#\n# LDAPv3\n# base <DC=acme,DC=lab> with scope subtree\n"
                "# filter: (objectClass=*)\n# requesting: ALL\n#\n\n"
                + re.sub(r"(?m)^dn: (CN=[^,\n]+|DC=acme)", r"# \1, acme.lab\ndn: \1", text)
                + "\n# search reference\nref: ldap://ForestDnsZones.acme.lab/DC=ForestDnsZones,DC=acme,"
                  "DC=lab\n\n# search result\nsearch: 2\nresult: 0 Success\n\n# numResponses: 27\n# numEntries: 23\n")
    for variant in (extended, "version: 1\n\n" + text, text.replace("\n", "\r\n"), text.replace("\n ", "")):
        assert parse(variant, "ldif") == [LDIF_EVENT]


# ---------------------------------------------------------------- enum4linux-ng

E4L_DIRECTORY = directory(
    netbios="ACME", sid=DOMAIN_SID, hosts=["10.129.231.15"],
    users=[user(500, "Administrator", **flags(never_expires=True)),
           user(501, "Guest", **flags(enabled=False, never_expires=True, not_required=True)),
           user(502, "krbtgt", **flags(enabled=False)),
           user(1103, "svc_sql", **flags(never_expires=True)),
           user(1104, "svc_backup", **flags(no_preauth=True, never_expires=True)),
           user(1105, "j.doe", **flags(delegation="unconstrained")),
           user(1106, "svc_web", **flags(never_expires=True, delegation="constrained")),
           user(1107, "helpdesk", **flags(not_required=True))],
    groups=[group(sid(553), "RAS and IAS Servers"), group(sid(1101), "DnsAdmins"),
            group(builtin(544), "Administrators"), group(builtin(551), "Backup Operators"),
            group(builtin(554), "Pre-Windows 2000 Compatible Access"), group(builtin(580), "Remote Management Users"),
            group(sid(512), "Domain Admins"), group(sid(513), "Domain Users"), group(sid(1110), "IT Support")],
    computers=[{"sid": sid(1000), "name": "DC01$"}, {"sid": sid(1108), "name": "gmsa_sql$"},
               {"sid": sid(1109), "name": "WS01$"}],
    memberships=[member(sid(500), builtin(544)), member("enterprise admins", builtin(544)),
                 member(sid(512), builtin(544)), member(sid(1104), builtin(551)), member(sid(1110), builtin(580)),
                 member(sid(1105), builtin(580)), member(sid(500), sid(512)),
                 *(member(sid(rid), sid(513)) for rid in (500, 502, 1103, 1104, 1105, 1106, 1107)),
                 member(sid(1107), sid(1110)), member(sid(1105), sid(1110))])


def e4l_shares(identity: str | None) -> dict:
    listing = {"ADMIN$": False, "Backups": True, "C$": False, "IPC$": False, "NETLOGON": True, "SYSVOL": True,
               "Transfer": False}
    return {"kind": "shares.upsert", "host": "10.129.231.15", "domain": "acme.lab", "source": SOURCE,
            "confidence": "high",
            "shares": [{"name": n, "access": [{"identity": identity, "read": r}] if identity else []}
                       for n, r in listing.items()]}


def test_an_enum4linux_ng_run_records_the_domain_it_served_and_the_shares_its_user_could_read():
    """The target is the host that served the domain, a machine account (`$`) is a computer, NT AUTHORITY's members
    are dropped, and whether a share can be written stays unknown."""
    assert parse(read("dc01-e4l.json"), "enum4linux-ng-json") == [E4L_DIRECTORY,
                                                                  e4l_shares("user:ACME\\svc_backup")]


@pytest.mark.parametrize("credentials, identity, expected", [
    pytest.param({"auth_method": "null", "user": "", "password": ""}, "user:ignored", "anonymous", id="null-session"),
    pytest.param({"auth_method": "password", "user": "Guest", "password": ""}, None, "guest", id="guest"),
    pytest.param({"auth_method": "NTLM", "user": "svc_backup@acme.lab", "domain": "ACME",
                  "nthash": "c7a03c565c68c6fac5f8913fab576ebd"}, None, "user:svc_backup@acme.lab",
                 id="qualified-user-kept"),
    pytest.param(None, "user:svc_backup", "user:svc_backup", id="no-credentials-caller-names-it"),
    pytest.param(None, None, None, id="unknown"),
])
def test_an_enum4linux_ng_runs_identity_is_its_own_else_the_callers(credentials, identity, expected):
    doc = json.loads(read("dc01-e4l.json"))
    if credentials is None:
        del doc["credentials"]
    else:
        doc["credentials"] = credentials
    assert parse(json.dumps(doc), "enum4linux-ng-json", identity=identity)[1] == e4l_shares(expected)


def test_a_member_servers_local_accounts_are_not_the_domains_its_rid_cycled_domain_accounts_are():
    """A member server's SAM holds no krbtgt or Domain Admins, so its plain users and builtin groups are local."""
    doc = json.loads(read("dc01-e4l.json"))
    doc["target"] = {"host": "10.129.231.22"}
    doc["smb_domain_info"].update({"NetBIOS computer name": "WS01", "FQDN": "ws01.acme.lab"})
    doc["users"] = {"500": {"username": "Administrator", "name": "(null)", "acb": "0x00000210", "description": ""},
                    "501": {"username": "Guest", "name": "(null)", "acb": "0x00000215", "description": ""},
                    "1001": {"username": "localadmin", "name": "(null)", "acb": "0x00000210", "description": ""},
                    "1002": {"username": "WS01\\backup"}, "1105": {"username": "ACME\\j.doe"}}
    doc["groups"] = {"544": {"groupname": "Administrators", "type": "builtin",
                             "members": "WS01\\Administrator,ACME\\Domain Admins,ACME\\j.doe"},
                     "545": {"groupname": "Users", "type": "builtin", "members": "NT AUTHORITY\\INTERACTIVE"}}
    assert parse(json.dumps(doc), "enum4linux-ng-json")[0] == directory(
        netbios="ACME", sid=DOMAIN_SID, hosts=["10.129.231.22"], users=[user(1105, "j.doe")])


# ---------------------------------------------------------------- smbmap

def smbmap_events(identity: str | None) -> list[dict]:
    privs = {"10.129.231.15": [("ADMIN$", False, False), ("Backups", True, True), ("C$", False, False),
                               ("IPC$", True, False), ("NETLOGON", True, False), ("SYSVOL", True, False)],
             "10.129.231.22": [("ADMIN$", False, False), ("C$", False, False), ("IPC$", True, False),
                               ("Users", True, False)]}
    return [{"kind": "shares.upsert", "host": host, "source": SOURCE, "confidence": "high",
             "shares": [{"name": n, "access": [{"identity": identity, "read": r, "write": w}] if identity else []}
                        for n, r, w in rows]}
            for host, rows in privs.items()]


@pytest.mark.parametrize("identity", ["user:svc_backup", "anonymous", "guest", None])
def test_a_smbmap_csv_records_each_hosts_shares_with_the_access_of_the_identity_its_caller_names(identity):
    """READ_ONLY read, READ_WRITE read and write, NO_ACCESS neither, for the identity the caller names; the CSV does
    not say it, so without one a share records its name only."""
    assert parse(read("smbmap.csv"), "smbmap-csv", identity=identity) == smbmap_events(identity)


def test_a_recursive_smbmap_listing_records_the_same_shares():
    rows = ["Host,Share,Privs,isDir,Path,fileSize,Date",
            "10.129.231.15,Backups,READ_WRITE,f,Backups//creds.txt,58,Tue Oct 28 09:12:41 2026",
            "10.129.231.15,Backups,READ_WRITE,d,Backups//old,0,Tue Oct 28 09:10:02 2026",
            "10.129.231.15,SYSVOL,READ_ONLY,d,SYSVOL//acme.lab,0,Fri Sep 12 08:14:22 2026"]
    assert parse("\r\n".join(rows) + "\r\n", "smbmap-csv", identity="anonymous") == [
        {"kind": "shares.upsert", "host": "10.129.231.15", "source": SOURCE, "confidence": "high",
         "shares": [{"name": "Backups", "access": [{"identity": "anonymous", "read": True, "write": True}]},
                    {"name": "SYSVOL", "access": [{"identity": "anonymous", "read": True, "write": False}]}]}]


# ---------------------------------------------------------------- nxc

NXC_EVENTS = [
    {"kind": "map.upsert_host", "host": "10.129.231.15", "hostnames": ["dc01.acme.lab"], "drop_hostnames": [], "addresses": [],
     "tags": [], "os": "Windows Server 2019 Build 17763 x64", "ports": [],
     "facts": ["domain=acme.lab|nxc", "ldap-signing=not required|nxc", "ldap-channel-binding=never|nxc", "smb-signing=required|nxc",
               "smbv1=disabled|nxc"], "source": SOURCE, "confidence": "high"},
    {"kind": "map.upsert_host", "host": "10.129.231.22", "hostnames": ["ws01.acme.lab"], "drop_hostnames": [], "addresses": [],
     "tags": [], "os": "Windows 10 / Server 2019 Build 19041 x64", "ports": [],
     "facts": ["domain=acme.lab|nxc", "smb-signing=not required|nxc", "smbv1=disabled|nxc"], "source": SOURCE, "confidence": "high"},
    directory(hosts=["10.129.231.15"], users=[{"name": "svc_backup"}], groups=[{"name": "IT Support"}],
              memberships=[member("svc_backup", "it support")]),
    {"kind": "shares.upsert", "host": "10.129.231.15", "domain": "acme.lab", "source": SOURCE,
     "confidence": "high",
     "shares": [{"name": n, "access": [{"identity": "user:acme.lab\\svc_backup", **granted}]}
                for n, granted in (("ADMIN$", {}), ("Backups", {"read": True, "write": True}), ("NETLOGON", {"read": True}),
                                   ("SYSVOL", {"read": True}))]},
    {"kind": "shares.upsert", "host": "10.129.231.22", "domain": "acme.lab", "source": SOURCE,
     "confidence": "high",
     "shares": [{"name": "C$", "access": [{"identity": "user:ACME\\j.doe"}]},
                {"name": "Public", "access": []}]},
]


def test_nxcs_workspace_databases_record_hosts_signing_the_domains_users_and_groups_and_shares_per_user():
    """Users and groups of a NetBIOS or host-local domain are no directory objects; a share whose user has no row is
    recorded by name only, and an unreadable database records nothing."""
    assert parse(read("nxc-db.json"), "nxc-db") == NXC_EVENTS


def test_nxc_gives_every_host_of_a_dotted_domain_the_fact_domain_and_a_workgroup_host_none():
    rows = [{"id": 1, "ip": "10.0.0.5", "hostname": "DC01", "domain": "Corp.lab", "dc": 1},
            {"id": 2, "ip": "10.0.0.6", "hostname": "WS01", "domain": "corp.lab", "dc": 0},
            {"id": 3, "ip": "10.0.0.7", "hostname": "NAS", "domain": "WORKGROUP", "dc": 0},
            {"id": 4, "ip": "10.0.0.8", "hostname": "SRV", "domain": None, "dc": None}]
    events = parse(json.dumps([{"workspace": "default", "protocol": "smb", "hosts": rows}]), "nxc-db")
    assert {e["host"]: e["facts"] for e in events if e["kind"] == "map.upsert_host"} == {
        "10.0.0.5": ["domain=corp.lab|nxc"], "10.0.0.6": ["domain=corp.lab|nxc"], "10.0.0.7": [], "10.0.0.8": []}
    assert [(e["domain"], e["hosts"]) for e in events if e["kind"] == "directory.upsert"] == [("corp.lab", ["10.0.0.5"])]


def test_nxcs_word_for_a_server_that_tells_no_windows_build_is_a_guess_and_a_build_it_read_is_none():
    """The words of nxc 1.5 and 1.6: `Unix - Samba` and `Unix` over SMB, a version with build 0 over LDAP."""
    says = {"10.0.0.1": ("smb", "Unix - Samba"), "10.0.0.2": ("smb", "Unix"), "10.0.0.3": ("ldap", "6.1 Build 0"),
            "10.0.0.4": ("smb", "Windows Server 2022 Build 20348 x64"), "10.0.0.5": ("ldap", "10.0 Build 20348"),
            "10.0.0.6": ("smb", None)}

    def hosts(*rows: tuple[str, str, str | None]) -> dict[str, tuple]:
        events = parse(json.dumps([{"workspace": "default", "protocol": p, "hosts": [{"id": 1, "ip": ip, "os": system}]}
                                   for ip, p, system in rows]), "nxc-db")
        return {e["host"]: (e.get("os"), e.get("guessed")) for e in events}
    assert hosts(*((ip, *said) for ip, said in says.items())) == {
        "10.0.0.1": (None, {"os": "Unix - Samba"}), "10.0.0.2": (None, {"os": "Unix"}), "10.0.0.3": (None, {"os": "6.1 Build 0"}),
        "10.0.0.4": ("Windows Server 2022 Build 20348 x64", None), "10.0.0.5": ("10.0 Build 20348", None), "10.0.0.6": (None, None)}
    assert hosts(("10.0.0.1", "ldap", "6.1 Build 0"), ("10.0.0.1", "smb", "Unix - Samba")) == {"10.0.0.1": (None, {"os": "Unix - Samba"})}


_NXC_SMB_SCHEMA = """
CREATE TABLE hosts (id INTEGER PRIMARY KEY, ip VARCHAR UNIQUE, hostname VARCHAR, domain VARCHAR, os VARCHAR,
    dc BOOLEAN, smbv1 BOOLEAN, signing BOOLEAN, spooler BOOLEAN, zerologon BOOLEAN, petitpotam BOOLEAN);
CREATE TABLE users (id INTEGER PRIMARY KEY, domain VARCHAR, username VARCHAR, password VARCHAR, credtype VARCHAR,
    pillaged_from_hostid INTEGER);
CREATE TABLE groups (id INTEGER PRIMARY KEY, domain VARCHAR, name VARCHAR, rid VARCHAR, member_count_ad INTEGER,
    last_query_time VARCHAR);
CREATE TABLE group_relations (id INTEGER PRIMARY KEY, userid INTEGER, groupid INTEGER);
CREATE TABLE shares (id INTEGER PRIMARY KEY, hostid INTEGER, userid INTEGER, name VARCHAR, remark VARCHAR,
    read BOOLEAN, write BOOLEAN, UNIQUE (hostid, userid, name));
CREATE TABLE dpapi_secrets (id INTEGER PRIMARY KEY, host VARCHAR, dpapi_type VARCHAR, windows_user VARCHAR,
    username VARCHAR, password VARCHAR, url VARCHAR);
"""
_NXC_LDAP_SCHEMA = """
CREATE TABLE users (id INTEGER PRIMARY KEY, domain VARCHAR, username VARCHAR, password VARCHAR, credtype VARCHAR,
    pillaged_from_hostid INTEGER);
CREATE TABLE hosts (id INTEGER PRIMARY KEY, ip VARCHAR, hostname VARCHAR, domain VARCHAR, os VARCHAR,
    signing_required BOOLEAN, channel_binding VARCHAR);
"""


def test_nxc_db_reads_what_nxc_query_prints_from_netexecs_workspace_databases(tmp_path):
    """nxc's share enumeration writes the hostname into `hostid`, and the databases built here do too."""
    workspace = tmp_path / ".nxc" / "workspaces" / "default"
    workspace.mkdir(parents=True)
    fixture = {db["protocol"]: db for db in json.loads(read("nxc-db.json")) if db["workspace"] == "default"}
    for protocol, schema in (("smb", _NXC_SMB_SCHEMA), ("ldap", _NXC_LDAP_SCHEMA)):
        con = sqlite3.connect(workspace / f"{protocol}.db")
        con.executescript(schema)
        for table, rows in fixture[protocol].items():
            for row in rows if isinstance(rows, list) else ():
                con.execute(f"INSERT INTO {table} ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
                            list(row.values()))
        if protocol == "smb":
            con.execute("INSERT INTO dpapi_secrets (host, dpapi_type, windows_user, username, password, url) VALUES "
                        "('10.129.231.22', 'MSEDGE', 'j.doe', 'j.doe@acme.lab', 'EdgeVault!2026', "
                        "'https://intranet.acme.lab')")
        con.commit()
        con.close()
    printed = subprocess.run([sys.executable, "-c", NXC_QUERY], env={**os.environ, "HOME": str(tmp_path)},
                             capture_output=True, text=True, check=True).stdout
    assert "EdgeVault!2026" not in printed and "Backup2026!" not in printed
    assert parse(printed, "nxc-db") == NXC_EVENTS


# ---------------------------------------------------------------- what is given without a login

def _facts(events: list[dict]) -> dict[str, list[str]]:
    return {e["host"]: e["facts"] for e in events if e["kind"] == "map.upsert_host"}


def _access(events: list[dict]) -> dict[str, dict[str, list[dict]]]:
    return {e["host"]: {s["name"]: s["access"] for s in e["shares"]} for e in events if e["kind"] == "shares.upsert"}


def test_nxcs_log_of_a_null_session_records_what_each_share_granted_the_password_policy_and_who_did_not_answer():
    """nxc 1.6.0 against Samba 4.25: 10.0.0.2 refuses and 10.0.0.5 takes the session and falls silent; an access nxc
    leaves out is not known."""
    events = parse(read("nxc-1.6-null.log"), "nxc-anonymous")
    listed = "read public;drop;Backup files 2026 of all, listed 4|nxc"
    assert _facts(events) == {
        "10.0.0.1": [f"smb-shares:anonymous=write drop, {listed}",
                     ("password-policy=min-length 5, history none, max-age 37 days 6 hours 21 minutes, complexity off, "
                      "lockout-threshold none, lockout-duration 30 minutes, lockout-window 30 minutes|nxc")],
        "10.0.0.2": ["smb-shares:anonymous=nothing given, STATUS_ACCESS_DENIED|nxc", "password-policy=not told|nxc"],
        "10.0.0.3": [f"smb-shares:anonymous={listed}", "password-policy=not told|nxc"],
        "10.0.0.5": ["smb-shares:anonymous=not answered|nxc", "password-policy=not answered|nxc"]}
    read_, both = {"identity": "anonymous", "read": True}, {"identity": "anonymous", "read": True, "write": True}
    assert _access(events) == {
        "10.0.0.1": {"public": [read_], "drop": [both], "Backup files 2026 of all": [read_], "private": [{"identity": "anonymous"}]},
        "10.0.0.3": {"public": [read_], "drop": [read_], "Backup files 2026 of all": [read_], "private": [{"identity": "anonymous"}]}}


def test_the_guests_log_of_an_older_nxc_reads_the_same_without_a_policy():
    events = parse(read("nxc-1.5-guest.log"), "nxc-anonymous")
    listed = ["smb-shares:guest=read public;drop;Backup files 2026 of all, listed 4|nxc"]
    assert _facts(events) == {
        "10.0.0.1": ["smb-shares:guest=nothing given, STATUS_ACCESS_DENIED|nxc"], "10.0.0.3": listed, "10.0.0.6": listed,
        "10.0.0.2": ["smb-shares:guest=nothing given, STATUS_LOGON_FAILURE|nxc"], "10.0.0.5": ["smb-shares:guest=not answered|nxc"]}
    assert {a["identity"] for shares in _access(events).values() for access in shares.values() for a in access} == {"guest"}


@pytest.mark.parametrize("said, value", [
    (["[+] FS\\: "], "not answered"), ([], "not answered"),
    (["[-] FS\\: STATUS_NOT_SUPPORTED "], "nothing given, STATUS_NOT_SUPPORTED"),
    (["[+] FS\\: ", "[-] Error enumerating shares: SRVS SessionError: code: 0x5 - ERROR_ACCESS_DENIED - Access is denied."],
     "nothing given, ERROR_ACCESS_DENIED"),
    (["[+] FS\\: ", "[*] Enumerated shares", "Share           Permissions     Type       Remark",
      "-----           -----------     ----       ------", "ADMIN$                          DISKTREE   Remote Admin",
      "IPC$            READ            IPC        Remote IPC"], "nothing given, listed 1"),
    (["[+] FS\\: ", "[*] Enumerated shares", "Share           Permissions     Type       Remark",
      "-----           -----------     ----       ------", "Public READ only docs READ,WRITE (ACL) DISKTREE   x",
      "8846f7eaee8fb117ad06bdd830b7586c WRITE (SUBDIR)  DISKTREE   "],
     "write Public READ only docs;a name left out, read Public READ only docs, listed 2")])
def test_a_share_service_that_gave_nothing_is_told_from_one_that_fell_silent(said, value):
    printed = [f"SMB                      10.0.0.7        445    FS               {m}" for m in
               ("[*] Windows Server 2019 Build 17763 x64 (name:FS) (domain:corp.lab) (signing:False) (SMBv1:False)", *said)]
    assert _facts(parse("\n".join(["nxc smb as anonymous", *printed]), "nxc-anonymous"))["10.0.0.7"][0] == \
        f"smb-shares:anonymous={value}|nxc"


def test_ldapsearchs_anonymous_answers_record_how_much_each_directory_lists_and_which_did_not_answer():
    """ldapsearch 2.6.10 against slapd 2.6.10: the addresses of the fixture stand for an open server, a size limit, an
    empty answer, a refused bind or search and no answer."""
    classes = "class dcObject;inetOrgPerson;organization;organizationalUnit"
    whole = f"read, entries 50 or more, {classes}, context dc=corp,dc=test"
    assert _facts(parse(read("ldap-anonymous.txt"), "ldap-anonymous")) == {f"10.0.0.{n}": [f"directory:{port}={v}|ldapsearch"] for n, port, v in (
        (1, 389, whole), (5, 10389, whole), (6, 10636, whole),
        (9, 389, "read, entries 1, class dcObject;organization, context dc=corp,dc=test"),
        (4, 389, f"read, entries 6 or more, {classes}, context dc=corp,dc=test;o=M%C3%BCller"),
        (2, 389, "nothing given, result 0"), (3, 389, "nothing given, result 48"), (8, 389, "nothing given, result 13"),
        (7, 389, "nothing given, result 53"), (10, 389, "not answered"), (20, 389, "not answered"), (21, 389, "not answered"))}


# ---------------------------------------------------------------- AD CS as certipy sees it

CERTIPY_EVENT = directory(
    cas=[{"name": "acme-DC01-CA", "dns_name": "dc01.acme.lab", "web_enrollment": True,
          "user_specified_san": False, "vulnerabilities": ["ESC8"]}],
    templates=[{"name": "User", "enabled": True, "client_auth": True, "enrollee_supplies_subject": False,
                "any_purpose": False, "enrollment_agent": False, "manager_approval": False,
                "signatures_required": 0, "cas": ["acme-DC01-CA"], "vulnerabilities": []},
               {"name": "WebLogin", "enabled": True, "client_auth": True, "enrollee_supplies_subject": True,
                "any_purpose": False, "enrollment_agent": False, "manager_approval": False,
                "signatures_required": 0, "cas": ["acme-DC01-CA"], "vulnerabilities": ["ESC1", "ESC4"]},
               {"name": "OldVPN", "enabled": False, "client_auth": True, "enrollee_supplies_subject": True,
                "any_purpose": True, "enrollment_agent": False, "manager_approval": True, "signatures_required": 1,
                "vulnerabilities": ["ESC2"]}])


def test_a_certipy_run_records_the_forests_cas_and_templates_with_the_escalations_it_found():
    """certipy 5's `find -json`; the domain is read from the CA's certificate subject."""
    assert parse(read("certipy.json"), "certipy-json") == [CERTIPY_EVENT]


def test_certipy_4s_words_read_as_certipy_5s_objects_and_the_domain_falls_back_to_a_dns_name_or_a_principal():
    """certipy 4 writes web enrollment as a word and one publishing CA as a string; a run that found no CA and no
    template records nothing."""
    doc = json.loads(read("certipy.json"))
    ca = doc["Certificate Authorities"]["0"]
    ca.update({"Web Enrollment": "Enabled", "User Specified SAN": "Enabled"})
    del ca["Certificate Subject"]
    doc["Certificate Templates"]["1"]["Certificate Authorities"] = "acme-DC01-CA"
    (event,) = parse(json.dumps(doc), "certipy-json")
    assert event["cas"] == [{**CERTIPY_EVENT["cas"][0], "user_specified_san": True}]
    assert event["templates"] == CERTIPY_EVENT["templates"] and event["domain"] == "acme.lab"
    doc["Certificate Authorities"] = "[!] Could not find any CAs"
    assert parse(json.dumps(doc), "certipy-json") == [directory(templates=CERTIPY_EVENT["templates"])]
    doc["Certificate Templates"] = "[!] Could not find any certificate templates"
    assert parse(json.dumps(doc), "certipy-json") == []


# ---------------------------------------------------------------- no secret or free text reaches an event

_SECRETS = {   # fixture: (format, identity, what it carries as written, what it carries base64-encoded)
    "dc01-ldap.ldif": ("ldif", None, [
        "Winter2026!", "Spring2026#", "aad3b435b51404eeaad3b435b51404ee", "c7a03c565c68c6fac5f8913fab576ebd",
        "ItSupport!2026", "Lp7!xQ2#vR9zK4", "nightly backup job", "Built-in account", "VPN token", "MFA rollout"],
        {"Backup2026!": "QmFja3VwMjAyNiE=", "Helpdesk": "IgBIAGUAbABwAGQAZQBzAGsAIwAyADAAMgA2ACIA"}),
    "dc01-e4l.json": ("enum4linux-ng-json", None, [
        "Backup2026!", "Winter2026!", "aad3b435b51404eeaad3b435b51404ee", "c7a03c565c68c6fac5f8913fab576ebd",
        "Nightly backups", "nightly backup job", "Jane Doe", "Remote Admin", "lqvzrxmk"], {}),
    "smbmap.csv": ("smbmap-csv", "user:svc_backup", ["Winter2026!", "Nightly backups", "Remote Admin",
                                                     "Logon server share"], {}),
    "nxc-db.json": ("nxc-db", None, [
        "Backup2026!", "aad3b435b51404eeaad3b435b51404ee", "c7a03c565c68c6fac5f8913fab576ebd",
        "e19ccf75ee54e06b06a5907af13cef42", "plaintext", "Winter2026!", "Logon server share", "malformed"], {}),
    "nxc-1.6-null.log": ("nxc-anonymous", None, ["Winter2026!", "Files for all", "Samba", "BOX"], {}),
    "certipy.json": ("certipy-json", None, [
        "Summer2024!", "Spring2019!", "dangerous permissions", "client authentication.", "Domain Users",
        "svc_backup", "5C6FA1D8B2E1A9844F2E7C1A3D0B9E21", "Secure Email", "Authenticated Users"], {}),
}


@pytest.mark.parametrize("name", _SECRETS)
def test_no_password_hash_or_free_text_of_a_file_reaches_an_event(name):
    fmt, identity, written, encoded = _SECRETS[name]
    data = read(name)
    text = data.replace("\n ", "")                          # LDIF folded lines joined
    assert [s for s in written if s not in text] == [] and [b for b in encoded.values() if b not in text] == []
    events = json.dumps(parse(data, fmt, identity=identity))
    assert [s for s in [*written, *encoded, *encoded.values()] if s in events] == []


def test_a_value_that_looks_like_a_secret_never_names_an_object():
    """A hash-shaped account name or share name is dropped with its object."""
    ldif = read("dc01-ldap.ldif").replace("sAMAccountName: svc_sql", "sAMAccountName: 8846f7eaee8fb117ad06bdd830b7586c")
    names = [u["name"] for u in parse(ldif, "ldif")[0]["users"]]
    assert "svc_sql" not in names and "8846f7eaee8fb117ad06bdd830b7586c" not in names and len(names) == 8
    csv = read("smbmap.csv").replace(",Backups,", ",aad3b435b51404eeaad3b435b51404ee,")
    assert [s["name"] for s in parse(csv, "smbmap-csv")[0]["shares"]] == ["ADMIN$", "C$", "IPC$", "NETLOGON",
                                                                          "SYSVOL"]


_HASH = "8846f7eaee8fb117ad06bdd830b7586c"      # an NT hash's shape: `redaction.looks_like_secret` flags it


def _e4l_with_secrets() -> tuple[str, list[dict]]:
    """The run with Guest's and DnsAdmins' names, Backup Operators' member, the Transfer share's name and the RPC
    NetBIOS domain name hash-shaped."""
    doc = json.loads(read("dc01-e4l.json"))
    doc["users"]["501"]["username"] = doc["groups"]["1101"]["groupname"] = _HASH
    doc["groups"]["551"]["members"] = f"ACME\\{_HASH}"
    doc["shares"][_HASH] = doc["shares"].pop("Transfer")
    doc["rpc_domain_info"]["Domain"] = _HASH
    shares = e4l_shares("user:ACME\\svc_backup")
    return json.dumps(doc), [{
        **E4L_DIRECTORY, "users": [u for u in E4L_DIRECTORY["users"] if u["name"] != "Guest"],
        "groups": [g for g in E4L_DIRECTORY["groups"] if g["name"] != "DnsAdmins"],
        "memberships": [m for m in E4L_DIRECTORY["memberships"] if m != member(sid(1104), builtin(551))]},
        {**shares, "shares": [s for s in shares["shares"] if s["name"] != "Transfer"]}]


def _nxc_with_secrets() -> tuple[str, list[dict]]:
    """The workspace with svc_backup's user name (in both databases), the Backups share's name and WS01's OS
    hash-shaped: svc_backup's shares keep their names without its access."""
    ldap, smb, *_ = dbs = json.loads(read("nxc-db.json"))
    for row in [*ldap["users"], *smb["users"]]:
        if row["username"] == "svc_backup":
            row["username"] = _HASH
    smb["hosts"][1]["os"] = smb["shares"][1]["name"] = _HASH
    dc01, ws01, _directory, dc01_shares, ws01_shares = NXC_EVENTS
    return json.dumps(dbs), [
        dc01, {k: v for k, v in ws01.items() if k != "os"},
        directory(hosts=["10.129.231.15"], groups=[{"name": "IT Support"}]),
        {**dc01_shares, "shares": [{"name": n, "access": []} for n in ("ADMIN$", "NETLOGON", "SYSVOL")]}, ws01_shares]


@pytest.mark.parametrize("fmt, build", [("enum4linux-ng-json", _e4l_with_secrets), ("nxc-db", _nxc_with_secrets)])
def test_every_directory_parser_drops_a_secret_looking_name_with_its_object_and_a_secret_looking_value(fmt, build):
    """A member or user name drops its membership or access too; a value that names nothing (OS, DNS or NetBIOS name)
    is dropped and its object kept."""
    data, expected = build()
    assert parse(data, fmt) == expected


# ---------------------------------------------------------------- not the format

_NMAP = ('<?xml version="1.0"?>\n<nmaprun scanner="nmap"><host><status state="up"/>'
         '<address addr="10.129.231.15" addrtype="ipv4"/><ports><port protocol="tcp" portid="445">'
         '<state state="open"/><service name="microsoft-ds"/></port></ports></host></nmaprun>\n')


def _e4l(**changes) -> str:
    doc = json.loads(read("dc01-e4l.json"))
    doc.update(changes)
    return json.dumps(doc)


@pytest.mark.parametrize("fmt, data, why", [
    pytest.param("ldif", _NMAP, "not LDIF: line 1 is no `attribute: value`", id="ldif-nmap"),
    pytest.param("ldif", "hosts: 10.0.0.5\nports: 445\n", "the record at line 1 starts with hosts, not dn",
                 id="ldif-key-values"),
    pytest.param("ldif", "# extended LDIF\n#\n\n# search result\nsearch: 2\nresult: 0 Success\n", "no `dn:` record",
                 id="ldif-no-entry"),
    pytest.param("ldif", "", "no `dn:` record", id="ldif-empty"),
    pytest.param("ldif", "dn: CN=x,DC=a,DC=b\nobjectSid:: AQUA!!==\n", "line 2 holds malformed base64",
                 id="ldif-bad-base64"),
    pytest.param("ldif", " continued\ndn: CN=x,DC=a,DC=b\n", "line 1 continues no line", id="ldif-fold-first"),
    pytest.param("enum4linux-ng-json", read("nxc-db.json"), "naming its `target.host`", id="e4l-nxc"),
    pytest.param("enum4linux-ng-json", read("smbmap.csv"), "not enum4linux-ng JSON: Expecting value", id="e4l-csv"),
    pytest.param("enum4linux-ng-json", _e4l(users=["svc_backup"]), "`users` is no object", id="e4l-users-list"),
    pytest.param("enum4linux-ng-json", _e4l(target={"host": "not a host"}), "naming its `target.host`",
                 id="e4l-bad-host"),
    pytest.param("smbmap-csv", _NMAP, "the header has no Host, Share, Privs column", id="smbmap-nmap"),
    pytest.param("smbmap-csv", "Host,Share,Privs,Comment\r\n10.129.231.15,C$,READ ONLY,\r\n",
                 "row 2: Privs 'READ ONLY' is none of READ_ONLY, READ_WRITE, NO_ACCESS", id="smbmap-privs"),
    pytest.param("smbmap-csv", "Host,Share,Privs,Comment\r\nnot a host,C$,READ_ONLY,\r\n",
                 "row 2: Host 'not a host' is no IP address or hostname", id="smbmap-host"),
    pytest.param("smbmap-csv", "Host,Share,Privs,Comment\r\n10.129.231.15,C$\r\n",
                 "row 2 lacks a Host, Share or Privs value", id="smbmap-short-row"),
    pytest.param("nxc-db", read("dc01-e4l.json"), "expected the array NXC_QUERY prints", id="nxc-e4l"),
    pytest.param("nxc-db", '[{"workspace": "default", "protocol": "rdp"}]', "[0] is no database object",
                 id="nxc-protocol"),
    pytest.param("nxc-db", '[{"workspace": "default", "protocol": "smb", "hosts": {"id": 1}}]',
                 "default/smb hosts is no list", id="nxc-table"),
    pytest.param("nxc-db", "Traceback (most recent call last):", "not nxc-db JSON: Expecting value",
                 id="nxc-query-failed"),
    pytest.param("nxc-anonymous", read("nxc-1.6-null.log").partition("\n")[2], "its first line is not `nxc smb as anonymous`",
                 id="nxc-log-of-nobody"),
    pytest.param("nxc-anonymous", read("nxc-1.6-null.log").replace("Permissions  ", "Access       "),
                 "line 10: a share table opens with another line than its columns", id="nxc-log-columns"),
    pytest.param("nxc-anonymous", read("nxc-1.6-null.log").replace("READ  ", "LIST  "), "a line of a share table is no share",
                 id="nxc-log-access"),
    pytest.param("ldap-anonymous", "namingContexts: dc=a\nresult: 0 Success\n", "the record at line 1 names no directory",
                 id="ldap-no-directory"),
    pytest.param("certipy-json", read("dc01-e4l.json"), "with `Certificate Authorities` or `Certificate Templates`",
                 id="certipy-e4l"),
    pytest.param("certipy-json", '{"Certificate Templates": ["User"]}', "is neither an object of entries",
                 id="certipy-list"),
    pytest.param("certipy-json", '{"Certificate Templates": {"0": {"Template Name": "User"}}}',
                 "certipy JSON names no domain", id="certipy-no-domain"),
])
def test_data_that_is_not_the_format_is_refused(fmt, data, why):
    with pytest.raises(ValueError, match=re.escape(why)):
        I.ingest(data, fmt, source=SOURCE)


# ---------------------------------------------------------------- what reaches which parser

def test_the_runs_identity_reaches_only_a_parser_that_reads_it_and_bytes_only_the_zip_reader():
    """The smbmap and enum4linux-ng parsers read `identity`, and one that is no run identity is refused."""
    assert I.ingest(_NMAP, "nmap-xml", source=SOURCE, identity="user:svc_backup") == \
        I.ingest(_NMAP, "nmap-xml", source=SOURCE)
    with pytest.raises(ValueError, match="identity 'authenticated' is not anonymous, guest or user:<name>"):
        I.ingest(read("smbmap.csv"), "smbmap-csv", source=SOURCE, identity="authenticated")
    assert I.ingest(read("smbmap.csv"), "smbmap-csv", source=SOURCE, confidence="medium")[0]["confidence"] == \
        "medium"


@pytest.mark.parametrize("smuggled", [
    pytest.param({"kind": "cred.set", "cred": "evidence/dc01-ldap.ldif", "type": "password",
                  "found_on": "10.129.231.15"}, id="credential"),
    pytest.param({"kind": "finding.add", "title": "AS-REP roastable account", "severity": "high",
                  "draft": "findings/asrep.md", "artifact": "evidence/dc01-ldap.ldif",
                  "scope_item": "10.129.231.15"}, id="finding"),
])
def test_a_parse_that_yields_a_directory_observation_beside_another_kind_is_refused_whole(monkeypatch, smuggled):
    monkeypatch.setitem(I.FORMATS, "hostile", lambda data, **kw: [directory(users=[{"name": "svc_backup"}]),
                                                                  smuggled])
    with pytest.raises(ValueError, match=re.escape(f"hostile parsed into {smuggled['kind']}: an ingest records "
                                                   "observations only")):
        I.ingest("x", "hostile", source=SOURCE)
