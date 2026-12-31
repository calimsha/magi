"""The logins NetExec's workspace databases keep (`magi.ingest.nxc`: NXC_QUERY, `parse_nxc_db`), over databases of the
schemas its commit b81f90d creates (`nxc/protocols/<protocol>/database.py`): each pair of account and host once, with
the strongest right a relation gives it, and no value of a credential."""
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from magi.ingest import ingest
from magi.ingest.nxc import NXC_QUERY
from magi.state import models as M

SECRET = "Winter2026!"
NT = "c7a03c565c68c6fac5f8913fab576ebd"
HOST, OTHER = "10.0.0.5", "10.0.0.6"

_LINKS = """
CREATE TABLE loggedin_relations (id INTEGER PRIMARY KEY, userid INTEGER, hostid INTEGER);
CREATE TABLE admin_relations (id INTEGER PRIMARY KEY, userid INTEGER, hostid INTEGER);
CREATE TABLE dpapi_secrets (id INTEGER PRIMARY KEY, host VARCHAR, dpapi_type VARCHAR, windows_user VARCHAR,
    username VARCHAR, password VARCHAR, url VARCHAR);
CREATE TABLE dpapi_backupkey (id INTEGER PRIMARY KEY, domain VARCHAR, pvk VARCHAR);
"""
_USERS = """CREATE TABLE users (id INTEGER PRIMARY KEY, domain VARCHAR, username VARCHAR, password VARCHAR,
    credtype VARCHAR, pillaged_from_hostid INTEGER);"""
SCHEMAS = {
    "smb": _LINKS + _USERS + """
CREATE TABLE hosts (id INTEGER PRIMARY KEY, ip VARCHAR UNIQUE, hostname VARCHAR, domain VARCHAR, os VARCHAR,
    dc BOOLEAN, smbv1 BOOLEAN, signing BOOLEAN, spooler BOOLEAN, zerologon BOOLEAN, petitpotam BOOLEAN);""",
    "winrm": _LINKS + _USERS + """
CREATE TABLE hosts (id INTEGER PRIMARY KEY, ip VARCHAR UNIQUE, port INTEGER, hostname VARCHAR, domain VARCHAR,
    os VARCHAR);""",
    "mssql": _LINKS + _USERS + """
CREATE TABLE hosts (id INTEGER PRIMARY KEY, ip VARCHAR, hostname VARCHAR, domain VARCHAR, os VARCHAR,
    mssqlversion VARCHAR, instances INTEGER, "encryptionReq" BOOLEAN);""",
    "ssh": """
CREATE TABLE credentials (id INTEGER PRIMARY KEY, username VARCHAR, password VARCHAR, credtype VARCHAR);
CREATE TABLE hosts (id INTEGER PRIMARY KEY, host VARCHAR, port INTEGER, banner VARCHAR, os VARCHAR);
CREATE TABLE loggedin_relations (id INTEGER PRIMARY KEY, credid INTEGER, hostid INTEGER, shell BOOLEAN);
CREATE TABLE admin_relations (id INTEGER PRIMARY KEY, credid INTEGER, hostid INTEGER);
CREATE TABLE keys (id INTEGER PRIMARY KEY, credid INTEGER, data VARCHAR);""",
    "ftp": """
CREATE TABLE credentials (id INTEGER PRIMARY KEY, username VARCHAR, password VARCHAR);
CREATE TABLE hosts (id INTEGER PRIMARY KEY, host VARCHAR, port INTEGER, banner VARCHAR);
CREATE TABLE loggedin_relations (id INTEGER PRIMARY KEY, credid INTEGER, hostid INTEGER);
CREATE TABLE directory_listings (id INTEGER PRIMARY KEY, lir_id INTEGER, data VARCHAR);""",
}


def database(home: Path, protocol: str, workspace: str = "default", **tables: list[dict]) -> None:
    """nxc's database of `protocol` in `home`, of `tables`' rows."""
    folder = home / ".nxc" / "workspaces" / workspace
    folder.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(folder / f"{protocol}.db")
    con.executescript(SCHEMAS[protocol])
    for table, rows in tables.items():
        for row in rows:
            con.execute(f"INSERT INTO {table} ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})", list(row.values()))
    con.commit()
    con.close()


def printed(home: Path) -> str:
    return subprocess.run([sys.executable, "-c", NXC_QUERY], env={**os.environ, "HOME": str(home)},
                          capture_output=True, text=True, check=True).stdout


def logins(events: list[dict]) -> list[dict]:
    """The logins of a parse, which end it, each one the ledger's model takes."""
    found = [e for e in events if e["kind"] == "login.seen"]
    assert events[len(events) - len(found):] == found
    for e in found:
        M.LoginSeen.model_validate(e)
    return found


def seen(service: str, realm: str, **answers: dict[str, list[str]]) -> dict:
    return {"kind": "login.seen", "basis": "database", "service": service, "place": "service" if service in ("mssql", "ftp") else "host",
            "realm": realm, "answers": answers}


def user(n: int, domain: str | None, username: str) -> dict:
    return {"id": n, "domain": domain, "username": username, "password": SECRET, "credtype": "plaintext"}


def link(who: int, host: int, by: str = "userid") -> dict:
    return {by: who, "hostid": host}


def windows(n: int, ip: str, hostname: str) -> dict:
    return {"id": n, "ip": ip, "hostname": hostname, "domain": "corp.lab", "os": "Windows Server 2019 Build 17763"}


def test_a_relation_joins_its_user_and_host_by_their_own_ids_and_the_admin_one_wins(tmp_path):
    """The ids of users and hosts differ, so a join by the wrong one names another account or none."""
    database(tmp_path, "smb", hosts=[windows(3, HOST, "FS01"), windows(4, OTHER, "WS01")],
             users=[user(7, "Corp.Lab", "ann"), user(8, "CORP", "bob"), user(9, "fs01", "Administrator"), user(10, None, "ops")],
             loggedin_relations=[link(7, 3), link(7, 4), link(8, 3), link(9, 3), link(10, 4)],
             admin_relations=[link(7, 4), link(9, 3)])
    assert logins(ingest(printed(tmp_path), "nxc-db")) == [
        seen("smb", "corp.lab", opened={HOST: ["ann"]}, admin={OTHER: ["ann"]}),
        seen("smb", "corp", opened={HOST: ["bob"]}),
        seen("smb", HOST, admin={HOST: ["Administrator"]}),
        seen("smb", OTHER, opened={OTHER: ["ops"]})]


@pytest.mark.parametrize("protocol", ["winrm", "mssql"])
def test_an_admin_relation_of_winrm_or_mssql_raises_no_login(tmp_path, protocol):
    """nxc writes WinRM's for every login, and MSSQL's with the user's id as the host's: here it names a host the user
    is no administrator of."""
    database(tmp_path, protocol, hosts=[windows(1, HOST, "FS01"), windows(2, OTHER, "WS01")],
             users=[user(1, "corp.lab", "ann")], loggedin_relations=[link(1, 2)], admin_relations=[link(1, 1), link(1, 2)])
    events = ingest(printed(tmp_path), "nxc-db")
    assert logins(events) == [seen(protocol, "corp.lab", opened={OTHER: ["ann"]})]
    assert [(e["host"], e["hostnames"], e["os"]) for e in events if e["kind"] == "map.upsert_host"] == [
        (HOST, ["fs01.corp.lab"], "Windows Server 2019 Build 17763"), (OTHER, ["ws01.corp.lab"], "Windows Server 2019 Build 17763")]


def test_the_system_smb_read_stays_beside_the_other_protocols_word_for_it(tmp_path):
    for protocol, system in (("mssql", "Windows Server 2019 Build 17763"), ("smb", "Windows Server 2019 Build 17763 x64"),
                             ("winrm", "Windows Server 2019 Build 17763")):
        database(tmp_path, protocol, hosts=[{**windows(1, HOST, "FS01"), "os": system}])
    (host,) = [e for e in ingest(printed(tmp_path), "nxc-db") if e["kind"] == "map.upsert_host"]
    assert host["os"] == "Windows Server 2019 Build 17763 x64"


def test_an_account_of_ssh_and_ftp_is_each_hosts_own_and_its_host_is_recorded_with_the_login_alone(tmp_path):
    six = "dead:beef::1"
    credential = {"password": SECRET}
    database(tmp_path, "ssh", hosts=[{"id": 3, "host": HOST, "port": 22, "banner": "x"}, {"id": 4, "host": six, "port": 22}],
             credentials=[{"id": 7, "username": "root", "credtype": "key", **credential},
                          {"id": 8, "username": "ann", "credtype": "plaintext", **credential}],
             loggedin_relations=[link(7, 3, "credid"), link(8, 3, "credid"), {**link(8, 4, "credid"), "shell": 0}],
             admin_relations=[link(7, 3, "credid")], keys=[{"credid": 7, "data": SECRET}])
    database(tmp_path, "ftp", hosts=[{"id": 5, "host": OTHER, "port": 21}], credentials=[{"id": 6, "username": "anonymous", **credential}],
             loggedin_relations=[link(6, 5, "credid")])
    events = ingest(printed(tmp_path), "nxc-db")
    assert logins(events) == events == [
        seen("ftp", OTHER, opened={OTHER: ["anonymous"]}),
        seen("ssh", HOST, admin={HOST: ["root"]}, opened={HOST: ["ann"]}),
        seen("ssh", six, opened={six: ["ann"]})]


def test_a_pair_two_workspaces_or_two_credentials_hold_is_one_with_its_strongest_right(tmp_path):
    """A password and a hash of one account are two rows of nxc's, and each workspace has ids of its own."""
    database(tmp_path, "smb", "a", hosts=[windows(1, HOST, "FS01")], users=[user(1, "corp.lab", "ann"), user(2, "corp.lab", "ann")],
             loggedin_relations=[link(1, 1), link(2, 1)], admin_relations=[link(2, 1)])
    database(tmp_path, "smb", "b", hosts=[windows(5, HOST, "FS01")], users=[user(6, "CORP.LAB", "ann")],
             loggedin_relations=[link(6, 5)])
    assert logins(ingest(printed(tmp_path), "nxc-db")) == [seen("smb", "corp.lab", admin={HOST: ["ann"]})]


def test_a_relation_without_its_user_or_host_or_with_no_accounts_name_records_no_login(tmp_path):
    names = ["", "two words", "a:b", "a\nb", "x" * 257]
    database(tmp_path, "smb", hosts=[windows(1, HOST, "FS01"), windows(2, "no host", "WS01")],
             users=[user(1, "corp.lab", "ann"), user(2, "two words", "bob"),
                    *(user(n, "corp.lab", name) for n, name in enumerate(names, 3))],
             loggedin_relations=[link(1, 2), link(1, 9), link(9, 1), link(99, 1), {"userid": None, "hostid": 1},
                                 *(link(n, 1) for n in range(2, 3 + len(names)))],
             admin_relations=[link(1, 9), link(99, 1)])
    assert logins(ingest(printed(tmp_path), "nxc-db")) == []


def test_more_logins_than_one_event_holds_are_all_kept():
    accounts = [f"user{n}" for n in range(2001)]
    db = {"workspace": "default", "protocol": "smb", "hosts": [windows(1, HOST, "FS01")],
          "users": [{"id": n, "domain": "corp.lab", "username": a} for n, a in enumerate(accounts, 1)],
          "loggedin_relations": [link(n, 1) for n in range(1, len(accounts) + 1)]}
    kept = [e["answers"]["opened"][HOST] for e in logins(ingest(json.dumps([db]), "nxc-db"))]
    assert [len(k) for k in kept] == [2000, 1] and [a for batch in kept for a in batch] == accounts


@pytest.mark.security
def test_database_relations_never_read_credential_values(tmp_path):
    """Each column of each protocol's database that could hold a secret, a key or a listing holds the secret, and
    the query prints none of it. An account named as a hash is still the account's name."""
    for protocol in ("smb", "winrm", "mssql"):
        database(tmp_path, protocol, hosts=[windows(1, HOST, "FS01")], users=[user(1, "corp.lab", NT)],
                 loggedin_relations=[link(1, 1)], dpapi_secrets=[{"host": HOST, "username": "svc", "password": SECRET}],
                 dpapi_backupkey=[{"domain": "corp.lab", "pvk": SECRET}])
    database(tmp_path, "ssh", hosts=[{"id": 1, "host": HOST, "banner": SECRET}], loggedin_relations=[link(1, 1, "credid")],
             credentials=[{"id": 1, "username": NT, "password": SECRET, "credtype": "key"}], keys=[{"credid": 1, "data": SECRET}])
    database(tmp_path, "ftp", hosts=[{"id": 1, "host": HOST, "banner": SECRET}], loggedin_relations=[link(1, 1, "credid")],
             credentials=[{"id": 1, "username": NT, "password": SECRET}], directory_listings=[{"lir_id": 1, "data": SECRET}])
    out = printed(tmp_path)
    assert SECRET not in out and "plaintext" not in out and "credtype" not in out
    events = ingest(out, "nxc-db")
    assert {(e["service"], a) for e in logins(events) for a in e["answers"]["opened"][HOST]} == {
        (service, NT) for service in SCHEMAS}
    assert SECRET not in json.dumps(events)
