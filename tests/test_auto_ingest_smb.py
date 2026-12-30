"""Auto-ingest of share and directory enumeration (`mcp.autoingest`): smbmap, enum4linux-ng, nxc and its databases,
BloodHound archives, the identity a run is recorded under, and what the secret gate drops."""
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from fixtures.autoingest import (
    DOMAIN,
    DOMAIN_SID,
    LDAP,
    ROW,
    Worker,
    bloodhound_zip,
    last_line,
    ldapsearch,
    receipt,
    received,
)
from fixtures.ingest_secret import HASH

from magi.ingest import FORMATS
from magi.state import rows as RW

# ---------------------------------------------------------------- shares: identities, nxc
SMB_CSV = "Host,Share,Privs,Comment\n10.0.0.5,ADMIN$,NO_ACCESS,Remote Admin\n10.0.0.5,SYSVOL,READ_ONLY,Logon server share\n"


def smbmap(w: Worker, csv: str = SMB_CSV) -> None:
    """A stand-in smbmap writing `csv` to its `--csv` file."""
    path = w.fixture("smb.csv", csv)
    w.tool("smbmap", f'o=; while [ $# -gt 0 ]; do [ "$1" = --csv ] && o=$2; shift; done; cp {path} "$o"\n')


def sysvol_access(w: Worker, args: str) -> set[str]:
    """The identities SYSVOL's access holds once `smbmap -H ROW <args> -p x --csv …` ran."""
    w.call("exec", command=f"smbmap -H {ROW} {args} -p x --csv recon/dc01-smb.csv")
    (row,) = w.st.state["shares"]
    return {a["identity"] for s in row["shares"] if s["name"].lower() == "sysvol" for a in s["access"]}


def test_a_smbmap_runs_identity_is_the_ledger_credential_of_its_account_else_authenticated(tmp_path, monkeypatch):
    """An empty user is the null session `anonymous`, and no `user:` identity is recorded."""
    w = Worker(tmp_path, monkeypatch)
    smbmap(w)
    w.st.apply({"kind": "cred.set", "cred": "evidence/creds/alice.txt", "type": "password",
                "username": "ACME\\Alice", "found_on": ROW})
    assert sysvol_access(w, "-d ACME -u alice") == {"evidence/creds/alice.txt"}
    assert sysvol_access(w, "-d ACME -u bob") == {"evidence/creds/alice.txt", "authenticated"}
    assert sysvol_access(w, "-d ACME -u ''") == {"evidence/creds/alice.txt", "authenticated", "anonymous"}
    assert "user:" not in json.dumps(w.st.log.events(kinds=("shares.upsert",)))


@pytest.mark.parametrize(("args", "held", "expected"), [
    ("-d A -u admin", [("ref:b-admin", "B\\admin")], "authenticated"),
    ("-d A -u admin", [("ref:b-admin", "B\\admin"), ("ref:a-admin", "A\\admin")], "ref:a-admin"),
    ("-u admin", [("ref:a-admin", "A\\admin"), ("ref:b-admin", "B\\admin")], "authenticated"),
    ("-d A -u admin", [("ref:a-admin-pw", "A\\admin"), ("ref:a-admin-nt", "A\\admin")], "authenticated"),
    ("-d ACME -u svc", [("ref:corp-svc", "svc@corp.htb"), ("ref:svc", "svc@acme.lab")], "ref:svc"),
], ids=["another-domains-user", "own-domain-of-two", "bare-user-of-two-domains", "two-credentials-of-one-account",
        "netbios-is-the-dns-first-label"])
def test_a_user_identity_is_the_one_credential_of_its_account_else_authenticated(tmp_path, monkeypatch, args, held,
                                                                                 expected):
    """The user matches case-insensitively and, where both name a domain, so must it; a NetBIOS name is the first
    label of the DNS name. None or several matches give `authenticated`."""
    w = Worker(tmp_path, monkeypatch)
    smbmap(w)
    for (ref, user), type_ in zip(held, ("password", "hash"), strict=False):
        w.st.apply({"kind": "cred.set", "cred": ref, "type": type_, "username": user, "found_on": ROW})
    assert sysvol_access(w, args) == {expected}


@pytest.mark.parametrize(("domain_option", "expected"), [
    ("-w ACME", "evidence/creds/acme-svc.txt"), ("-w OTHER", "evidence/creds/other-svc.txt"),
    ("", "authenticated"),
], ids=["the-domain-option-names-the-account", "another-domain", "no-domain-option"])
def test_an_enum4linux_ng_runs_domain_option_makes_its_user_the_ledger_credential_of_that_account(
        tmp_path, monkeypatch, domain_option, expected):
    """`-w` is the user's domain when neither the file nor the argument names one."""
    w = Worker(tmp_path, monkeypatch)
    doc = {"target": {"host": ROW}, "credentials": {"auth_method": "password", "user": ""},
           "shares": {"SYSVOL": {"type": "Disk", "access": {"mapping": "ok", "listing": "ok"}}}}
    w.tool("enum4linux-ng", f'o=; while [ $# -gt 0 ]; do [ "$1" = -oJ ] && o=$2; shift; done; '
                            f"cp {w.fixture('e4l.json', json.dumps(doc))} \"$o.json\"\n")
    for domain in ("ACME", "OTHER"):
        w.st.apply({"kind": "cred.set", "cred": f"evidence/creds/{domain.lower()}-svc.txt", "type": "password",
                    "username": f"{domain}\\svc", "found_on": ROW})
    w.call("exec", command=f"enum4linux-ng -A {domain_option} -u svc -p x -oJ recon/e4l {ROW}")
    (row,) = w.st.state["shares"]
    assert {a["identity"] for s in row["shares"] for a in s["access"]} == {expected}


def enum4linux_ng(w: Worker, name: str) -> None:
    """A stand-in enum4linux-ng on the pod's PATH as `name`, writing to its `-oJ` file the SYSVOL share of a run whose
    credentials name no user."""
    doc = {"target": {"host": ROW}, "credentials": {"auth_method": "password", "user": ""},
           "shares": {"SYSVOL": {"type": "Disk", "access": {"mapping": "ok", "listing": "ok"}}}}
    w.tool(name, f'o=; while [ $# -gt 0 ]; do [ "$1" = -oJ ] && o=$2; shift; done; '
                 f"cp {w.fixture('e4l.json', json.dumps(doc))} \"$o.json\"\n")


@pytest.mark.parametrize("command", [
    f"smbmap -H {ROW} -d ACME --user=alice -p x --csv recon/dc01-smb.csv",
    f"smbmap -H {ROW} --username=alice -d ACME -p x --csv recon/dc01-smb.csv",
    f"smbmap -H {ROW} -dACME -ualice -p x --csv recon/dc01-smb.csv",
    f"enum4linux-ng.py -A -w ACME -u alice -p x -oJ recon/e4l {ROW}",
], ids=["user-equals", "username-equals", "attached", "enum4linux-ng-py"])
def test_a_runs_user_and_domain_are_read_in_each_option_form_and_under_each_name_of_its_program(tmp_path, monkeypatch,
                                                                                                command):
    w = Worker(tmp_path, monkeypatch)
    smbmap(w)
    enum4linux_ng(w, "enum4linux-ng.py")
    for domain in ("ACME", "OTHER"):
        w.st.apply({"kind": "cred.set", "cred": f"evidence/creds/{domain.lower()}-alice.txt", "type": "password",
                    "username": f"{domain}\\alice", "found_on": ROW})
    w.call("exec", command=command)
    (row,) = w.st.state["shares"]
    assert {a["identity"] for s in row["shares"] for a in s["access"]} == {"evidence/creds/acme-alice.txt"}


def smb_db(home: Path, workspace: str = "default") -> Path:
    """The path of nxc's smb database of `workspace` in `home`, its directory made."""
    path = home / ".nxc" / "workspaces" / workspace / "smb.db"
    path.parent.mkdir(parents=True)
    return path


def nxc_sweep(home: Path) -> Path:
    """An nxc smb workspace database as an unauthenticated sweep leaves it: one standalone host (no domain), SMBv1 on
    and signing not required. Its path."""
    path = smb_db(home)
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE hosts (id INTEGER PRIMARY KEY, ip TEXT, hostname TEXT, domain TEXT, os TEXT, dc BOOLEAN, "
                "smbv1 BOOLEAN, signing BOOLEAN, spooler BOOLEAN, zerologon BOOLEAN, petitpotam BOOLEAN)")
    con.execute("INSERT INTO hosts VALUES (1, ?, 'WEB01', NULL, 'Windows Server 2019 Build 17763', 0, 1, 0, NULL, NULL, "
                "NULL)", (ROW,))
    con.commit()
    con.close()
    return path


def test_the_same_nxc_database_ingested_again_adds_no_fact_and_records_nothing(tmp_path, monkeypatch):
    """Each nxc run prints its whole database again, so a fact the row already holds as latest is not recorded
    again."""
    from magi.ingest.nxc import NXC_QUERY
    w = Worker(tmp_path, monkeypatch)
    db = nxc_sweep(w.home)
    w.tool("nxc", "echo ok\n")
    w.call("exec", command=f"nxc smb {ROW}")
    (host,) = RW.hosts(w.st.map)
    w.call("exec", command=f"nxc smb {ROW}")
    assert RW.hosts(w.st.map) == [host]
    _code, out, _err = w.pod.sh('exec python3 -c "$1"', args=[NXC_QUERY])
    (w.ws / "recon" / "nxc.json").write_text(out)
    assert w.call("ingest_file", path="recon/nxc.json", format="nxc-db").splitlines() == [
        "ingested 0 port(s) and 0 fact(s) from recon/nxc.json"]
    assert RW.hosts(w.st.map) == [host]
    con = sqlite3.connect(db)
    con.execute("UPDATE hosts SET smbv1 = 0")
    con.commit()
    con.close()
    w.call("exec", command=f"nxc smb {ROW}")
    assert len(RW.hosts(w.st.map)[0]["facts"]) == len(host["facts"]) + 1


def test_nxcs_word_for_samba_fills_a_blank_once_and_takes_the_place_of_no_system_read_whichever_ends_last(tmp_path, monkeypatch):
    """Caught: `Ubuntu` replaced by `Unix - Samba` as the share scan ended last, and the steps that hold for Linux
    withdrawn."""
    w = Worker(tmp_path, monkeypatch)
    con = sqlite3.connect(nxc_sweep(w.home))
    con.execute("UPDATE hosts SET os = 'Unix - Samba'")
    con.commit()
    con.close()
    w.tool("nxc", "echo ok\n")

    def swept() -> tuple[str, int]:
        w.call("exec", command=f"nxc smb {ROW}")
        (host,) = RW.hosts(w.st.map)
        return host["os"], len(list(w.st.log.events(kinds=("map.upsert_host",))))
    assert swept() == swept() == ("Unix - Samba", 1)
    w.st.apply({"kind": "map.upsert_host", "host": ROW, "os": "Ubuntu"}, actor="coordinator")
    assert swept() == ("Ubuntu", 2)


def nxc_db(home: Path) -> list[str]:
    """An nxc smb workspace database in `home` as NetExec creates it, holding secrets in every column the query must
    never select: those secret values."""
    path = smb_db(home)
    secrets = ["Summer2024!", "31d6cfe0d16ae931b73c59d7e0c089c0", "plaintext", "creds-in-remark-hunter2",
               "DpapiSecret!1", "PVKBLOBAAAA"]
    con = sqlite3.connect(path)
    con.executescript("""
        CREATE TABLE hosts (id INTEGER PRIMARY KEY, ip TEXT, hostname TEXT, domain TEXT, os TEXT, dc BOOLEAN,
                            smbv1 BOOLEAN, signing BOOLEAN, spooler BOOLEAN, zerologon BOOLEAN, petitpotam BOOLEAN);
        CREATE TABLE users (id INTEGER PRIMARY KEY, domain TEXT, username TEXT, password TEXT, credtype TEXT,
                            pillaged_from_hostid INTEGER);
        CREATE TABLE groups (id INTEGER PRIMARY KEY, domain TEXT, name TEXT, rid TEXT, member_count_ad INTEGER,
                             last_query_time TEXT);
        CREATE TABLE group_relations (id INTEGER PRIMARY KEY, userid INTEGER, groupid INTEGER);
        CREATE TABLE shares (id INTEGER PRIMARY KEY, hostid TEXT, userid INTEGER, name TEXT, remark TEXT,
                             read BOOLEAN, write BOOLEAN);
        CREATE TABLE dpapi_secrets (id INTEGER PRIMARY KEY, host TEXT, dpapi_type TEXT, windows_user TEXT,
                                    username TEXT, password TEXT, url TEXT);
        CREATE TABLE dpapi_backupkey (id INTEGER PRIMARY KEY, domain TEXT, pvk TEXT);
    """)
    con.executemany("INSERT INTO hosts VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    [(1, ROW, "DC01", DOMAIN, "Windows Server 2019 Build 17763", 1, 0, 1, 1, 0, 0)])
    con.executemany("INSERT INTO users VALUES (?,?,?,?,?,?)",
                    [(1, "ACME", "alice", secrets[0], secrets[2], None),
                     (2, "ACME", "bob", f"aad3b435b51404eeaad3b435b51404ee:{secrets[1]}", "hash", 1)])
    con.executemany("INSERT INTO groups VALUES (?,?,?,?,?,?)", [(1, DOMAIN, "Domain Admins", "512", 1, None)])
    con.executemany("INSERT INTO group_relations VALUES (?,?,?)", [(1, 1, 1)])
    con.executemany("INSERT INTO shares VALUES (?,?,?,?,?,?,?)", [(1, "DC01", 1, "SYSVOL", secrets[3], 1, 0)])
    con.executemany("INSERT INTO dpapi_secrets VALUES (?,?,?,?,?,?,?)",
                    [(1, ROW, "credential", "alice", "svc", secrets[4], "https://intranet")])
    con.executemany("INSERT INTO dpapi_backupkey VALUES (?,?,?)", [(1, DOMAIN, secrets[5])])
    con.commit()
    con.close()
    return secrets


def test_the_nxc_query_selects_no_password_hash_or_secret_column(tmp_path, monkeypatch):
    from magi.ingest.nxc import NXC_QUERY
    w = Worker(tmp_path, monkeypatch)
    secrets = nxc_db(w.home)
    code, out, err = w.pod.sh('exec python3 -c "$1"', args=[NXC_QUERY])
    assert code == 0, err
    (db,) = json.loads(out)
    assert db["users"] == [{"id": 1, "domain": "ACME", "username": "alice"},
                           {"id": 2, "domain": "ACME", "username": "bob"}]
    assert not [s for s in secrets if s in out]


def nxc_left_in_wal(home: Path) -> Path:
    """An nxc smb database in WAL mode whose writer was killed before closing it: its one host is only in the `-wal`,
    never checkpointed. Returns its path."""
    path = smb_db(home)
    subprocess.run([sys.executable, "-c", (
        "import os, sqlite3, sys\n"
        "con = sqlite3.connect(sys.argv[1])\n"
        "con.execute('PRAGMA journal_mode=WAL')\n"
        "con.execute('PRAGMA wal_autocheckpoint=0')\n"
        "con.execute('CREATE TABLE hosts (id INTEGER PRIMARY KEY, ip TEXT, hostname TEXT, domain TEXT, os TEXT, '\n"
        "            'dc BOOLEAN, smbv1 BOOLEAN, signing BOOLEAN)')\n"
        "con.execute(\"INSERT INTO hosts VALUES (1, ?, 'WEB01', NULL, 'Windows Server 2019 Build 17763', 0, 1, 0)\",\n"
        f"            ({ROW!r},))\n"
        "con.commit()\n"
        "os._exit(0)\n"), str(path)], check=True)
    return path


def test_an_nxc_run_reads_a_database_nxc_left_in_wal_mode_and_leaves_its_files_as_they_were(tmp_path, monkeypatch):
    """A writing connection's close would checkpoint the `-wal` into the database and remove it."""
    w = Worker(tmp_path, monkeypatch)
    db = nxc_left_in_wal(w.home)
    files = (db, db.with_name("smb.db-wal"))
    before = [f.read_bytes() for f in files]
    w.tool("nxc", "echo ok\n")
    out = w.call("exec", command=f"nxc smb {ROW}")
    assert received(last_line(out), "nxc-db", host=1), out
    assert [f.read_bytes() if f.exists() else None for f in files] == before


def nxc_left_with_hot_journal(home: Path) -> Path:
    """An nxc smb database whose writer was killed mid-transaction, with a hot `-journal` and an uncommitted OS
    spilled into the database file. Returns its path."""
    path = smb_db(home)
    subprocess.run([sys.executable, "-c", (
        "import os, sqlite3, sys\n"
        "con = sqlite3.connect(sys.argv[1], isolation_level=None)\n"
        "con.execute('CREATE TABLE hosts (id INTEGER PRIMARY KEY, ip TEXT, hostname TEXT, domain TEXT, os TEXT, '\n"
        "            'dc BOOLEAN, smbv1 BOOLEAN, signing BOOLEAN)')\n"
        "con.execute(\"INSERT INTO hosts VALUES (1, ?, 'WEB01', NULL, 'Windows Server 2019 Build 17763', 0, 1, 0)\",\n"
        f"            ({ROW!r},))\n"
        "con.execute('PRAGMA cache_size=1')\n"
        "con.execute('BEGIN')\n"
        "con.execute(\"UPDATE hosts SET os = 'Uncommitted OS'\")\n"
        "con.execute('CREATE TABLE pad (b BLOB)')\n"
        "con.executemany('INSERT INTO pad VALUES (randomblob(4000))', [()] * 50)\n"
        "os._exit(0)\n"), str(path)], check=True)
    assert b"Uncommitted OS" in path.read_bytes()
    return path


def test_an_nxc_run_says_it_could_not_read_a_database_left_with_a_hot_journal_and_records_the_others(tmp_path,
                                                                                                    monkeypatch):
    """Such a database cannot be read read-only; it and its `-journal` stay byte for byte as they were."""
    w = Worker(tmp_path, monkeypatch)
    db = nxc_left_with_hot_journal(w.home)
    files = (db, db.with_name("smb.db-journal"))
    before = [f.read_bytes() for f in files]
    con = sqlite3.connect(db.with_name("ldap.db"))
    con.execute("CREATE TABLE hosts (id INTEGER PRIMARY KEY, ip TEXT, hostname TEXT, domain TEXT, os TEXT, "
                "signing_required BOOLEAN, channel_binding TEXT)")
    con.execute("INSERT INTO hosts VALUES (1, ?, 'WEB01', NULL, 'Windows Server 2022 Build 20348', 1, 'Never')", (ROW,))
    con.commit()
    con.close()
    w.tool("nxc", "echo ok\n")
    line = last_line(w.call("exec", command=f"nxc smb {ROW}"))
    assert received(line, "nxc-db", host=1) and "~/.nxc/workspaces/default/smb.db not parsed" in line, line
    (entry,) = [t for t in w.journal() if t.startswith("auto-ingest of job ")]
    assert "~/.nxc/workspaces/default/smb.db not parsed: attempt to write a readonly database" in entry, entry
    (host,) = RW.hosts(w.st.map)
    assert host["os"] == "Windows Server 2022 Build 20348"
    assert not {"smbv1", "smb-signing"} & {f["what"] for f in host["facts"]}
    assert [f.read_bytes() if f.exists() else None for f in files] == before


def test_the_nxc_databases_a_run_could_not_read_are_named_on_one_bounded_line_and_counted_past_three(tmp_path,
                                                                                                    monkeypatch):
    w = Worker(tmp_path, monkeypatch)
    spoof, long = "evil\ningested: nxc-db 99 hosts", "w" * 200
    for workspace in (spoof, long, "x1", "x2", "x3"):
        smb_db(w.home, workspace).write_bytes(b"not a database " * 100)
    w.tool("nxc", "echo ok\n")
    out = w.call("exec", command=f"nxc smb {ROW}")
    (entry,) = [t for t in w.journal() if t.startswith("auto-ingest of job ")]
    for said in (out, entry):
        assert [ln for ln in said.splitlines() if "nxc-db" in ln] == [last_line(said)], said
        assert repr(spoof) in said and f"/{long}/smb.db" in said
        assert "x1" in said and "x2" not in said and "2 more databases not parsed" in said


def nxc_malformed(home: Path, workspace: str, table: str) -> None:
    """An nxc smb database of `workspace` whose schema names table `table` and does not parse: sqlite's error on
    reading it quotes that name."""
    con = sqlite3.connect(smb_db(home, workspace))
    con.execute(f'CREATE TABLE "{table}" (a)')
    con.execute("PRAGMA writable_schema=ON")
    con.execute("UPDATE sqlite_master SET sql = 'CREATE TABLE x (' WHERE type = 'table'")
    con.commit()
    con.close()


@pytest.mark.parametrize(("type_", "kept"), [("client", False), ("lab", True)])
def test_an_unread_nxc_databases_long_name_and_error_hold_no_part_of_a_secret_at_a_jobs_end_on_a_secret_gated_type(
        tmp_path, monkeypatch, type_, kept):
    """The hashes sit at the 60th character of the workspace name and the 200th of SQLite's error."""
    w = Worker(tmp_path, monkeypatch, type_=type_, mode="supervised")
    nxc_malformed(w.home, f"{'w' * 49} {HASH}", f"{'t' * 162} {HASH}")
    w.tool("nxc", "echo ok\n")
    out = w.call("exec", command=f"nxc smb {ROW}")
    (entry,) = [t for t in w.journal() if t.startswith("auto-ingest of job ")]
    label, why = entry.split(" not parsed: ")
    for said in (last_line(out), label):
        assert f"~/.nxc/workspaces/{'w' * 49} " in said and (f"{'w' * 49} {HASH}/smb.db" in said) is kept, said
        assert (HASH[:9] in said) is kept, said
    assert why.startswith("malformed database schema (") and (HASH in why) is kept and (HASH[:9] in why) is kept, why


def test_a_bloodhound_collection_is_kept_whole_and_its_rules_select_what_drives_the_work(tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch, scope=(f"host {ROW}", f"domain {DOMAIN}"))
    collection = bloodhound_zip(w.home / "collection.zip")
    w.tool("bloodhound-python", f"cp {collection} ./20261029120000_bloodhound.zip\n")
    w.call("exec", command=f"cd recon && bloodhound-python -d {DOMAIN} -u alice -p x -ns {ROW} -c DCOnly --zip")
    (domain,) = w.st.state["directory"]
    assert [u["name"].lower() for u in domain["users"]] == ["svc_sql"] and ROW in domain["hosts"]
    assert domain["users"][0]["no_preauth"] is True and domain["users"][0]["has_spn"] is True
    assert [g["name"] for g in domain["groups"] if g.get("privileged")] == ["Domain Admins"]
    assert [(m["member"], m["group"]) for m in domain["memberships"]] == [(f"{DOMAIN_SID}-500", f"{DOMAIN_SID}-512")]
    assert domain["counts"] == {"groups": 1, "users": 1}
    (artifact,) = w.st.state["artifacts"]
    assert artifact["kind"] == "bloodhound-zip" and artifact["rules"] == 4 and artifact["covers"] == [DOMAIN]
    assert domain["users"][0]["pointer"] == {"artifact": artifact["hash"],
                                             "at": "20261029120000_users.json#" + f"{DOMAIN_SID}-1104"}
    assert "Summer2024!" not in json.dumps(w.st.log.events())
    other = Worker(tmp_path / "file", monkeypatch, scope=(f"host {ROW}", f"domain {DOMAIN}"))
    bloodhound_zip(other.ws / "recon" / "20261029120000_bloodhound.zip")
    reply = other.call("ingest_file", path="recon/20261029120000_bloodhound.zip", format="bloodhound-zip", host=ROW)
    assert reply.splitlines()[0].startswith("ingested ") and "1 user 1 group 1 membership" in reply, reply


# ---------------------------------------------------------------- what a session may not record
def test_on_a_secret_gated_type_an_object_whose_name_the_gate_refuses_is_dropped_and_the_rest_recorded(tmp_path,
                                                                                                         monkeypatch):
    w = Worker(tmp_path, monkeypatch, type_="client", mode="supervised")
    secret = "5f4dcc3b5aa765d61d8327deb882cf99"
    monkeypatch.setitem(FORMATS, "ldif", lambda text, **kw: [
        {"kind": "directory.upsert", "domain": DOMAIN, "source": kw.get("source"), "confidence": "high",
         "users": [{"name": "alice"}, {"name": secret}], "groups": [{"name": "Domain Admins"}]}])
    ldapsearch(w)
    w.call("exec", command=LDAP)
    (domain,) = w.st.state["directory"]
    assert [u["name"] for u in domain["users"]] == ["alice"]
    assert secret not in json.dumps(w.st.log.events())


def test_on_a_secret_gated_type_a_share_whose_name_the_gate_refuses_is_dropped_and_its_hosts_other_shares_recorded(
        tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch, type_="client", mode="supervised")
    secret = "5f4dcc3b5aa765d61d8327deb882cf99"
    monkeypatch.setitem(FORMATS, "smbmap-csv", lambda text, **kw: [
        {"kind": "shares.upsert", "host": ROW, "source": kw.get("source"), "confidence": "high",
         "shares": [{"name": "SYSVOL", "access": [{"identity": "anonymous", "read": True}]},
                    {"name": secret, "access": [{"identity": "anonymous", "read": True}]}]}])
    smbmap(w)
    out = w.call("exec", command=f"smbmap -H {ROW} -u '' -p '' --csv recon/dc01-smb.csv")
    assert receipt(last_line(out)) == ("smbmap-csv", {"share": 1, "host": 1, "secret-looking": 1}), out
    (row,) = w.st.state["shares"]
    assert [s["name"] for s in row["shares"]] == ["SYSVOL"]
    assert secret not in json.dumps(w.st.log.events())


def test_a_handlers_share_listing_records_its_rows_shares_as_the_session_and_journals_another_hosts_dropped(
        tmp_path, monkeypatch):
    w = Worker(tmp_path, monkeypatch, scope=("cidr 10.0.0.0/24",))
    smbmap(w, SMB_CSV + "10.0.0.6,C$,NO_ACCESS,Default share\n10.0.0.6,Users,READ_ONLY,\n")
    (w.ws / "hosts.txt").write_text(f"{ROW}\n10.0.0.6\n")
    out = w.call("exec", command="smbmap --host-file hosts.txt -u '' -p '' --csv recon/smb.csv")
    assert receipt(last_line(out)) == ("smbmap-csv", {"share": 2, "host": 1, "out-of-row": 1}), out
    assert [r["host"] for r in w.st.state["shares"]] == [ROW]
    assert {e["actor"] for e in w.st.log.events(kinds=("shares.upsert",))} == {"worker:w1"}
    (entry,) = w.journal()
    assert "dropped 1 out-of-row host (10.0.0.6)" in entry


def test_a_share_listing_the_store_refuses_is_told_dropped_each_time_though_the_ledger_holds_its_shares(tmp_path,
                                                                                                         monkeypatch):
    """The row is a service row whose map host is `ROW`: the store refuses its handler the host's shares, even ones
    the ledger already holds."""
    from magi.ingest import ingest
    w = Worker(tmp_path, monkeypatch, row=f"{ROW}:445")
    w.st.apply({"kind": "map.upsert_host", "host": ROW, "scope_item": f"{ROW}:445"})
    for ev in ingest(SMB_CSV, "smbmap-csv", identity="anonymous"):
        w.st.apply(ev)                                          # the coordinator's: the ledger holds the shares
    smbmap(w)
    for run in (1, 2):
        out = w.call("exec", command=f"smbmap -H {ROW} -u '' -p '' --csv recon/smb-{run}.csv")
        assert receipt(last_line(out)) == ("smbmap-csv", {"refused": 1}), out
        assert len([t for t in w.journal() if f"dropped 1 refused share host ({ROW}: " in t]) == run
    assert {e["actor"] for e in w.st.log.events(kinds=("shares.upsert",))} == {"coordinator"}
