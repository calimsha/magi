"""What NetExec (nxc) keeps and prints, read into observations by three parsers. None of them keeps a secret: no
password, hash or share remark is read from a database, and of a login's line the text after the account is never
recorded.

`parse_nxc_db` reads the JSON that NXC_QUERY prints in the pod, each database joined within itself. A value that is not
what nxc writes is left out. A database that sqlite cannot read records nothing, and `unread` names it.

`parse_nxc_anonymous` reads what the guest and the null session were given from a log that names the session in its
first line (`ANONYMOUS`), since the databases of nxc 1.6 hold no share of a session without a login.

`parse_nxc_logins` reads the answer to each login from any output of nxc, whose other lines say nothing. A session the
server let in as a guest or anonymous is the host's own, whoever it named, and proves no account of a domain."""
from __future__ import annotations

import dataclasses
import itertools
import json
import re
from typing import Any

from magi.addresses import hostname
from magi.state import models as M

from . import web as W
from .directory import TEXT_MAX, Directory, Shares, domain_name, host, json_doc, text, user_identity

# all that is read of a database: a password, a credential type, a hash, a DPAPI secret or a share remark must never be
# here. The `admin_relations` of WinRM and MSSQL are left out because they do not show the right (ADR-0011)
NXC_COLUMNS: dict[str, dict[str, tuple[str, ...]]] = {
    "smb": {"hosts": ("id", "ip", "hostname", "domain", "os", "dc", "smbv1", "signing"),
            "users": ("id", "domain", "username"),
            "groups": ("id", "domain", "name", "rid"),
            "group_relations": ("userid", "groupid"),
            "shares": ("hostid", "userid", "name", "read", "write"),
            "loggedin_relations": ("userid", "hostid"),
            "admin_relations": ("userid", "hostid")},
    "ldap": {"hosts": ("id", "ip", "hostname", "domain", "os", "signing_required", "channel_binding"),
             "users": ("id", "domain", "username")},
    "mssql": {"hosts": ("id", "ip", "hostname", "domain", "os"),
              "users": ("id", "domain", "username"),
              "loggedin_relations": ("userid", "hostid")},
    "winrm": {"hosts": ("id", "ip", "hostname", "domain", "os"),
              "users": ("id", "domain", "username"),
              "loggedin_relations": ("userid", "hostid")},
    "ssh": {"hosts": ("id", "host"),
            "credentials": ("id", "username"),
            "loggedin_relations": ("credid", "hostid"),
            "admin_relations": ("credid", "hostid")},
    "ftp": {"hosts": ("id", "host"),
            "credentials": ("id", "username"),
            "loggedin_relations": ("credid", "hostid")},
}

NXC_QUERY = "import glob, json, os, sqlite3, urllib.parse\nALLOW = " + json.dumps(NXC_COLUMNS) + """
out = []
for path in sorted(glob.glob(os.path.expanduser("~/.nxc/workspaces/*/*.db"))):
    proto = os.path.basename(path)[:-3]
    if proto not in ALLOW:
        continue
    db = {"workspace": os.path.basename(os.path.dirname(path)), "protocol": proto}
    try:
        con = sqlite3.connect("file:" + urllib.parse.quote(path) + "?mode=ro", uri=True)
        try:
            for table, cols in ALLOW[proto].items():
                have = {r[1] for r in con.execute('PRAGMA table_info("%s")' % table)}
                sel = [c for c in cols if c in have]
                if sel:
                    q = 'SELECT %s FROM "%s"' % (", ".join('"%s"' % c for c in sel), table)
                    db[table] = [dict(zip(sel, r)) for r in con.execute(q)]
        finally:
            con.close()
    except sqlite3.Error as e:
        db = {"workspace": db["workspace"], "protocol": proto, "error": str(e)}
    out.append(db)
print(json.dumps(out, default=lambda v: None))
"""

# a host column as a fact: (what, value when 1, value when 0)
_FACTS = {"smb": (("signing", "smb-signing", "required", "not required"), ("smbv1", "smbv1", "enabled", "disabled")),
          "ldap": (("signing_required", "ldap-signing", "required", "not required"),)}
_CHANNEL_BINDING = frozenset({"Never", "When Supported", "Always", "No TLS cert"})
# what nxc calls a server whose sign-in tells no Windows build, as Samba's does: over SMB, then over LDAP
_NO_BUILD = re.compile(r"Unix\b.*|.*\bBuild 0")
_UNREAD_NAMED = 3     # unreadable databases `unread` names

ANONYMOUS = "nxc smb as "       # opens the log of a session without a login, before `anonymous` or `guest` (`int-smb`)
_PRINTED = re.compile(r"SMB +(\S+) +\d+ +\S+(?: +(.*))?")          # host, message
_STATUS = re.compile(r"\b(?:STATUS|ERROR|rpc)_\w+")               # a refusal the server sent, by its name
_WRITES = ("", "WRITE", "WRITE (SUBDIR)", "WRITE (ACL)", "WRITE (SUBDIR),WRITE (ACL)")
_ACCESS = (*(",".join(filter(None, (read, write))) for read in ("", "READ") for write in _WRITES), "UNKNOWN (try '--no-smbv1')")
# a share's name and what it may do there, each padded to 15 characters; its type and its remark are not read
_SHARE = re.compile(f"(.{{15,}}?) ({'|'.join(re.escape(a.ljust(15)) for a in _ACCESS)})(?: .*)?")
_POLICY = {"Minimum password length": "min-length", "Password history length": "history", "Maximum password age": "max-age",
           "Domain Password Complex": "complexity", "Account Lockout Threshold": "lockout-threshold",
           "Locked Account Duration": "lockout-duration", "Reset Account Lockout Counter": "lockout-window"}
_NAMED = 20           # the share names a fact lists of one access

_SGR = re.compile(r"\x1b\[[0-9;]*m")
# protocol, host, hostname, mark, message
_LOGIN = re.compile(r"(SMB|LDAP|MSSQL|SSH|WINRM|FTP|RDP|WMI)(?:S|-SSL)? +(\S+) +\d+ +(\S+) +\[([+-])\] (.*)")
_LOCAL = frozenset({"ssh", "ftp"})                       # the services whose account nxc prints without a domain
_ACCOUNT = re.compile(r"()([^\\:\s]+):(.*)")
_DOMAIN_ACCOUNT = re.compile(r"([\w.%-]*)\\([^\\:\s]+)(?::| from (?:ccache|certificate)(?= |$))(.*)", re.ASCII)
_BARE_ACCOUNT = re.compile(r"([\w.%-]*)\\([^\\:\s]+)( (?:\(Pwn3d!\))?)", re.ASCII)     # LDAP's, after its fallback to LDAPS
_IDENTITY = re.compile(r"[\w.%-]*\\[^\\:\s]+", re.ASCII)
_FTP_FILE = re.compile(r"(?:Downloaded|Uploaded): ")
_PWNED = " (Pwn3d!)"                                     # it ends the line; a secret that ends so has a blank after it
_SSH_PWNED = re.compile(r" \(Pwn3d!\) (?:with UAC - )?(?:Linux|Windows|Network Devices)(?: - Shell access!)?$")
_SSH_SHELL = re.compile(r"  (?:Linux|Windows|Network Devices) - Shell access!$")      # two blanks where the mark would stand
_GUEST = re.compile(r" \(Guest\)(?:\(Pwn3d!\))?$")
_FTP_REPLY = re.compile(r".* \(Response:(.{0,3})")
_MSSQL_TAIL = " Please try again with or without '--local-auth')"
_SAID = re.compile(r" (?:(\w+)|\((\w+) ?\))$")           # the status a failure ends with
# what a status says of the secret. Any other failure is `unseen`, since it tells nothing of it: KDC_ERR_CLIENT_REVOKED
# is a disabled account or a locked one, and over LDAP nxc prints a wrong password without a word
_VERDICTS: dict[str, M.LoginAnswer] = {
    "STATUS_LOGON_FAILURE": "refused", "STATUS_WRONG_PASSWORD": "refused", "STATUS_NO_SUCH_USER": "refused",
    "KDC_ERR_PREAUTH_FAILED": "refused", "KDC_ERR_C_PRINCIPAL_UNKNOWN": "refused",
    "STATUS_ACCOUNT_LOCKED_OUT": "locked", "USER_ACCOUNT_LOCKED": "locked",
    "STATUS_ACCOUNT_DISABLED": "restricted", "STATUS_ACCOUNT_EXPIRED": "restricted",
    "STATUS_ACCOUNT_RESTRICTION": "restricted", "STATUS_INVALID_LOGON_HOURS": "restricted",
    "STATUS_INVALID_WORKSTATION": "restricted", "STATUS_LOGON_TYPE_NOT_GRANTED": "restricted",
    "STATUS_NOLOGON_WORKSTATION_TRUST_ACCOUNT": "restricted", "STATUS_PASSWORD_EXPIRED": "restricted",
    "STATUS_PASSWORD_MUST_CHANGE": "restricted", "KDC_ERR_KEY_EXPIRED": "restricted"}
_LOGINS = 2000        # the pairs of account and host one event holds (`M.LoginSeen`)
# what the login of each protocol gives its right on: the host, or the service alone
_PLACE: dict[str, M.LoginPlace] = {"smb": "host", "ssh": "host", "winrm": "host", "rdp": "host", "wmi": "host",
                                   "ldap": "service", "mssql": "service", "ftp": "service"}


_HostRow = tuple[str, str | None, str]        # a host row's address, dotted domain and hostname ("": none)


class _Hosts:
    """The map hosts of every database, by address, and the host rows of the one last read, by id and by hostname."""

    def __init__(self) -> None:
        self.seen: dict[str, dict[str, Any]] = {}
        self.by_id: dict[int, _HostRow] = {}
        self.by_name: dict[str, list[_HostRow]] = {}

    def read(self, protocol: str, rows: list[dict]) -> list[tuple[str, str]]:
        """Records one database's host rows and returns the (address, domain) of those that serve their domain."""
        self.by_id, self.by_name = {}, {}
        serving = []
        for row in rows:
            address, domain = host(row.get("host" if protocol in _LOCAL else "ip")), domain_name(row.get("domain"))
            if address is None:
                continue
            name = text(row.get("hostname"))
            known = (address, domain, name or "")
            if (rid := _id(row.get("id"))) is not None:
                self.by_id[rid] = known
            if name:
                self.by_name.setdefault(name.lower(), []).append(known)
            if protocol in _LOCAL:
                continue                # only its address is read, and it is recorded with a login alone
            h = self.seen.setdefault(address, {"hostnames": [], "os": None, "guessed": None, "facts": {}})
            if name and domain and (fqdn := host(f"{name}.{domain}")) and fqdn not in h["hostnames"]:
                h["hostnames"].append(fqdn)
            if (system := text(row.get("os"))) and (protocol in _FACTS or h["os"] is None):   # SMB's and LDAP's words first
                h.update({"guessed": {"os": system}} if _NO_BUILD.fullmatch(system) else {"os": system})
            h["facts"].update(({"domain": domain} if domain else {}) | _facts(protocol, row))
            if domain and (protocol == "ldap" or _bit(row.get("dc"))):
                serving.append((address, domain))
        return serving

    def of(self, hostid: object) -> _HostRow | None:
        """The host row `hostid` names, by id or, as nxc writes it for a share, by a hostname that one row alone has."""
        if (rid := _id(hostid)) is not None:
            return self.by_id.get(rid)
        rows = self.by_name.get(hostid.strip().lower(), []) if isinstance(hostid, str) else []
        return rows[0] if len(rows) == 1 else None

    def events(self, *, source: str, confidence: M.Confidence) -> list[dict]:
        return [M.MapUpsertHost(host=address, hostnames=h["hostnames"], os=h["os"], guessed=h["guessed"], source=source,
                                confidence=confidence,
                                facts=[M.FactSpec(what=w, value=v, method="nxc") for w, v in h["facts"].items()],
                                ).model_dump(exclude={"actor"}, exclude_none=True)
                for address, h in self.seen.items()]


def parse_nxc_db(text_: str, *, source: str = "", confidence: M.Confidence = "high") -> list[dict]:
    hosts, directory, shares = _Hosts(), Directory(), Shares()
    logins: dict[tuple[str, str], dict[tuple[str, str], M.LoginAnswer]] = {}
    for db in _databases(text_):
        if "error" in db:
            continue
        tables = {table: _rows(db, table) for table in NXC_COLUMNS[db["protocol"]]}
        for address, domain in hosts.read(db["protocol"], tables["hosts"]):
            if d := directory.domain(domain):
                d.served_by(address)
        identities = _directory(directory, tables)
        for row in tables.get("shares", ()):
            target = hosts.of(row.get("hostid"))
            if target is None:
                continue
            # nxc writes a check it left out as a refusal, so a 0 is unknown
            shares.add(target[0], row.get("name"), domain=target[1], identity=identities.get(_id(row.get("userid"))),
                       read=_bit(row.get("read")) or None, write=_bit(row.get("write")) or None)
        _related(logins, db["protocol"], tables, hosts)
    return [*hosts.events(source=source, confidence=confidence),
            *directory.events(source=source, confidence=confidence),
            *shares.events(source=source, confidence=confidence),
            *_login_sets(logins)]


def _related(logins: dict[tuple[str, str], dict[tuple[str, str], M.LoginAnswer]], service: str,
             tables: dict[str, list[dict]], hosts: _Hosts) -> None:
    """Records in `logins` the pairs of account and host one database relates, each with its strongest answer."""
    accounts, link = ("credentials", "credid") if service in _LOCAL else ("users", "userid")
    users: dict[int | None, dict] = {rid: row for row in tables[accounts] if (rid := _id(row.get("id"))) is not None}
    relations: tuple[tuple[str, M.LoginAnswer], ...] = (("loggedin_relations", "opened"), ("admin_relations", "admin"))
    for table, answer in relations:
        for row in tables.get(table, ()):
            user, target = users.get(_id(row.get(link))), hosts.of(row.get("hostid"))
            if user is None or target is None:
                continue
            address, _, name = target
            if (who := _who(user.get("domain"), user.get("username"), address, name)) is None:
                continue
            pairs = logins.setdefault((service, who[0]), {})
            if answer == "admin" or (address, who[1]) not in pairs:
                pairs[address, who[1]] = answer


def _login_sets(logins: dict[tuple[str, str], dict[tuple[str, str], M.LoginAnswer]]) -> list[dict]:
    events = []
    for (service, realm), pairs in logins.items():
        for some in itertools.batched(pairs.items(), _LOGINS):
            answers: dict[M.LoginAnswer, dict[str, list[str]]] = {}
            for (address, account), answer in some:
                answers.setdefault(answer, {}).setdefault(address, []).append(account)
            # nxc keeps no time of a login, so this says the account had the right once
            events.append({"kind": "login.seen", "basis": "database", "service": service, "place": _PLACE[service], "realm": realm,
                           "answers": answers})
    return events


@dataclasses.dataclass
class _Session:
    """What nxc printed of one host for one session. `shares`: None before its table; `at`: what its next lines are."""
    taken: bool = False
    status: str = ""
    shares: list[tuple[str, str]] | None = None
    policy: dict[str, str] = dataclasses.field(default_factory=dict)
    at: str = ""

    def read(self, said: str) -> None:
        if said.startswith(("[*] ", "[+] ", "[-] ")):
            self.at = "head" if said.startswith("[*] Enumerated shares") else "policy" if said.startswith("[+] Dumping password") else ""
            self.taken = self.taken or said.startswith("[+] ")
            if said.startswith("[-] ") and (status := _STATUS.search(said)):
                self.status = status[0]
        elif self.at == "head":
            if said.split()[:2] != ["Share", "Permissions"]:
                raise ValueError("a share table opens with another line than its columns")
            self.at, self.shares = "rule", []
        elif self.at == "rule":
            self.at = "shares"
        elif self.at == "shares" and self.shares is not None:
            if (row := _SHARE.fullmatch(said)) is None:
                raise ValueError("a line of a share table is no share")
            self.shares.append((row[1].strip(), row[2]))
        elif self.at == "policy":
            key, _, value = said.partition(":")
            if (label := _POLICY.get(key.strip())) and re.fullmatch(r"[\w ]{1,60}", value := value.strip().lower()):
                self.policy[label] = {"0": "off", "1": "on"}.get(value, value) if label == "complexity" else value

    def gave(self) -> str:
        """The value of the `smb-shares` fact."""
        if self.shares is None:
            return f"nothing given, {self.status}" if self.status else "not answered"
        files = [(text(name) or "a name left out", access) for name, access in self.shares if name != "IPC$"]
        parts = [f"{word.lower()} {W.list_text(names[:_NAMED])}" for word in ("WRITE", "READ")
                 if (names := [name for name, access in files if word in access])]
        return ", ".join([*(parts or ["nothing given"]), f"listed {len(files)}"])

    def told(self) -> str:
        """The value of the `password-policy` fact."""
        if self.policy:
            return ", ".join(f"{label} {self.policy[label]}" for label in _POLICY.values() if label in self.policy)
        if self.shares is None and not self.status:
            return "not answered"
        # nxc does not say whether the server refused the policy to a session it took
        return "not told" if self.taken else f"nothing given, {self.status}"


def parse_nxc_anonymous(text_: str, *, source: str = "", confidence: M.Confidence = "high") -> list[dict]:
    head, *lines = text_.replace("\r\n", "\n").split("\n")
    who = head.removeprefix(ANONYMOUS)
    if who == head or who not in ("anonymous", "guest"):
        raise ValueError(f"not a log of nxc without a login: its first line is not `{ANONYMOUS}anonymous` or `{ANONYMOUS}guest`")
    given: dict[str, _Session] = {}
    for n, line in enumerate(lines, 2):
        if (m := _PRINTED.fullmatch(line)) and (address := host(m[1])):
            try:
                given.setdefault(address, _Session()).read(m[2] or "")
            except ValueError as e:
                raise ValueError(f"not a log of nxc without a login: line {n}: {e}") from None
    shares, hosts = Shares(), []
    for address, got in given.items():
        facts = {f"smb-shares:{who}": got.gave()} | ({"password-policy": got.told()} if who == "anonymous" else {})
        hosts.append(M.MapUpsertHost(host=address, source=source, confidence=confidence,
                                     facts=[M.FactSpec(what=w, value=v, method="nxc") for w, v in facts.items()],
                                     ).model_dump(exclude={"actor"}, exclude_none=True))
        for name, access in got.shares or ():
            if name != "IPC$":          # an access nxc does not print was refused or not learned, so it is unknown
                shares.add(address, name, identity=who, read="READ" in access or None, write="WRITE" in access or None)
    return [*hosts, *shares.events(source=source, confidence=confidence)]


def parse_nxc_logins(text_: str, *, source: str = "", confidence: M.Confidence = "high") -> list[dict]:
    """`source` and `confidence` are taken because every parser takes them: a login's answer holds neither."""
    events: list[dict] = []
    context: tuple[str, str] | None = None
    seen: set[tuple[str, str]] = set()
    answers: dict[M.LoginAnswer, dict[str, list[str]]] = {}
    for line in _SGR.sub("", text_).replace("\r\n", "\n").split("\n"):
        if (login := _login(line)) is None:
            continue
        service, realm, address, account, answer = login
        # a pair met again starts another event, so that each refusal and the success after it stay in order
        if (service, realm) != context or (address, account) in seen or len(seen) == _LOGINS:
            context, seen, answers = (service, realm), set(), {}
            events.append({"kind": "login.seen", "service": service, "place": _PLACE[service], "realm": realm, "answers": answers})
        seen.add((address, account))
        answers.setdefault(answer, {}).setdefault(address, []).append(account)
    return events


def _login(line: str) -> tuple[str, str, str, str, M.LoginAnswer] | None:
    """(service, realm, host, account, answer) of a line that answers a login, None for any other."""
    if (m := _LOGIN.fullmatch(line)) is None or (address := host(m[2])) is None:
        return None
    service, passed, said = m[1].lower(), m[4] == "+", m[5]
    who = (_ACCOUNT if service in _LOCAL else _DOMAIN_ACCOUNT).fullmatch(said)
    if who is None and service == "ldap" and passed:
        who = _BARE_ACCOUNT.fullmatch(said)
    # a null session, an account open to AS-REP roasting and S4U name no account the login was made with
    if who is None or (service == "ftp" and _FTP_FILE.match(said)):
        return None
    if (named := _who(who[1], who[2], address, m[3])) is None:
        return None
    realm, account = named
    if passed and service == "smb" and _GUEST.search(who[3]):       # it says nothing of the secret
        return service, address, address, account, "opened" if account.lower() == "guest" else "unseen"
    answer = _passed(service, who[3]) if passed else _failed(service, who[3])
    return None if answer is None else (service, realm, address, account, answer)


def _who(domain: object, account: object, address: str, name: str) -> tuple[str, str] | None:
    """(realm, account) of an account nxc names on the host `address` called `name`, None for no account's name. The
    realm of the host's own is its address. A name that looks like a secret is kept, since it is still the account's."""
    domain = "" if domain is None else domain
    if (not isinstance(domain, str) or not isinstance(account, str) or not _IDENTITY.fullmatch(f"{domain}\\{account}")
            or len(domain) > 253 or len(account) > TEXT_MAX or not account.isprintable()):
        return None
    realm = hostname(domain)
    return address if realm in ("", hostname(name)) else realm, account


def _passed(service: str, rest: str) -> M.LoginAnswer:
    """The answer of a login nxc says passed. `rest` is what it prints after the account, the secret first."""
    if service == "rdp":                      # the mark says a session opened, not a right
        return "opened" if rest.endswith(_PWNED) else "restricted"
    if service in ("winrm", "ftp"):           # WinRM's mark follows every login
        return "opened"
    # over the other services nxc prints the mark after a test of the right
    if service == "ssh":
        return "admin" if _SSH_PWNED.search(rest) else "runs" if _SSH_SHELL.search(rest) else "opened"
    return "admin" if rest.endswith(_PWNED) else "opened"


def _failed(service: str, rest: str) -> M.LoginAnswer | None:
    """The answer of a login nxc says failed, `rest` as in `_passed`; None for a line that is no login's."""
    if service == "ftp":
        reply = _FTP_REPLY.match(rest)
        return None if reply is None else "refused" if reply[1] == "530" else "unseen"
    if service in ("ssh", "winrm"):           # a secret with a blank reads as one with an error after it
        return "unseen" if any(c.isspace() for c in rest) else "refused"
    if service == "mssql":
        if not rest.endswith(_MSSQL_TAIL):
            return "unseen"
        _prefix, found, message = rest[:-len(_MSSQL_TAIL)].rpartition(" (Login failed for user '")
        _user, quoted, reason = message.partition("'")
        if not found or not quoted:
            return "unseen"
        if "account is currently locked out" in reason:
            return "locked"
        if any(f"password of the account {status}" in reason for status in ("has expired", "must be changed")):
            return "restricted"
        return "refused" if reason == "." else "unseen"
    status = _SAID.search(rest.removesuffix(" ") if service == "smb" else rest)
    return _VERDICTS.get(status[1] or status[2], "unseen") if status else "unseen"


def unread(text_: str) -> list[tuple[str, str]]:
    """(file, error) of the first `_UNREAD_NAMED` databases NXC_QUERY could not read, then a count of the rest. Both are
    whole, since the caller has to redact before it cuts. Empty for a text that is no nxc-db JSON."""
    try:
        dbs = [db for db in _databases(text_) if "error" in db]
    except ValueError:
        return []
    named = [(f"~/.nxc/workspaces/{_literal(db['workspace'])}/{db['protocol']}.db", _literal(str(db["error"])))
             for db in dbs[:_UNREAD_NAMED]]
    more = len(dbs) - len(named)
    return named + ([(f"{more} more database{'s' * (more > 1)}", "the query could not read them")] if more else [])


def _literal(text_: str) -> str:
    return text_ if text_.isprintable() else repr(text_)


def _directory(directory: Directory, tables: dict[str, list[dict]]) -> dict[int | None, str | None]:
    """Records one database's users, groups and memberships and returns the identity of each users row, by id."""
    identities: dict[int | None, str | None] = {}
    keys: dict[tuple[str, int | None], tuple[str, str]] = {}     # (table, id) -> (domain, object key)
    for table, field in (("users", "username"), ("groups", "name")):
        for row in tables.get(table, ()):
            rid = _id(row.get("id"))
            if rid is None:
                continue
            if table == "users":
                identities[rid] = user_identity(row.get("username"), row.get("domain"))
            d = directory.domain(row.get("domain"))
            if d and (key := d.add(table, row.get(field))):
                keys[table, rid] = (d.name, key)
    for row in tables.get("group_relations", ()):
        user, group = keys.get(("users", _id(row.get("userid")))), keys.get(("groups", _id(row.get("groupid"))))
        if user and group and user[0] == group[0] and (d := directory.domain(group[0])):
            d.member(user[1], group[1])
    return identities


def _facts(protocol: str, row: dict) -> dict[str, str]:
    facts = {}
    for column, what, on, off in _FACTS.get(protocol, ()):
        bit = _bit(row.get(column))
        if bit is not None:
            facts[what] = on if bit else off
    if protocol == "ldap" and row.get("channel_binding") in _CHANNEL_BINDING:
        facts["ldap-channel-binding"] = row["channel_binding"].lower()
    return facts


def _id(v: object) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _bit(v: object) -> bool | None:
    """A boolean column's value, which sqlite writes as 1 or 0; None when unknown."""
    return bool(v) if isinstance(v, bool) or (isinstance(v, int) and v in (0, 1)) else None


def _databases(text_: str) -> list[dict]:
    dbs = json_doc(text_, "nxc-db JSON")
    if not isinstance(dbs, list):
        raise ValueError("not nxc-db JSON: expected the array NXC_QUERY prints, one object per database")  # noqa: TRY004 - a malformed file is the ingest contract's ValueError
    for i, db in enumerate(dbs):
        if not isinstance(db, dict) or not isinstance(db.get("workspace"), str) or db.get("protocol") not in NXC_COLUMNS:
            raise ValueError(f"not nxc-db JSON: [{i}] is no database object naming its workspace and a protocol of "
                             f"{', '.join(NXC_COLUMNS)}")
    return dbs


def _rows(db: dict, table: str) -> list[dict]:
    rows = db.get(table)
    if rows is None:
        return []
    if not isinstance(rows, list):
        raise ValueError(f"not nxc-db JSON: {db['workspace']}/{db['protocol']} {table} is no list")  # noqa: TRY004 - a malformed file is the ingest contract's ValueError
    return [r for r in rows if isinstance(r, dict)]
