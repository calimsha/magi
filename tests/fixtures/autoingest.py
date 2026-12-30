"""A worker session over a shell of this machine that stands in for its pod, and stand-ins for the recon tools it runs
there, with the files the real ones write."""
import base64
import copy
import json
import re
import zipfile
from pathlib import Path

from fixtures.content import real_skills
from fixtures.ledger_seed import mk, ret, seed, spawn
from fixtures.pod import local_pod
from fixtures.scope import scope_check
from fixtures.worker import caller, mcp_over, tool_text

from magi.mcp.worker import WorkerContext, make_exec

ROW = "10.0.0.5"
DOMAIN = "acme.lab"
DOMAIN_SID = "S-1-5-21-1004336348-1177238915-682003330"
LDAP = f"ldapsearch -LLL -H ldap://{ROW} -x -b DC=acme,DC=lab > recon/dc01-ldap.ldif"


def sid_b64(sid: str) -> str:
    """`sid` as ldapsearch prints an `objectSid::` value: the binary SID, base64."""
    _s, rev, auth, *subs = sid.split("-")
    raw = bytes([int(rev), len(subs)]) + int(auth).to_bytes(6, "big") + b"".join(int(s).to_bytes(4, "little") for s in subs)
    return base64.b64encode(raw).decode()


LDIF = f"""dn: DC=acme,DC=lab
objectClass: top
objectClass: domain
objectClass: domainDNS
objectSid:: {sid_b64(DOMAIN_SID)}
name: acme

dn: CN=Administrator,CN=Users,DC=acme,DC=lab
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: user
sAMAccountName: Administrator
objectSid:: {sid_b64(DOMAIN_SID + '-500')}
userAccountControl: 66048
adminCount: 1
description: Built-in account for administering the computer/domain
memberOf: CN=Domain Admins,CN=Users,DC=acme,DC=lab

dn: CN=svc_sql,CN=Users,DC=acme,DC=lab
objectClass: top
objectClass: person
objectClass: organizationalPerson
objectClass: user
sAMAccountName: svc_sql
objectSid:: {sid_b64(DOMAIN_SID + '-1104')}
userAccountControl: 4260352
servicePrincipalName: MSSQLSvc/sql01.acme.lab:1433
info: password is Summer2024!

dn: CN=Domain Admins,CN=Users,DC=acme,DC=lab
objectClass: top
objectClass: group
sAMAccountName: Domain Admins
objectSid:: {sid_b64(DOMAIN_SID + '-512')}
member: CN=Administrator,CN=Users,DC=acme,DC=lab

dn: CN=DC01,OU=Domain Controllers,DC=acme,DC=lab
objectClass: top
objectClass: computer
sAMAccountName: DC01$
objectSid:: {sid_b64(DOMAIN_SID + '-1000')}
dNSHostName: dc01.acme.lab
operatingSystem: Windows Server 2019 Standard
userAccountControl: 532480
"""


def nmap_xml(*hosts: str) -> str:
    """What `nmap -oX` writes of `hosts`, each up with 22/ssh and 80/http open."""
    body = "".join(f'<host><status state="up"/><address addr="{h}" addrtype="ipv4"/><hostnames/><ports>'
                   '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH"/></port>'
                   '<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports></host>'
                   for h in hosts)
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE nmaprun>\n<nmaprun scanner="nmap" '
            f'args="nmap -oX recon/sweep.xml 10.0.0.0/24" version="7.94">{body}</nmaprun>\n')


class Worker:
    """A session of `role` on coverage row `row`, whose tools `call` runs in the pod's workspace `ws`. `scope` lists
    the entries of scope.in, which the ledger holds as in a run."""

    def __init__(self, tmp_path: Path, monkeypatch, role: str = "handler", *, scope: tuple[str, ...] = (f"host {ROW}",),
                 type_: str = "lab", mode: str = "ctf", row: str = ROW):
        (tmp_path / "pod").mkdir(parents=True)
        self.pod = local_pod(monkeypatch, tmp_path / "pod")
        self.bin, self.ws, self.home = tmp_path / "pod" / "bin", Path(self.pod.workspace), tmp_path / "home"
        (self.ws / "recon").mkdir()
        self.home.mkdir()
        monkeypatch.setenv("HOME", str(self.home))                  # the pod's ~/.nxc
        st = mk(tmp_path / "eng", type_, mode)
        st.apply_many([{"kind": "scope.add", "section": "in", "entry_kind": kind, "value": value,
                        "source": "engagement.yaml"} for kind, value in (e.split(None, 1) for e in scope)])
        seed(st, row)
        wid = "w1" if role == "handler" else f"{role}-1"
        self.row = row
        if role == "handler":
            spawn(st, row, worker_id="worker:w1")
        else:
            st.runs.upsert_session(worker_id=wid, role=role, binding="b", session_id="x", status="working", scope_item=row)
        self._scope = scope
        self._start(st, wid, role)

    def _start(self, st, worker_id: str, role: str) -> None:
        self.ctx = WorkerContext(worker_id, role, self.row, st, self.pod.adopt(make_exec(st, "local-pod")), real_skills())
        self.ctx.scope = scope_check(*self._scope, rules=st)
        self._call = caller(mcp_over(self.ctx))

    def successor(self, worker_id: str) -> "Worker":
        """The row's next handler session on this pod and ledger, this one having returned. The pod work of this
        session is for the caller to hand over (`ExecService.take_over`)."""
        ret(self.st, self.row)
        spawn(self.st, self.row, worker_id=f"worker:{worker_id}")
        nxt = copy.copy(self)
        nxt._start(self.st, worker_id, "handler")
        return nxt

    def next_scout(self, worker_id: str) -> "Worker":
        """The row's next scout session on this pod and ledger, this one having ended. A run this session started is
        taken over by the next `pipeline_start`, not here."""
        self.st.runs.upsert_session(worker_id=self.ctx.worker_id, role="scout", binding="b", session_id="x",
                                    status="handback", scope_item=self.row)
        self.st.runs.upsert_session(worker_id=worker_id, role="scout", binding="b", session_id="y", status="working",
                                    scope_item=self.row)
        nxt = copy.copy(self)
        nxt._start(self.st, worker_id, "scout")
        return nxt

    @property
    def st(self):
        return self.ctx.store

    def call(self, tool: str, /, **arguments) -> str:
        if tool in ("exec", "job_start"):
            arguments.setdefault("cwd", self.pod.workspace)
        return tool_text(self._call(tool, **arguments))

    def tool(self, name: str, body: str) -> None:
        """Put a stand-in `name` on the pod's PATH that runs `body` (sh)."""
        path = self.bin / name
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o755)

    def fixture(self, name: str, text: str) -> Path:
        """A file outside the workspace, for a stand-in to print or copy."""
        path = self.home / name
        path.write_text(text)
        return path

    def journal(self) -> list[str]:
        return [e["text"] for e in self.st.log.events(kinds=("journal",))]


def bloodhound_zip(path: Path) -> Path:
    """A legacy `bloodhound-python --zip` collection: one user, with a password in its description, an SPN and no
    pre-auth, and Domain Admins with the built-in Administrator as its member."""
    def collector(kind: str, data: list[dict]) -> str:
        return json.dumps({"data": data, "meta": {"methods": 0, "type": kind, "count": len(data), "version": 5}})
    users = [{"ObjectIdentifier": f"{DOMAIN_SID}-1104", "Aces": [], "SPNTargets": [], "HasSIDHistory": [],
              "Properties": {"domain": DOMAIN.upper(), "name": f"SVC_SQL@{DOMAIN.upper()}", "samaccountname": "svc_sql",
                             "enabled": True, "hasspn": True, "dontreqpreauth": True,
                             "description": "pw: Summer2024!"}}]
    groups = [{"ObjectIdentifier": f"{DOMAIN_SID}-512", "Aces": [],
               "Properties": {"domain": DOMAIN.upper(), "name": f"DOMAIN ADMINS@{DOMAIN.upper()}",
                              "samaccountname": "Domain Admins", "admincount": True},
               "Members": [{"ObjectIdentifier": f"{DOMAIN_SID}-500", "ObjectType": "User"}]}]
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("20261029120000_users.json", collector("users", users))
        z.writestr("20261029120000_groups.json", collector("groups", groups))
    return path


def ldapsearch(w: Worker, text: str = LDIF) -> None:
    w.tool("ldapsearch", f"cat {w.fixture('ldap.ldif', text)}\n")


def nmap(w: Worker, *hosts: str) -> None:
    """A stand-in nmap that writes `nmap_xml(*hosts)` to its `-oX` file."""
    xml = w.fixture("nmap.xml", nmap_xml(*hosts))
    w.tool("nmap", f'o=; while [ $# -gt 0 ]; do [ "$1" = -oX ] && o=$2; shift; done; cp {xml} "$o"; echo done\n')


def last_line(text: str) -> str:
    return text.rstrip("\n").rsplit("\n", 1)[-1]


def counted(text: str) -> dict[str, int]:
    """The counts an ingest's receipt says, each by the first word after it, in the singular."""
    out: dict[str, int] = {}
    for n, word in re.findall(r"(?<![\w./(-])(\d+) ([A-Za-z][\w-]*)", text):
        out.setdefault(word.removesuffix("s"), int(n))
    return out


def receipt(line: str) -> tuple[str, dict[str, int]]:
    """The format and the counts (`counted`) of the line a job's own ingest leaves."""
    assert line.startswith("ingested: "), line
    return line.split()[1], counted(line)


def received(line: str, *words: str, **counts: int) -> bool:
    """Whether the receipt `line` names each of `words` and holds `counts` among its own."""
    return line.startswith("ingested") and {*words} <= {*line.split()} and counts.items() <= counted(line).items()
