"""Skill triggers: the ledger facts for which the harness gives a coverage row skill material by itself, in a steer
that `coordinator/skill_triggers.py` records. A start for which no record named a skill opens on the pages of the
services too (`pages`, `coordinator/stages.py`).

A live row's language or stack calls for the injection references of that language, and its services, products and open
ports for the reference that covers them. A row that is a domain controller calls for the AD methodology; a member of
the domain does not. A repository row gets nothing for its languages: its stage already has their references.

A name that ordinary hosts carry too is in no table: `jetdirect` is any port 9100, `ipp` is CUPS, and `zabbix` alone is
often only its agent. The trigger of a service is its reference, so one seen on two ports, or by a port and a fact, is
one attachment. The coordinator leaves out what a steer in the ledger attached already."""
from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from functools import lru_cache
from typing import NamedTuple

from . import directory as D
from . import facts as FT
from . import lifecycle as LC
from . import placement as PL
from . import replies as RP
from . import rows as RW
from . import scanned as SC
from . import tracks as TR

AD = "ad-methodology"

HARNESS = "harness"                  # the actor a skill-trigger steer is recorded as
# per language reference of `code-audit-languages`, the injection references there are for it
INJECTION_REFS: dict[str, tuple[str, ...]] = {
    "lang-dotnet": ("web-injection-deserialization/dotnet", "web-injection-ssti/dotnet"),
    "lang-java-jvm": ("web-injection-deserialization/java", "web-injection-ssti/java"),
    "lang-php": ("web-injection-deserialization/php", "web-injection-ssti/php"),
    "lang-python": ("web-injection-deserialization/python", "web-injection-ssti/python"),
    "lang-go": ("web-injection-ssti/go",),
    "lang-node-ts": ("web-injection-ssti/nodejs",),
    "lang-ruby": ("web-injection-ssti/ruby",),
}
# the `what` of a map fact that names a service or a product
SERVICE_FACT_WHATS: frozenset[str] = frozenset({"service", "product"})
# per reference, the service and product names (lower case) that call for it
SERVICE_REFS: dict[str, tuple[str, ...]] = {
    "internal-methodology/databases-mssql": ("ms-sql", "mssql", "microsoft sql server"),
    "internal-methodology/databases-mysql-postgres": ("mysql", "mysqlx", "mariadb", "postgresql", "postgres"),
    "internal-methodology/databases-oracle": ("oracle-tns", "oracle tns", "oracle database"),
    "internal-methodology/databases-redis-mongo-elastic": ("redis", "mongodb", "mongod", "elasticsearch"),
    "internal-methodology/middleware": ("java-rmi", "rmiregistry", "jdwp", "ajp13", "weblogic", "jboss", "wildfly",
                                        "websphere", "glassfish"),
    "internal-methodology/file-services": ("nfs", "mountd", "rsync"),
    "internal-methodology/misc-services": ("snmp", "ipmi", "asf-rmcp"),
    "internal-methodology/hypervisors": ("vcenter", "vsphere", "esxi", "proxmox"),
    "internal-methodology/infra-high-value": ("veeam backup", "zabbix server", "zabbix-trapper", "prtg"),
    "external-methodology/product-front-doors": (
        "e-business suite", "servicenow", "apereo cas", "keycloak", "odoo", "crushftp", "cleo", "moveit", "simplehelp",
        "fortimail", "cisco secure email"),
    "network-infrastructure-methodology/aaa-management-plane": ("radius", "freeradius", "tacacs"),
    "network-infrastructure-methodology/device-discovery": ("cisco ise", "identity services engine", "smart-install",
                                                            "smart install"),
    "enterprise-applications-methodology/sap-netweaver": (
        "netweaver", "saprouter", "sap-gui", "sap web application server", "sap j2ee engine", "sap message server",
        "sap host agent"),
    "enterprise-applications-methodology/voip-sip-pbx": ("asterisk", "freepbx", "freeswitch"),
    "enterprise-applications-methodology/mainframe-zos": ("tn3270", "os/390", "z/os"),
    "enterprise-applications-methodology/ibm-i": ("tn5250", "as/400"),
    "ot-ics-methodology/safety-and-scoping": ("modbus", "mbap", "s7comm", "iso-tsap", "bacnet", "dnp3", "opc ua", "opcua",
                                              "ethernetip"),
    "cicd-methodology/jenkins": ("jenkins",),
    "cicd-methodology/circleci-teamcity-travisci": ("teamcity",),
    "cicd-methodology/concourse-buildkite-drone-airflow": ("airflow", "concourse ci"),
    "cicd-methodology/gitops-iac": ("argocd", "argo cd", "ansible tower", "ansible awx"),
    "cicd-methodology/scm-self-hosted-protection": ("gitea", "gogs", "gitblit"),
    "cicd-methodology/scm-dependency-registries": ("artifactory", "sonatype nexus"),
    "kubernetes-methodology/exposure-in-pod": ("kubelet", "etcd", "kube-apiserver", "kubernetes api"),
    "llm-testing-mcp/architecture-enum": ("mcp server", "model context protocol", "fastmcp"),
    "llm-testing-recon/mlops-notebooks": ("jupyter", "jupyterlab", "jupyterhub", "kubeflow"),
    "llm-testing-rag/vector-attacks": ("chromadb", "qdrant", "weaviate", "milvus"),
    "llm-testing-recon/agent-platforms": ("langflow", "dify", "flowise", "n8n", "open webui", "litellm"),
    "llm-testing-model-attacks/serving-gateways": ("ollama", "vllm", "llama.cpp", "sglang", "triton inference server"),
}


@lru_cache(maxsize=1024)
def _word_of(names: tuple[str, ...]) -> re.Pattern[str]:
    """Finds one of `names` standing as a word of a lower-case text: `ms-sql` in `ms-sql-s`, `mysql` in `mysql 8.0`."""
    return re.compile("|".join(rf"(?<![a-z0-9]){re.escape(n.lower())}(?![a-z0-9])" for n in names))


_SERVICE_NAME = {ref: _word_of(names) for ref, names in SERVICE_REFS.items()}
_WORD = re.compile(r"[^a-z0-9+#.]+")
# per reference, the TCP ports a host has open together when it runs a service that no scan names
PORT_REFS: dict[str, frozenset[int]] = {"sccm-methodology/mdt": frozenset({9800, 9801}),
                                        "internal-methodology/printers": frozenset({515, 9100})}


@dataclass(frozen=True)
class Attachment:
    """Material that a row calls for, as the steer that brings it holds it."""
    scope_item: str
    trigger: str             # what called for it: with the row and the material, the key an attachment is made once by
    skill: str
    refs: tuple[str, ...]
    text: str                # the steer's line: why


_LINUX_MARKERS = ("linux", "debian", "ubuntu", "centos", "red hat", "rhel", "fedora", "suse", "alpine", "arch",
                  "kali", "gentoo", "freebsd", "openbsd", "netbsd")   # an OS fact names its distro as often as "linux"
# a Windows build with or without the name before it: `19045.2965`, `10.0.19045`. Its number has four digits or five,
# where the patch level of a kernel has three at most.
WINDOWS_BUILD = re.compile(r"(?:(?i:.*\bwindows\b.*\s))?(?:\d+\.\d+\.)?(?P<key>(?P<build>\d{4,5})(?P<revision>\.\d+)?)")


def os_family(os_value: str | None) -> str | None:
    """The family (`windows`, `linux`) of a host's OS, told by its words or as a Windows build."""
    v = (os_value or "").strip().lower()
    if "windows" in v or WINDOWS_BUILD.fullmatch(v):
        return "windows"
    if any(m in v for m in _LINUX_MARKERS):
        return "linux"
    return None


def host_os(hosts: list[dict]) -> str | None:
    """The OS of the first of `hosts` that has one: its newest `os` fact, else its `os` field, else its `os-build`."""
    for h in hosts:
        facts = {FT.key(f.get("what") or ""): f["value"] for f in h.get("facts") or () if f.get("value")}
        if found := facts.get("os") or h.get("os") or facts.get("os-build"):
            return str(found)
    return None


_KERBEROS, _LDAP = 88, frozenset({389, 636, 3268, 3269})


def _serves_directory(host: Mapping) -> bool:
    """Whether `host` answers as a domain controller: Kerberos and LDAP are open, or a scan read how its LDAP signs or
    binds."""
    ports = {p["port"] for p in host.get("ports") or () if p.get("state") == "open"}
    return (_KERBEROS in ports and not ports.isdisjoint(_LDAP)) or any(
        FT.key(f.get("what") or "").startswith("ldap-") for f in host.get("facts") or ())


def controlled(st: Mapping, names: Collection[str], hosts: Collection[Mapping]) -> list[str]:
    """The domains that the row that goes by `names` is a controller of. `hosts` are its hosts as the scans alone
    recorded them (`scanned.hosts`)."""
    return D.domains_of(st, names, hosts) if any(map(_serves_directory, hosts)) else []


def controllers(st: Mapping, mp: Mapping, rows: RW.Names) -> dict[str, list[str]]:
    """Each row of `rows` that is a controller, with the domains it is one of (`controlled`)."""
    out: dict[str, list[str]] = {}
    for si in {si for h in SC.showing(mp, _KERBEROS, "ldap-")
               for si in rows.owners_of(h) or rows.owners_of(PL.holder(st, h) or "")}:
        hosts = RW.machine(st, mp, si)
        if domains := controlled(st, RW.names_with(si, hosts), SC.hosts(mp, hosts)):
            out[si] = domains
    return out


def _lang_ref(value: str) -> str | None:
    """The language reference that a stack fact names, by its whole value, else by its first word that is a language."""
    v = value.strip().lower()
    if not v:
        return None
    for name in (v, *_WORD.split(v)):
        if name and name in TR.LANGUAGE_REFS:
            return TR.LANGUAGE_REFS[name]
    return None


def row_facts(hosts: list[dict], comps: list[dict]) -> list[tuple[str, str, str]]:
    """(what, value, where) of each fact on a row's hosts and components, one said twice given once."""
    out: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    for what, value, where in ([(FT.key(f.get("what") or ""), f.get("value") or "", h["host"])
                                 for h in hosts for f in h.get("facts") or ()]
                               + [(FT.key(f.get("what") or ""), f.get("value") or "", c["path"])
                                  for c in comps for f in c.get("facts") or ()]):
        if not value or (what, value) in seen:
            continue
        seen.add((what, value))
        out.append((what, value, where))
    return out


class Mention(NamedTuple):
    """One thing the map calls a service of a row."""
    text: str            # lower case: what a name is looked for in
    port: str | None     # `PORT/proto`, None for a product fact
    said: str            # what a steer quotes of it: a web reply's URL, since its title is the target's own words
    where: str           # the host or the component that holds it


def mentions(si: str, hosts: list[dict], facts: list[tuple[str, str, str]]) -> list[Mention]:
    """What the map calls the services of row `si`, whose hosts are `hosts`: its open ports by service and product and by
    the web replies recorded at them, then the product facts of `facts` (`row_facts`)."""
    out: list[Mention] = []
    for h in hosts:
        replies: dict[str, list[tuple[str, str]]] = {}
        for f in h.get("facts") or ():
            if reply := RP.web_names(url := f.get("what") or "", f.get("value") or ""):
                replies.setdefault(f"{reply[0]}/tcp", []).extend((n, url) for n in reply[1])
        for p in h.get("ports") or ():
            if (p.get("state") or "open") != "open":
                continue
            port = RW.port_key(si, h, p)
            if named := " ".join(x for x in (p.get("service"), p.get("product")) if x):
                out.append(Mention(named.lower(), port, f"{RW.port_name(p)} {named}", h["host"]))
            out += [Mention(n.lower(), port, url, h["host"]) for n, url in replies.get(RW.port_name(p), ())]
    return out + [Mention(value.lower(), None, f"{what}={value}", where) for what, value, where in facts
                  if what in FT.PRODUCT]


def called(names: Collection[str], said: Iterable[Mention], port: str | None = None) -> bool:
    """Whether one of `names` stands as a word in `said`, of open port `port` alone when given."""
    word = _word_of(tuple(names))
    return any(word.search(m.text) for m in said if port is None or m.port == port)


def service_refs(said: Iterable[Mention]) -> dict[str, str]:
    """Each reference that a service of a row calls for, with the first mention that names it, for the steer's line."""
    out: dict[str, str] = {}
    for m in said:
        for ref, word in _SERVICE_NAME.items():
            if ref not in out and word.search(m.text):
                out[ref] = f"{m.said} on {m.where}"
    return out


def port_refs(si: str, hosts: list[dict], at: Collection[str] | None = None) -> dict[str, str]:
    """Each reference that the open ports of a host of row `si` call for, one of `at` among them when given, with those
    ports, for the steer's line."""
    out: dict[str, str] = {}
    for h in hosts:
        tcp = {int(p["port"]): RW.port_key(si, h, p) for p in h.get("ports") or ()
               if p.get("proto") == "tcp" and (p.get("state") or "open") == "open"}
        for ref, ports in PORT_REFS.items():
            if ref not in out and ports <= tcp.keys() and (at is None or any(tcp[p] in at for p in ports)):
                out[ref] = f"{' and '.join(f'{p}/tcp' for p in sorted(ports))} open on {h['host']}"
    return out


def pages(si: str, hosts: list[dict], facts: list[tuple[str, str, str]], at: Collection[str] | None = None) -> dict[str, str]:
    """Each page the tables name for what runs on the `hosts` of row `si`, or at the ports `at` (`rows.port_key`) of them,
    in the map's order, with what calls for it. `facts` are the row's (`row_facts`)."""
    return service_refs(m for m in mentions(si, hosts, facts) if at is None or m.port in at) | port_refs(si, hosts, at)


def attachments(st: dict, mp: Mapping, rows: Collection[str] | None = None) -> list[Attachment]:
    """Every attachment the snapshot calls for, of `rows` alone when given. A closed or a held row gets none until it
    takes work again."""
    asked = None if rows is None else frozenset(rows)
    sis = [r["scope_item"] for r in st.get("coverage") or ()
           if LC.takes_work(st, r) and (asked is None or r["scope_item"] in asked)]
    hosts_by_row = RW.machines(st, mp, sis)
    scanned = {h["host"]: h for h in SC.hosts(mp, {h["host"]: h for hs in hosts_by_row.values() for h in hs}.values())}
    comps = RW.components(mp) if sis else []
    out: list[Attachment] = []
    for si in sis:
        hosts, row_comps = hosts_by_row[si], RW.components_among(st, comps, si)
        facts = row_facts(hosts, row_comps)
        where = hosts[0]["host"] if hosts else TR.host_of(si)
        for what, value, fact_where in facts:
            trigger = f"{what}={value}"
            if what in FT.STACK and TR.row_kind(st, si) == TR.LIVE:
                refs = INJECTION_REFS.get(_lang_ref(value) or "", ())
                if refs:
                    out.append(Attachment(si, trigger, refs[0].split("/")[0], refs,
                                          f"{trigger} on {fact_where}: the injection references for it are attached"))
        if TR.row_kind(st, si) == TR.LIVE:               # a component's language, when no fact named it
            for lang in RW.languages_in(row_comps):
                refs = INJECTION_REFS.get(TR.LANGUAGE_REFS.get(lang, ""), ())
                if refs:
                    out.append(Attachment(si, f"language={lang}", refs[0].split("/")[0], refs,
                                          f"language={lang} of {where}: the injection references for it are attached"))
            for ref, seen in pages(si, hosts, facts).items():
                skill, name = ref.split("/")
                out.append(Attachment(si, f"service={name}", skill, (ref,),
                                      f"{seen}: the {name} reference is attached"))
        out += [Attachment(si, f"domain={dom}", AD, (),
                           f"{where} is a domain controller of {dom}: the AD methodology is attached")
                for dom in controlled(st, RW.names_with(si, hosts), [scanned[h["host"]] for h in hosts])]
    return out
