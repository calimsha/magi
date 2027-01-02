"""The reference model of the conditions a ledger shows to be met (`state/waits.py`): the rules of docs/architecture/stages.md
(Dead ends) over the recorded logins, the map's hosts and the scope's entries and rules, its rights those of `rights_model`."""
import ipaddress
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from fixtures.rights_model import STRENGTH, Told, rights

ASKED = {"logs-in": 1, "runs": 2, "administers": 3}


def told_by(events: Iterable[Mapping[str, Any]]) -> list[Told]:
    """The answers of the `login.seen` records among `events`, in ledger order."""
    return [Told(e["seq"], e["basis"], name, e["realm"], host, e["place"], e["service"], e["cred"], answer, e["finding"])
            for e in events if e["kind"] == "login.seen"
            for answer, hosts in e["answers"].items() for host, names in hosts.items() for name in names or ("",)]


def _address(text: str) -> Any:
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def _covers(value: str, name: str, *, under: bool) -> bool:
    """Whether `value` takes in host `name`: a network an address inside it, a name itself and, `under`, those below it."""
    net, address = _address(value), _address(name)
    if net is not None or address is not None:
        return net is not None and address is not None and address.subnet_of(net)
    return name == value or under and name.endswith(f".{value}")


class World:
    """What the ledger holds that a condition may wait for: its login records `events`, its snapshot and the hosts of its map."""

    def __init__(self, events: Sequence[Mapping[str, Any]], st: Mapping[str, Any], hosts: Iterable[Mapping[str, Any]]) -> None:
        self.told, self.st = told_by(events), st
        self.named = {n.lower(): h for h in hosts for n in (h["host"], *h["hostnames"])}
        self.on, held = {n: h["host"] for n, h in self.named.items()}, dict[str, str]()
        for r in st.get("host_addresses") or ():            # the first that lists an address holds it
            held.setdefault(r["address"], r["host"])
        self.keys = self.on | {a: a for a in held}          # a right goes by the machine, a port and the scope by the map host
        while any(k in held for k in self.keys.values()):
            self.keys = {n: held.get(k, k) for n, k in self.keys.items()}
        self.domains = {n: d["domain"] for d in st.get("directory") or () for n in (
            d["domain"], d["domain"].partition(".")[0], (d.get("netbios") or d["domain"]).lower())}
        denied, sources = {a["cred"] for a in st["accounts"] if a.get("status") == "denied"}, {}
        for e in events:
            if e["kind"] == "cred.set" and e.get("derived_from"):
                sources[e["cred"]] = e["derived_from"]
        self.barred = denied
        for _ in sources:
            self.barred = self.barred | {c for c, source in sources.items() if source in self.barred}
        self.rejected = {f["id"] for f in st["findings"] if f.get("review") == "reject"}

    def met(self, w: Mapping[str, Any]) -> bool:
        """Whether what entry `w` waits for is there."""
        return {"right": self._right, "port": self._port, "scope": self._scope}.get(w["kind"], lambda _w: False)(w)

    def _right(self, w: Mapping[str, Any]) -> bool:
        realm, domains = w.get("realm") or "", self.domains
        domain, on = domains.get(realm, realm), w.get("host") or realm
        if not w.get("host"):           # the domain asked about goes by its first label though no directory is recorded yet
            domains = {domain.partition(".")[0]: domain, domain: domain} | domains
        for (name, of, host, place, service), (strength, *_) in rights(
                self.told, hosts=self.keys, domains=domains, barred=self.barred, rejected=self.rejected).items():
            here = host == self.keys.get(on, on) or not w.get("host") and of == domain != host
            its = not realm or of == domain or of == host and self.keys.get(realm, realm) == host
            if (here and its and strength >= ASKED[w["right"]] and w.get("at") in (None, place)
                    and w.get("service") in (None, service) and (w.get("account") or name).lower() == name):
                return True
        return False

    def _port(self, w: Mapping[str, Any]) -> bool:
        ports = self.named.get(w["host"], {}).get("ports") or ()
        return any((p["port"], p["proto"], p["state"]) == (w["port"], w["proto"], "open") for p in ports)

    def _scope(self, w: Mapping[str, Any]) -> bool:
        h = self.named.get(w["host"], {"host": w["host"], "hostnames": ()})
        names = {w["host"], h["host"], *h["hostnames"]}

        def any_of(section: str, action: str) -> bool:
            held = [(x["value"].partition("://")[2].partition("/")[0] if x["kind"] == "url" else x["value"], x["kind"] == "domain")
                    for x in self.st.get("scope") or () if x["section"] == section]
            held += [(r["host"], False) for r in self.st.get("scope_rules") or () if r["action"] == action]
            return any(_covers(value, n, under=under) for value, under in held for n in names)
        return any_of("in", "allow") and not any_of("out", "deny")

    def bears_out(self, w: Mapping[str, Any], e: Mapping[str, Any]) -> bool:
        """Whether what meeting `e` names shows entry `w`: the host is the entry's, and of a right the record at `login` said it. What
        a database relates has no time, so where that decides, no record is named."""
        host, on = e["host"], self.keys if e["wait"] == "right" else self.on
        if w.get("host") and on.get(host, host) != on.get(w["host"], w["host"]):
            return False
        return e["wait"] != "right" or any(
            (t.seq == e["login"] or e["login"] is None and t.basis == "database")
            and t.host == host and STRENGTH.get(t.answer, 0) >= ASKED[w["right"]] for t in self.told)
