"""The Internet registries `magi scope expand` asks, answered from a table: RIPEstat's announced prefixes, and RDAP's
registrations behind the redirect of rdap.arin.net or rdap.org."""
import json
from dataclasses import dataclass, field
from typing import Any

import httpx

from magi.pods.pins import upstream as UP

Org = tuple[str, str]          # (handle, name) of the organisation an object is registered to


@dataclass
class Registries:
    """A prefix that `holders` lacks is unknown to RDAP. For a registry that answers out of shape, a day that is no
    string is the prefix's `timelines` entry as given, and an organisation that is a dict the RDAP object as given."""
    announced: dict[str, dict[str, Any]]
    orgs: dict[str, Org | dict]
    holders: dict[str, Org | dict]
    asked: list[str] = field(default_factory=list)
    at: dict[str, str] = field(default_factory=dict)

    def install(self, monkeypatch) -> "Registries":
        """Every request of `upstream.fetch` is answered from this table."""
        monkeypatch.setattr(UP, "TRANSPORT", httpx.MockTransport(self))
        return self

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        self.asked.append(str(url))
        if url.host == "stat.ripe.net":
            asn = "AS" + url.params["resource"].removeprefix("AS")
            prefixes = [{"prefix": p, "timelines": [{"starttime": f"{day}T00:00:00", "endtime": "2026-12-01T00:00:00"}]
                         if isinstance(day, str) else day} for p, day in self.announced.get(asn, {}).items()]
            return _json({"status": "ok", "data": {"resource": asn[2:], "prefixes": prefixes}})
        path = url.path.removeprefix("/registry")
        kind, _, name = path.strip("/").partition("/")
        if url.host == "rdap.org" or (url.host == "rdap.arin.net" and url.path.startswith("/registry/")):   # the bootstraps
            host = self.at.get(f"AS{name}" if kind == "autnum" else name, "rdap.db.ripe.net")
            return httpx.Response(302, headers={"location": f"https://{host}{path}"})
        org = self.orgs.get(f"AS{name}") if kind == "autnum" else self.holders.get(name)
        return _json(org if isinstance(org, dict) else _registered(org)) if org else httpx.Response(404)


def _json(doc: dict) -> httpx.Response:
    return httpx.Response(200, stream=httpx.ByteStream(json.dumps(doc).encode()))


def _registered(org: Org) -> dict:
    """An RDAP object registered to `org`, with the technical contact a registry lists beside it."""
    card = ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", org[1]]]]
    return {"name": "NET-1", "entities": [{"handle": "NOC1-RIPE", "roles": ["technical"]},
                                          {"handle": org[0], "roles": ["registrant"], "vcardArray": card}]}


ACME: Org = ("ORG-ACME1-RIPE", "Acme Networks")
HOSTER: Org = ("ORG-HOST1-RIPE", "Shared Hosting BV")


def acme() -> Registries:
    """AS64496, registered to Acme, announces two prefixes of its own and one a hoster holds; AS64511 is the hoster's
    and announces one."""
    return Registries(
        announced={"AS64496": {"192.0.2.0/24": "2024-01-10", "198.51.100.0/24": "2025-06-01",
                               "2001:db8:1::/48": "2024-01-10"},
                   "AS64511": {"203.0.113.0/24": "2023-03-03"}},
        orgs={"AS64496": ACME, "AS64511": HOSTER},
        holders={"192.0.2.0/24": ACME, "2001:db8:1::/48": ACME, "198.51.100.0/24": HOSTER, "203.0.113.0/24": HOSTER})
