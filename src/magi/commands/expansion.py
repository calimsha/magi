"""What `scope expand` reads of an autonomous system, and the table it shows the operator.

RIPEstat lists the prefixes a system announces. RDAP says which organisation the system and each prefix are registered
to; it is asked at ARIN, which redirects to the registry that holds the object. These answers decide nothing: what joins
the scope is what the operator confirms.

A handle names an organisation within one registry (RFC 9083). Two registrations are the same organisation's only when
one registry's server answered with both and their handles are equal. An RDAP object of a wrong shape names no
registrant."""
from __future__ import annotations

import json
import re
import time
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urlsplit

from magi.addresses import host_of, network, special_network
from magi.pods.pins.upstream import FetchError, fetch_from
from magi.state.text import cut

ANNOUNCED_URL = "https://stat.ripe.net/data/announced-prefixes/data.json?resource={asn}"
RDAP_URL = "https://rdap.arin.net/registry"
RIPESTAT_HOSTS = frozenset({"stat.ripe.net"})
REGISTRY_HOSTS = frozenset({"rdap.arin.net", "rdap.db.ripe.net", "rdap.apnic.net", "rdap.lacnic.net",
                            "rdap.afrinic.net"})        # each one's handles are its own
RDAP_HOSTS = REGISTRY_HOSTS | {"rdap.org"}
ANNOUNCED_MAX = 8 * 2**20             # bytes of RIPEstat's listing, as read
RDAP_MAX = 2**20                      # bytes of one RDAP object, as read
HOLDERS_MAX = 64                      # prefixes one survey asks the holder of
SURVEY_SECONDS = 120.0                # after which a survey asks for no further holder
WIDEST = {4: 8, 6: 16}                # the shortest prefix length read as an announced prefix, per address family
TEXT_MAX = 80                         # characters of a registry's text, or of a registrant, a table or a note carries
UNVERIFIED = " (registrant not read)"  # ends a holder that is the network object's own name: no registrant was read
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


@dataclass(frozen=True)
class Registrant:
    """The organisation a registry object is registered to."""
    handle: str         # whole, as the registry writes it; "" when it has none
    name: str           # as a table shows it, never what is compared
    registry: str = ""  # the server of REGISTRY_HOSTS that answered; "" when none of them did

    def same(self, other: Registrant | None) -> bool:
        """Whether `other` is this organisation: the same handle, in answers of the same registry."""
        return (other is not None and bool(self.handle) and self.registry in REGISTRY_HOSTS
                and (self.handle, self.registry) == (other.handle, other.registry))

    def __str__(self) -> str:
        """What a table and a note show of it, clipped, so never what is compared."""
        return _text(f"{self.name} ({self.handle})" if self.name and self.handle else self.name or self.handle)


@dataclass(frozen=True)
class Prefix:
    """A prefix of a survey."""
    net: str
    state: Literal["new", "recorded", "withdrawn"]      # by an earlier expansion; withdrawn: recorded and not announced
    holder: str = ""        # who it is registered to, from the registry or the recorded entry's note; "" when not read
    same: bool = False      # this survey read the holder, and it is the system's own organisation
    first: str = ""         # the day RIPEstat first saw it announced; "" when it names none
    asked: bool = True      # False: a new prefix whose holder the survey's bounds left unasked


@dataclass(frozen=True)
class Survey:
    """What the registries say of `asn` beside what its expansions recorded."""
    asn: str
    org: Registrant | None      # None: the registry names none, or could not be asked
    prefixes: list[Prefix]      # in address order
    left_out: int = 0           # entries of RIPEstat's answer that are no announced prefix

    def of(self, state: str) -> list[Prefix]:
        return [p for p in self.prefixes if p.state == state]


def _text(value: Any) -> str:
    """A registry's text as one line of at most TEXT_MAX printable characters."""
    if not isinstance(value, str):
        return ""
    return cut("".join(c if c.isprintable() else " " for c in value), TEXT_MAX)


def _json(url: str, hosts: Collection[str], limit: int) -> tuple[str, dict]:
    """(the host that answered, the JSON object) of `url`."""
    try:
        answered, body = fetch_from(url, hosts, limit)
        doc = json.loads(body)
    except ValueError:
        raise FetchError(f"{url}: the answer is no JSON") from None
    if not isinstance(doc, dict):
        raise FetchError(f"{url}: the answer is no JSON object")
    return host_of(urlsplit(answered).netloc) or "", doc


def _rdap(path: str) -> tuple[str, dict]:
    """(the registry that answered, "" for a host outside REGISTRY_HOSTS; the RDAP object) at `path`."""
    host, doc = _json(f"{RDAP_URL}/{path}", RDAP_HOSTS, RDAP_MAX)
    return (host if host in REGISTRY_HOSTS else ""), doc


def _registrant(doc: dict, registry: str = "") -> Registrant | None:
    """The registrant of RDAP object `doc`. None when it names none, or two with different handles, or when it is
    malformed: the holder then counts as not verified."""
    entities = doc.get("entities", [])
    if not isinstance(entities, list):
        return None
    found: list[Registrant] = []
    for entity in entities:
        roles = entity.get("roles", []) if isinstance(entity, dict) else None
        if not isinstance(roles, list) or not all(isinstance(r, str) for r in roles):
            return None
        if "registrant" not in roles:
            continue
        handle = entity.get("handle", "")
        if not isinstance(handle, str):
            return None
        card = entity.get("vcardArray")
        props = card[1] if isinstance(card, list) and len(card) == 2 and isinstance(card[1], list) else []
        name = next((_text(p[3]) for p in props if isinstance(p, list) and len(p) == 4 and p[0] == "fn"), "")
        found.append(Registrant(handle.strip(), name, registry))
    return found[0] if len({r.handle for r in found}) == 1 else None


def _announced(asn: str) -> tuple[dict[str, str], int]:
    """({network: the day it was first seen announced, "" when unknown}, the number of entries left out) of `asn`. Left
    out are what is no network, what is wider than WIDEST and special addresses."""
    url = ANNOUNCED_URL.format(asn=asn)
    data = _json(url, RIPESTAT_HOSTS, ANNOUNCED_MAX)[1].get("data")
    items = data.get("prefixes") if isinstance(data, dict) else None
    if not isinstance(data, dict) or not isinstance(items, list) \
            or str(data.get("resource")).upper().removeprefix("AS") != asn.removeprefix("AS"):
        raise FetchError(f"{url}: the answer lists no announced prefixes of {asn}")
    out: dict[str, str] = {}
    left_out = 0
    for item in items:
        raw = item.get("prefix") if isinstance(item, dict) else None
        net = network(raw) if isinstance(raw, str) else None
        if net is None or net.prefixlen < WIDEST[net.version] or special_network(str(net)):
            left_out += 1
            continue
        timelines = item.get("timelines")
        seen = [t["starttime"][:10] for t in (timelines if isinstance(timelines, list) else [])
                if isinstance(t, dict) and isinstance(t.get("starttime"), str) and _DATE.match(t["starttime"])]
        out[str(net)] = min([*seen, *filter(None, [out.get(str(net))])], default="")
    return out, left_out


def _org(asn: str) -> Registrant | None:
    """The organisation `asn` is registered to. None when the registry names none or does not answer."""
    try:
        registry, doc = _rdap(f"autnum/{asn.removeprefix('AS')}")
    except FetchError:
        return None
    org = _registrant(doc, registry)
    return org if org is not None and org.handle else None


def _holder(net: str, org: Registrant | None) -> tuple[str, bool]:
    """(who prefix `net` is registered to, whether that is `org`). Without a registrant, the network object's own name
    marked UNVERIFIED, which is never `org`. ("", False) when nothing is known."""
    try:
        registry, doc = _rdap(f"ip/{net}")
    except FetchError:
        return "", False
    holder = _registrant(doc, registry)
    if holder is None:
        name = _text(doc.get("name"))
        return (name[:TEXT_MAX - len(UNVERIFIED)] + UNVERIFIED if name else ""), False
    return str(holder), holder.same(org)


def _order(net: str) -> tuple[int, int, int]:
    n = network(net)
    assert n is not None
    return n.version, int(n.network_address), n.prefixlen


def survey(asn: str, recorded: Mapping[str, str], named: Collection[str] = ()) -> Survey:
    """The registries' answer about `asn` beside `recorded`, {network: the holder its entry's note names}. Only the new
    prefixes' holders are asked for, those of `named` first. FetchError when RIPEstat gives no listing."""
    announced, left_out = _announced(asn)
    org = _org(asn)
    new = sorted((n for n in announced if n not in recorded), key=_order)
    asked = sorted(new, key=lambda n: n not in named)[:HOLDERS_MAX]
    deadline = time.monotonic() + SURVEY_SECONDS
    holders = {n: _holder(n, org) for n in asked if time.monotonic() < deadline}
    prefixes = [Prefix(n, "new", *holders.get(n, ("", False)), first=announced[n], asked=n in holders) for n in new]
    prefixes += [Prefix(n, "recorded" if n in announced else "withdrawn", holder, first=announced.get(n, ""))
                 for n, holder in recorded.items()]
    return Survey(asn, org, sorted(prefixes, key=lambda p: _order(p.net)), left_out)


def report(sv: Survey, section: str, outcomes: Mapping[str, str]) -> str:
    """What `scope expand` answers the operator. `outcomes`: what this run recorded, {network: `added` or why not}."""
    asn, new, withdrawn = sv.asn, sv.of("new"), sv.of("withdrawn")
    added = [n for n, o in outcomes.items() if o == "added"]
    kept = [f"{n} ({o})" for n, o in outcomes.items() if o != "added"]
    lines = [f"{asn} in scope.{section}: recorded {', '.join(added) or 'nothing'}"
             + (f"; left as they are: {', '.join(kept)}" if kept else ""),
             f"registered to {sv.org or 'no organisation the registry names'}; {len(new)} new, {len(withdrawn)} "
             f"withdrawn, {len(sv.of('recorded'))} recorded and still announced"
             + (f"; {sv.left_out} entr{'y' if sv.left_out == 1 else 'ies'} of the listing left out as no announced "
                "prefix" if sv.left_out else "")]
    rows = [(p.net, p.holder or ("not read" if p.asked else "not asked"), p.first or "-",
             "recorded now" if p.net in added else "withdrawn" if p.state == "withdrawn"
             else "new, same organisation" if p.same else "new") for p in new + withdrawn]
    if rows:
        rows.insert(0, ("prefix", "holder", "first announced", "state"))
        widths = [max(len(r[k]) for r in rows) for k in range(3)]
        lines += ["  " + "  ".join([*(cell.ljust(w) for cell, w in zip(r, widths, strict=False)), r[3]]) for r in rows]
    if unasked := sum(not p.asked for p in new):
        lines.append(f"holder not verified for {unasked} of the {len(new)} new: one run asks the holder of "
                     f"{HOLDERS_MAX} prefixes at most, within {SURVEY_SECONDS:.0f} s, those --prefix names first; --all "
                     "records none of the others")
    if left := [p for p in new if p.net not in added]:
        same = sum(p.same for p in left)
        lines.append(f"to record a prefix: magi scope expand {asn} --prefix <prefix> --yes"
                     + (f"; --all --yes records the {same} registered to {sv.org}" if same else ""))
    if withdrawn:
        lines.append(f"a withdrawn prefix stays in scope.{section} until removed: /scope remove {section} cidr:<prefix>"
                     + (" --yes" if section == "in" else ""))
    return "\n".join(lines)
