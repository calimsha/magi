"""How an address, a network and a host name are read, and which hosts a scope entry covers.

Every layer reads them here, so that one host is the same host however it was spelled: a name in lower case without its
trailing dot, an address without its %zone, and an IPv6 address that carries an IPv4 one as that IPv4 address. What a
scope entry covers is decided by `entry_term` alone, and a caller adds the rules of its own layer, such as exclusions.
`docs/architecture/scope.md` tells what each kind of entry covers.

`literal`, `reached` and `networks` read the further spellings a tool takes as an argument, such as `0x7f.1` and
`10.0.0.1-50`. A scope entry and an address in the ledger are read by `address` and `network`, which refuse those."""
from __future__ import annotations

import functools
import ipaddress
import itertools
import math
import re
import socket
from collections.abc import Iterable, Sequence
from typing import NamedTuple


def special(addr: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Whether `addr` names the pod itself, its link, a group of hosts or no host, and so never a host of its own.
    ValueError when it is no address."""
    a = ipaddress.ip_address(addr) if isinstance(addr, str) else addr
    return a.is_loopback or a.is_link_local or a.is_unspecified or a.is_multicast or a.is_reserved


PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in
                     ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"))


def private(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    """Whether every address of `net` is private, CGNAT or ULA (`PRIVATE_NETS`)."""
    return any(net.subnet_of(n) for n in PRIVATE_NETS if n.version == net.version)  # type: ignore[arg-type]


_DOCUMENTATION = tuple(ipaddress.ip_network(n) for n in
                       ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32", "3fff::/20"))


def documentation(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    """Whether every address of `net` is one examples are written with (RFC 5737, 3849, 9637): nobody's, routed nowhere."""
    return any(net.subnet_of(n) for n in _DOCUMENTATION if n.version == net.version)  # type: ignore[arg-type]


def unicast(addr: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Whether `addr` can be a host's own address: it is one, and not a `special` one."""
    if isinstance(addr, str):
        a = address(addr)
    else:
        a = _carried(addr)
    return a is not None and not special(a)


def in_domain(name: str, domain: str) -> bool:
    """Whether `name` is `domain` or a name under it. Both are compared as given: pass them through `hostname` first."""
    return name == domain or name.endswith("." + domain)


# the labels a country's registry sells names under (`co.uk`): a domain registered there has three labels
_SOLD_UNDER = frozenset({"ac", "asn", "asso", "co", "com", "edu", "go", "gob", "gouv", "gov", "govt", "gub", "gv", "ind",
                         "ltd", "mil", "ne", "net", "nhs", "nom", "or", "org", "plc", "sch"})


def registered(name: str) -> str:
    """The domain that `name`, a hostname or a pattern of one, was registered under."""
    labels = name.split(".")
    return ".".join(labels[-3 if len(labels[-1]) == 2 and labels[-2:-1] and labels[-2] in _SOLD_UNDER else -2:])


def hostname(raw: str) -> str:
    """`raw` as host names compare: lower case, without blanks around it or the trailing dot of an absolute name."""
    return raw.strip().lower().rstrip(".")


# The IPv6 prefixes whose last 32 bits are the IPv4 address a packet reaches: IPv4-mapped, and NAT64's well-known one.
_CARRIED = (ipaddress.IPv6Network("::ffff:0:0/96"), ipaddress.IPv6Network("64:ff9b::/96"))


def _carried(a: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """`a`, or the IPv4 address it carries."""
    return ipaddress.IPv4Address(int(a) & 0xFFFFFFFF) if a.version == 6 and any(a in n for n in _CARRIED) else a


def address(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """`raw` as addresses compare, None when it is none: `::ffff:10.0.0.1` is `10.0.0.1` and a %zone is dropped."""
    try:
        return _carried(ipaddress.ip_address(raw.strip().split("%", 1)[0]))
    except ValueError:
        return None


def address_key(raw: str) -> str | None:
    """The text an address is recorded and looked up by, None when `raw` is no address. Stricter than `address`: blanks
    around it and a %zone on an IPv4 address make it none."""
    try:
        ipaddress.ip_address(raw)
    except ValueError:
        return None
    return str(address(raw))


_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")
_AUTHORITY_END = re.compile(r"[/?#]")
_UNREADABLE = re.compile(r"[\s\\\x00-\x1f\x7f]")


def host_text(text: str) -> str | None:
    """The host that a URL, `user@host`, `host:port`, a track key `host#slug` or a bare host names, None for no host. It
    is as written: its case, its trailing dot and the brackets of an IPv6 address stay."""
    s = text.strip()
    if (m := _SCHEME.match(s)) is not None:
        s = s[m.end():]
    authority = _AUTHORITY_END.split(s, maxsplit=1)[0].rpartition("@")[2].strip()
    if _UNREADABLE.search(authority):
        return None
    if authority.startswith("["):
        host, closed, rest = authority[1:].partition("]")
        return f"[{host}]" if closed and rest[:1] in ("", ":") and ":" in host and address(host) is not None else None
    if authority.count(":") > 1:
        return authority if address(authority) is not None else None
    # what follows the colon is not judged, so `http:/h` gives `http`: of a URL already split, pass the `netloc`
    host = authority.partition(":")[0]
    return None if not host or "[" in host or "]" in host else host


def host_of(text: str) -> str | None:
    """The host `text` names (`host_text`), as hosts compare: `HTTP://Acme.HTB.:8443/x` gives `acme.htb` and
    `[::ffff:10.0.0.5]:443` gives `10.0.0.5`. None when it names none."""
    host = host_text(text)
    if host is None:
        return None
    host = host.strip("[]")
    if (":" in host or host[:1].isdigit()) and (key := address_key(host)) is not None:
        return key
    return hostname(host) or None


def network(raw: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """`raw`, an address or a CIDR with host bits allowed, as networks compare: `::ffff:10.0.0.0/120` is `10.0.0.0/24`
    and a %zone is dropped. None when it is neither."""
    try:
        n = ipaddress.ip_network(raw, strict=False)
    except ValueError:
        return None
    if isinstance(n, ipaddress.IPv4Network):
        return n
    n = ipaddress.IPv6Network((int(n.network_address), n.prefixlen))
    return (ipaddress.IPv4Network((int(n.network_address) & 0xFFFFFFFF, n.prefixlen - 96))
            if any(n.subnet_of(c) for c in _CARRIED) else n)


_NO_HOST = ipaddress.IPv4Network("0.0.0.0/8")
# The forms inet_aton reads: up to four dot-joined parts, each decimal, octal (`010`) or hexadecimal (`0x0a`).
NUMERIC_V4 = re.compile(r"(?:0x[\da-f]+|\d{1,10})(?:\.(?:0x[\da-f]+|\d{1,10})){0,3}", re.IGNORECASE)
_ZONE = re.compile(r"%[\w.~]+(?=/|$)")


def host_matches(host: str, wanted: str | None) -> bool:
    """Whether `host` is the one `wanted` names, a name under it, or an address inside it when it is a CIDR. Any host
    matches when `wanted` is None."""
    if wanted is None:
        return True
    w = hostname(wanted)
    if "/" in w:
        net, addr = network(w), address(host)
        return net is not None and addr is not None and addr.version == net.version and addr in net
    return bool(w) and in_domain(hostname(host), w)


def literal(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The address a tool's argument `text` spells, None when it spells none: IPv6 in brackets or not, or IPv4 in any
    form `inet_aton` reads (`168430341`, `0x7f.1`, and `010.0.0.5`, which is 8.0.0.5)."""
    if ":" in text:
        return address(text[1:-1] if text[0] == "[" and text[-1] == "]" else text)
    if NUMERIC_V4.fullmatch(text) is None:
        return None
    try:
        a = ipaddress.IPv4Address(socket.inet_aton(text))
    except OSError:
        return None
    # a number or a short form in 0.0.0.0/8 is a port, a size or a duration
    return a if a not in _NO_HOST or text.count(".") == 3 else None


# A range as tools take one: masscan's `10.0.0.1-10.0.0.254`, or nmap's octet ranges, lists and wildcards
# (`10.0.0.1-50`, `10.0.0.1,250`, `10.0.0.*`), where a bound left out is 0 or 255. A plain dotted quad matches the
# second and is no range. After a `-` a quote means that the word goes on (`10.0.0.8-"10.0.0.10"`), no bound left out.
_ITEM = r"(?:\d{1,3}(?:-\d{0,3})?|-\d{0,3})"
_OCTET = rf"(?:\*|{_ITEM}(?:,{_ITEM})*)"
RANGES = (re.compile(r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})-((?:\d{1,3}\.){3}\d{1,3})(?![\w.])"),
          re.compile(rf"(?<![\w.,*-])(\*|\d{{1,3}}(?:-\d{{0,3}})?(?:,{_ITEM})*)\.({_OCTET})\.({_OCTET})\.({_OCTET})"
                     r"(?![\w.,*-]|(?<=-)[\"'])"))
# The most networks a range is read as: past it, `reached` answers with those that span its first to its last address.
RANGE_NETS_MAX = 256


def _octet(spec: str) -> list[int]:
    """The values octet `spec` of a pattern spells, ascending; none when one is past 255 or a range runs backwards. Its
    numbers are decimal, with a leading zero too, where `literal` reads octal."""
    values: set[int] = set()
    for item in ("-" if spec == "*" else spec).split(","):
        lo, dash, hi = item.partition("-")
        first = int(lo or 0)
        last = int(hi or 255) if dash else first
        if first > last or last > 255:
            return []
        values.update(range(first, last + 1))
    return sorted(values)


def reached(text: str) -> list[ipaddress.IPv4Network]:
    """The networks range `text` (`RANGES`) reaches, none for any other text. They can hold more addresses than an octet
    pattern spells: past RANGE_NETS_MAX networks they span its first to its last address."""
    def spanning(first: Iterable[int], last: Iterable[int]) -> list[ipaddress.IPv4Network]:
        a, b = ipaddress.IPv4Address(bytes(first)), ipaddress.IPv4Address(bytes(last))
        return list(ipaddress.summarize_address_range(a, b)) if a <= b else []
    if (m := RANGES[0].fullmatch(text)) is not None:
        ends = [[v for spec in end.split(".") for v in _octet(spec)] for end in m.groups()]
        return spanning(*ends) if len(ends[0]) == len(ends[1]) == 4 else []
    if (m := RANGES[1].fullmatch(text)) is None or all(g.isdigit() for g in m.groups()):
        return []
    octets = [_octet(g) for g in m.groups()]
    if not all(octets):
        return []
    whole = next((k for k, o in enumerate(reversed(octets)) if len(o) < 256), 3)    # the trailing octets that are whole
    *heads, last = octets[:4 - whole]
    blocks = list(ipaddress.collapse_addresses([ipaddress.IPv4Network(v) for v in last]))
    if math.prod(map(len, heads)) * len(blocks) > RANGE_NETS_MAX:
        return spanning([o[0] for o in octets], [o[-1] for o in octets])
    return [ipaddress.IPv4Network((bytes((*head, int(b.network_address), *[0] * whole)), b.prefixlen - 8 * whole))
            for head in itertools.product(*heads) for b in blocks]


def networks(text: str) -> Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """The networks a tool's argument `text` names, none when it names none: an address as `literal` reads one, the same
    with a prefix or a netmask, or a range."""
    base, slash, bits = text.partition("/")
    if (a := literal(base) if base else None) is None:
        return reached(text)
    if not slash:
        return [ipaddress.ip_network(a)]
    n = network(f"{a}/{bits}" if ":" not in base else _ZONE.sub("", text))
    return [] if n is None else [n]


def is_network(raw: str) -> bool:
    """Whether `raw` is an address or a CIDR, host bits allowed."""
    return network(raw) is not None


_V4 = getattr(ipaddress.IPv4Address, "_constants")  # noqa: B009 - the typeshed stub declares no `_constants`
_V6 = getattr(ipaddress.IPv6Address, "_constants")  # noqa: B009
# The ranges `special` tests, from the standard library's own tables. The IPv6 ones leave out `_CARRIED`, whose
# addresses are read as IPv4.
_SPECIAL_V4: tuple[ipaddress.IPv4Network, ...] = tuple(ipaddress.collapse_addresses([
    _V4._loopback_network, _V4._linklocal_network, _V4._multicast_network, _V4._reserved_network,
    ipaddress.IPv4Network(_V4._unspecified_address)]))
_SPECIAL_V6: tuple[ipaddress.IPv6Network, ...] = tuple(ipaddress.collapse_addresses(functools.reduce(
    lambda nets, c: [part for n in nets for part in (n.address_exclude(c) if c.subnet_of(n) else (n,))], _CARRIED,
    [_V6._linklocal_network, _V6._multicast_network, *_V6._reserved_networks,
     ipaddress.IPv6Network("::1"), ipaddress.IPv6Network("::")])))


_LINK_LOCAL = (_V4._linklocal_network, _V6._linklocal_network)


def link_local(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    """Whether `net` (as `network` reads one) is or holds a link-local address, which the operator alone brings into
    scope: a neighbour of the pod, or the metadata service of the machine it runs on."""
    return any(n.version == net.version and net.overlaps(n) for n in _LINK_LOCAL)


def less_link_local(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """The networks left of `net` without its link-local part."""
    link = next((n for n in _LINK_LOCAL if n.version == net.version and net.overlaps(n)), None)
    return [net] if link is None else [] if net.subnet_of(link) else list(net.address_exclude(link))


def special_network(raw: str) -> bool:
    """Whether every address of `raw`, an address or a CIDR, is `special`: `224.0.0.0/3` is, `126.0.0.0/7` is not. False
    when `raw` is neither."""
    n = network(raw)
    if isinstance(n, ipaddress.IPv4Network):
        return any(n.subnet_of(s) for s in _SPECIAL_V4)
    return n is not None and any(n.subnet_of(s) for s in _SPECIAL_V6)


class Name(NamedTuple):
    """A host name an entry covers, with every name under it when `subdomains`."""
    name: str
    subdomains: bool


type Term = ipaddress.IPv4Network | ipaddress.IPv6Network | Name


def pattern_term(raw: str) -> Term | None:
    """What `raw`, a value with no kind such as an operator rule's host, covers: a network, `*.suffix` with the suffix
    itself and every name under it, or one name alone. None when it is empty or a `*.` with no suffix."""
    h = hostname(raw)
    if not h:
        return None
    if (n := network(h)) is not None:
        return n
    if h.startswith("*."):
        return Name(h[2:], True) if len(h) > 2 else None
    return Name(h, False)


# the scope kinds whose entry covers its name and every name under it
NAMES_UNDER = frozenset({"domain", "ad_domain"})


def entry_term(kind: str, value: str) -> Term | None:
    """What a scope entry of `kind` and `value` covers, None for nothing. A `url` or a `local_instance` covers its host:
    pass that as a `host`, since the kind itself gives None here, as a `repo` and an `asn` do."""
    if kind == "cidr":
        return network(value.strip())
    under = kind in NAMES_UNDER
    if not under and kind != "host":
        return None
    h = hostname(value)
    if under:
        h = h.removeprefix("*.")
    # a `host` written `*.example.com` covers nothing: a wildcard names a domain
    if not h or "*" in h:
        return None
    return network(h) or Name(h, under)


def covers(term: Term | None, host: str) -> bool:
    """Whether `term` covers `host`, a name or an address without port, userinfo or brackets. A name is never in a
    network, nor an address under a name."""
    if term is None:
        return False
    h = hostname(host)
    if (key := address_key(h)) is not None:
        a = address(key)
        return not isinstance(term, Name) and a is not None and a.version == term.version and a in term
    return isinstance(term, Name) and (h == term.name or (term.subdomains and in_domain(h, term.name)))


def entry_covers(kind: str, value: str, host: str) -> bool:
    """Whether the scope entry of `kind` and `value` covers `host`, as `covers` takes one."""
    return covers(entry_term(kind, value), host)


def overlaps(a: Term | None, b: Term | None) -> bool:
    """Whether some host is covered by both terms."""
    if a is None or b is None:
        return False
    if isinstance(a, Name) and isinstance(b, Name):
        return covers(a, b.name) or covers(b, a.name)
    if isinstance(a, Name) or isinstance(b, Name):
        return False
    return a.version == b.version and a.overlaps(b)
