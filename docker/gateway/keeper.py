#!/usr/bin/env python3
"""The keeper of a pod's gateway: reads the rules file, loads the kernel's rules, answers the pod's DNS, judges what
Squid asks, carries the VPN and writes the record. It is the container's first process: when it ends, nothing leaves.

It runs one thread and calls `nft` in line, so a rules file, an answer and a verdict are never half applied. The pod's
DNS passes through it for two reasons: the name decides whose servers are asked (`whom`), and an answer goes to the pod
only once its address is in the kernel's sets."""
import asyncio
import contextlib
import dataclasses
import ipaddress
import json
import math
import os
import re
import resource
import signal
import socket
import struct
import subprocess
import sys
import time
from bisect import bisect_right
from collections import Counter, deque
from itertools import islice
from pathlib import Path
from typing import cast
from urllib.parse import unquote

IN, OUT, VPN = Path("/gw/in/rules.json"), Path("/gw/out"), Path("/gw/vpn")
HERE, RUN, CA = Path(__file__).parent, Path("/run/gw"), Path("/var/lib/gw/ca.pem")
FRESH, KEPT, ASK_EVERY, NAMES = 60, 600, 300, 20_000             # seconds, seconds, seconds, names
OPENED, REFUSED, REFUSED_ADDRESSES = 100_000, 500_000, 200_000   # contacts the kernel holds as noted
AGAIN = 30                                                       # seconds until `record` notes one again
LOG_BYTES, LOGS_KEPT = 50_000_000, 4
CONTACTS_BYTES, CONTACTS_KEPT = 200_000_000, 1
WEB_PORT, TLS_PORT, LOG_PORT, RECORDER_PORT = 3129, 3130, 3128, 1344
PUBLIC, CLIENT = "dnsmasq-public", "dnsmasq-client"          # who asks the public servers, who those the VPN brought
DESKTOP = 6080                                              # where the pod's noVNC listens, by the Exegol wrapper's choice
RESOLVERS = {PUBLIC: ("127.0.0.1", 53), CLIENT: ("127.0.0.3", 53)}
FIRST, SECOND, ALONE, IDLE = 2, 1, 3, 30     # seconds a server is waited for, and the next question of a connection
QUESTIONS, FILES = 4000, 16_384              # questions at work at once, open files: a question holds two at most
NOERROR, NXDOMAIN = 0, 3
PRIVATE = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10"      # the harness's `addresses.PRIVATE_NETS`

STALE, EXCLUDED, QUIC = "rules older than a minute", "excluded", "web over UDP"
SHARED, SCOPE, NO_RULES, UNBOOKED = "shared address, not the web", "not in scope", "no rules", "inward, not booked"
FORBIDDEN, NAME, NO_WAY = "forbidden path", "name not admitted", "no way but the VPN"
REASONS = ("", STALE, EXCLUDED, QUIC, SHARED, SCOPE, NO_RULES, UNBOOKED, NO_WAY)   # a contact's mark is its place here
INWARD, TO_DNS, TO_WEB, TO_TLS = 0x100, 0x201, 0x202, 0x203                # marks; INWARD is added to a reason's
VERDICT = {"record": "would refuse", "enforce": "refused"}


# --- the rules file

def _that(ok, value):
    if not ok:
        raise ValueError(f"malformed: {str(value)[:80]!r}")
    return value


def _one_of(*values):
    return lambda v: _that(type(v) in {type(x) for x in values} and v in values, v)


def _each(check):
    return lambda v: tuple(check(x) for x in _that(type(v) is list, v))


def _table(key, value):
    return lambda v: {key(k): value(x) for k, x in _that(type(v) is dict, v).items()}


def _text(pattern):
    form = re.compile(pattern)
    return lambda v: _that(type(v) is str and form.fullmatch(v), v)


def _number(v):
    return _that(type(v) in (int, float) and math.isfinite(v) and v >= 0, v)


def _port(v):
    return _that(type(v) is int and 0 < v < 65536, v)


def _networks(v):
    """The IPv4 networks of a list, joined and in order. An IPv6 entry is well formed and sets nothing: the gateway
    forwards IPv4 alone."""
    nets = [ipaddress.ip_network(_that(type(x) is str, x), strict=False) for x in _that(type(v) is list, v)]
    return tuple(ipaddress.collapse_addresses(n for n in nets if isinstance(n, ipaddress.IPv4Network)))


def _forward(v):
    _that(type(v) is list and len(v) == 3, v)
    return _port(v[0]), _port(v[1]), _one_of("tcp", "udp")(v[2])


_LABELS = r"(?=.{1,253}\Z)(?:[a-z0-9_-]{1,63}\.)*[a-z0-9_-]{1,63}"
_file = _text(r"[^-/\x00-\x1f\x7f][^/\x00-\x1f\x7f]{0,254}")


def _name(v):
    return _that(not is_address(v), _text(r"(?:\*\.)?" + _LABELS)(v.lower() if type(v) is str else v))


def is_address(v):
    try:
        return bool(ipaddress.ip_address(v))
    except ValueError:
        return False


def _host(v):
    return v if type(v) is str and is_address(v) else _name(v)


FIELDS = {
    "v": _one_of(1), "time": _number, "position": lambda v: _that(type(v) is int and v >= 0, v),
    "mode": _one_of("record", "enforce"), "policy": _one_of("refuse", "gate", "add", "allow"),
    "deny": _networks, "deny_names": lambda v: frozenset(_each(_name)(v)), "whole": _networks,
    "names": _table(_name, _one_of("whole", "web")),
    "shared": lambda v: frozenset(str(a) for a in _each(lambda x: ipaddress.ip_address(_that(type(x) is str, x)))(v)
                                  if a.version == 4),
    "paths": _table(_host, _each(_text(r"/[^\s\x00-\x1f\x7f]*"))), "bump": _one_of(True, False),
    "unopened": lambda v: frozenset(_each(_name)(v)),
    "listeners": _each(_port), "ports": _each(_forward),
    "vpn": lambda v: v if v is None else _that(_file(v).endswith((".ovpn", ".conf")), v),
    "vpn_auth": lambda v: v if v is None else _file(v),
    "resolvers": _each(lambda v: str(ipaddress.IPv4Address(_that(type(v) is str, v)))),
    "inside": lambda v: frozenset(_each(_name)(v)), "both": lambda v: frozenset(_each(_name)(v)),
}
Rules = dataclasses.make_dataclass("Rules", FIELDS, frozen=True)


def read_rules(text):
    """The rules of a file's text; ValueError when a field is missing, unknown or malformed: the file is refused
    whole."""
    doc = json.loads(text)
    _that(type(doc) is dict and doc.keys() == FIELDS.keys(), "the fields of the file")
    return Rules(**{field: check(doc[field]) for field, check in FIELDS.items()})


def no_rules(mode, vpn=None):
    """What stands before the first good file. `vpn`: empty where one was carried, which the file will name."""
    return Rules(1, 0, None, mode, "gate", (), frozenset(), (), {}, frozenset(), {}, False, frozenset(), (), (),
                 vpn, None, (), frozenset(), frozenset())


def same(a, b):
    """Whether two files say the same, but for when and at which position they were written."""
    return dataclasses.replace(a, time=0, position=0) == dataclasses.replace(b, time=0, position=0)


def covering(name, patterns):
    """The pattern that covers `name`: the name itself, else the longest wildcard. `*.x` covers `x` too, as in the
    scope."""
    if name in patterns:
        return name
    labels = name.split(".")
    wildcards = ("*." + ".".join(labels[i:]) for i in range(len(labels)))
    return next((w for w in wildcards if w in patterns), None)


def admitted(rules, name):
    """`whole` or `web`, None for a name the rules do not admit or exclude."""
    return None if covering(name, rules.deny_names) else rules.names.get(covering(name, rules.names))


def whom(rules, name):
    """Who is asked for `name`, the first one first. The client's servers alone know a name of the inside, one of a single
    label among them; they come first for a domain the world has too and last for any other name. Without a VPN there is
    one resolver."""
    if rules.vpn is None:
        return (PUBLIC,)
    inside, both = (len(covering(name, held) or "") for held in (rules.inside, rules.both))
    if inside > both or (name and "." not in name):
        return (CLIENT,)
    return (CLIENT, PUBLIC) if both else (PUBLIC, CLIENT)


def within(address, networks):
    """Whether `address` lies in one of `networks`, which are in order and apart."""
    ip = ipaddress.IPv4Address(address)
    at = bisect_right(networks, ip, key=lambda n: n.network_address)
    return at > 0 and ip in networks[at - 1]


def nowhere(address):
    """Whether `address` is no host a name may lead to: this machine's own, one of its link alone, a group or no address."""
    ip = ipaddress.IPv4Address(address)
    return ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified


def _plain(path):
    """A path as a server may read it: decoded, without parameters, empty and dot segments."""
    for _ in range(4):
        path = unquote(path)
    out = []
    for part in path.replace("\\", "/").split("/"):
        part = part.partition(";")[0]
        if part == "..":
            del out[-1:]
        elif part not in ("", "."):
            out.append(part)
    return "/" + "/".join(out) + ("/" if out and path.endswith("/") else "")


def path_matches(path, pattern):
    """Whether `*` patterns such as `/checkout/*` cover a request's path, as sent or as a server may read it, in
    either case."""
    path = path.partition("?")[0]
    form = re.compile(".*".join(re.escape(part) for part in pattern.split("*")), re.IGNORECASE | re.DOTALL)
    return any(form.fullmatch(p) for p in (path, _plain(path)))


# --- the names table and the judge

class Unlisted:
    """The names the pod asked for that the rules say nothing of, by the addresses they were answered with, the newest
    `cap` answers: what the record calls a refused contact by, and no rule reads."""

    def __init__(self, cap=NAMES):
        self.cap, self.answers, self.at = cap, {}, {}       # (address, name), the oldest first; address -> its names

    def add(self, name, address):
        for held, key in ((self.answers, (address, name)), (self.at.setdefault(address, {}), name)):
            held.pop(key, None)
            held[key] = None
        if len(self.answers) > self.cap:
            address, name = next(iter(self.answers))
            del self.answers[address, name], self.at[address][name]
            if not self.at[address]:
                del self.at[address]


class Table:
    """Which admitted (or excluded, or path-bound) names stand on which address, by the answers of the last ten
    minutes, and the kernel's two sets that follow from it."""

    def __init__(self, rules, known=None, cap=NAMES, unlisted=None):
        """`known`, `unlisted`: the names of the table before it. What the rules no longer name goes from the first to
        the second. `cap`: how many names a wildcard admitted are kept."""
        self.rules, self.cap, self.capped, self.unlisted = rules, cap, False, unlisted or Unlisted()
        self.exact = frozenset(n for n in {*rules.names, *rules.paths, *rules.deny_names, *rules.unopened}
                               if "*" not in n and not is_address(n))
        self.names = {}             # name -> {address: time of its last answer}, the least recently answered first
        self.at, self.tally = {}, {}                        # address -> its names, address -> what they ask of it
        self.read, self.open, self.touched = set(), set(), set()
        for address in {*rules.shared, *filter(is_address, rules.paths)}:
            self._place(address)
        for name, addresses in (known or {}).items():
            for address, last in addresses.items():
                self.answer(name, address, last)

    def _asks(self, name):
        """What a name asks of its addresses: its use, `read`, `unopened`, and the `paths` entry (with its slash) over
        it."""
        use, host = admitted(self.rules, name), covering(name, self.rules.paths)
        out = [use] if use else []
        if use == "web" or host or covering(name, self.rules.deny_names):
            out.append("read")
        if out and covering(name, self.rules.unopened):
            out.append("unopened")
        return [*out, "/" + host] if host else out

    def _place(self, address):
        tally, shared = self.tally.get(address, {}), address in self.rules.shared
        for held, there in ((self.read, shared or address in self.rules.paths or tally.get("read")),
                            (self.open, tally.get("whole") and not tally.get("web") and not shared)):
            if bool(there) != (address in held):
                (held.add if there else held.discard)(address)
                self.touched.add(address)

    def answer(self, name, address, now, asked=True):
        """`name` was answered with `address`; not `asked`: as the alias of another name."""
        asks = self._asks(name)
        if not asks or (nowhere(address) and not within(address, self.rules.whole)):
            if asked:
                self.unlisted.add(name, address)
            return
        addresses = self.names.pop(name, {})
        self.names[name] = addresses
        if address not in addresses:
            self.at.setdefault(address, set()).add(name)
            self.tally.setdefault(address, Counter()).update(asks)
            self._place(address)
        addresses[address] = now
        if len(self.names) > self.cap + len(self.exact):
            # the names the rules spell out stay: without an excluded one its address would be read no more
            self.capped = True
            while (oldest := next(iter(self.names))) in self.exact:
                self.names[oldest] = self.names.pop(oldest)
            for gone in list(self.names[oldest]):
                self._leave(oldest, gone)

    def _leave(self, name, address):
        del self.names[name][address]
        if not self.names[name]:
            del self.names[name]
        self.at[address].discard(name)
        self.tally[address].subtract(self._asks(name))
        self._place(address)
        if not self.at[address]:
            del self.at[address], self.tally[address]

    def expire(self, now):
        """Addresses not answered for ten minutes leave."""
        for name, address in [(n, a) for n, held in self.names.items() for a, last in held.items()
                              if now - last >= KEPT]:
            self._leave(name, address)
        self.capped = self.capped and len(self.names) >= self.cap

    def named(self, address):
        """The names `address` goes by in the record: those of the rules, then the others, the newest first."""
        return list(dict.fromkeys([*self.at.get(address, ()), *reversed(self.unlisted.at.get(address, {}))]))

    def to_ask(self):
        return list(dict.fromkeys([*self.exact, *self.names]))

    def changes(self):
        """The commands that bring the kernel's sets up to the table since the last call."""
        # an address touched twice may stand as the kernel has it: adding first makes both commands hold
        out = []
        for name, held in (("read", self.read), ("open", self.open)):
            if self.touched:
                out.append(f"add element inet gw {name} {{ {', '.join(self.touched)} }}")
            if gone := self.touched - held:
                out.append(f"delete element inet gw {name} {{ {', '.join(gone)} }}")
        self.touched = set()
        return "\n".join(out)

    def dump(self):
        return {a: {"names": sorted(names), "last": max(self.names[n][a] for n in names), "read": a in self.read,
                    "open": a in self.open} for a, names in self.at.items()}

    def restore(self, doc):
        """Takes an earlier `dump` back, as far as the rules still name it."""
        for address, row in sorted(doc.items(), key=lambda item: item[1]["last"]):
            for name in row["names"]:
                self.answer(name, str(ipaddress.IPv4Address(address)), float(row["last"]))

    def _bound(self, name, address):
        """The `paths` entries that hold for a request: that of its address, those over a name of it and that over its own
        name."""
        own = covering(name, self.rules.paths) if name else None
        return [h for h in self.rules.paths if h in (own, address) or self.tally.get(address, {}).get("/" + h)]

    def judge(self, name, address, path):
        """(verdict, reason) of a session or a request that bears `name` (or none) toward `address`. `path`: that of a
        request, None for a hello, which `opened` may yet have read, empty for a session nobody will read."""
        rules = self.rules
        if rules.position is None:
            reason = NO_RULES
        elif name and covering(name, rules.deny_names):
            reason = EXCLUDED
        elif path is not None and any(not path or path_matches(path, p) for h in self._bound(name, address)
                                      for p in rules.paths[h]):
            reason = FORBIDDEN
        elif within(address, rules.whole) or (admitted(rules, name) if address in self.read
                                              else address in self.open or rules.policy == "allow"):
            return "open", ""
        else:
            reason = NAME if address in self.read else SCOPE
        return VERDICT[rules.mode], reason

    def opened(self, name, address):
        """Whether a TLS session is opened, so that its paths can be read."""
        return not self.sealed(name, address) and (self.rules.bump or bool(self._bound(name, address)))

    def sealed(self, name, address):
        """Whether a TLS session is never opened: by the name of its hello, or by one on the address when it bears
        none. A client's certificate does not pass an opened session."""
        return bool(covering(name, self.rules.unopened) if name else self.tally.get(address, {}).get("unopened"))


# --- the kernel's rules

@dataclasses.dataclass(frozen=True)
class Net:
    """Where the gateway stands: the pod, its own inner address, the inner and the outer interface. Every other
    interface is a tunnel. `desktop`: the host's address on the outer network and the port at which it asks for the pod's
    desktop, None for a pod without one."""
    pod: str
    inner: str
    inner_dev: str
    outer_dev: str
    desktop: tuple[str, int] | None = None


def _set(name, form, elements):
    text = f"add set inet gw {name} {{ {form} }}\nflush set inet gw {name}\n"
    return text + (f"add element inet gw {name} {{ {', '.join(map(str, elements))} }}\n" if elements else "")


def _noted(side, end, verdict, enforce):
    """The chains that note a contact's first packet and let it go on (`open_`) or meet the verdict (`refuse_`).
    A set that is full ends its rule, so the packet falls to the next one: a line of its own, then one for its address,
    then the count alone. A refusal is in `news` until its reading, so each run that meets one finds it in its own span.
    What `record` lets through a client sends again while nobody answers: it is noted anew after `AGAIN` seconds."""
    kinds = (("meta l4proto { tcp, udp }", "th dport"), ("meta l4proto != { tcp, udp }", "0"))
    opened, refused = [], []
    for match, port in kinds:
        key = f"meta mark . ip {end} . meta l4proto . {port}"
        opened.append(f"{match} add @opened {{ meta mark . ip {end} }} add @news {{ {key} }} accept")
        refused += [f"{match} add @news {{ {key} }} {verdict}"] if enforce else [
            f"{match} {key} @refused {verdict}", f"{match} add @refused {{ {key} }} add @news {{ {key} }} {verdict}"]
    return {f"open_{side}": [f"meta mark . ip {end} @opened accept", *opened, "counter name missed accept"],
            f"refuse_{side}": [*refused, "counter name missed", f"meta mark . ip {end} @refused_addresses {verdict}",
                               (f"add @refused_addresses {{ meta mark . ip {end} }} "
                                f"add @news {{ meta mark . ip {end} . meta l4proto . 0 }} {verdict}"), verdict]}


def ruleset(rules, net, read=(), opened=()):
    """The transaction that loads `rules`. `record` and `enforce` differ by the verdict, by the freshness step and by how often
    a refusal is noted. With a VPN both refuse what the pod, or Squid for it, sends to a private address by the outer
    interface, in a connection already open too: no matter of the scope, there is no way to it but a tunnel."""
    enforce, none = rules.mode == "enforce", rules.position is None
    reject = "reject with icmpx admin-prohibited"
    verdict = reject if enforce else "accept"

    def note(chain, reason, inward=0):
        return f"meta mark set {REASONS.index(reason) + inward} goto {chain}"

    dns = "ip daddr != @whole meta l4proto { tcp, udp } th dport 53"           # the gateway answers it, whomever it is for
    web = "" if rules.bump else "ip daddr @read "
    out = [f"ip saddr != @alive {note('refuse_out', NO_RULES if none else STALE)}"] if enforce else []
    # the gateway's own resolver first: a range in scope may hold its address
    out += [f"ip daddr {net.inner} meta l4proto {{ tcp, udp }} th dport 53 meta mark set {TO_DNS} accept",
            f"ip daddr @deny {note('refuse_out', EXCLUDED)}",
            f"{dns} meta mark set {TO_DNS} accept",
            f"{web}tcp dport 80 meta mark set {TO_WEB} accept",
            f"{web}tcp dport 443 meta mark set {TO_TLS} accept",
            f"{web}udp dport 443 {note('refuse_out', QUIC)}",
            f"ip daddr @whole {note('open_out', '')}",
            f"ip daddr @open {note('open_out', '')}",
            f"ip daddr @read {note('refuse_out', SHARED)}",
            note("open_out", "") if rules.policy == "allow" else note("refuse_out", NO_RULES if none else SCOPE)]
    ports = ", ".join(f"{proto} . {port}" for port, _, proto in rules.ports)
    # the gateway's own ports on the outer side are the input chain's; a tunnel's are all the pod's
    inward = [f'iifname "{net.outer_dev}" ' + (f"meta l4proto . th dport != {{ {ports} }} " if ports else "") + "accept",
              f"ip saddr @deny {note('refuse_in', EXCLUDED, INWARD)}"]
    if ports:
        inward.append(f"meta l4proto . th dport {{ {ports} }} {note('open_in', '', INWARD)}")
    if rules.listeners:
        inward.append(f"meta l4proto {{ tcp, udp }} th dport {{ {', '.join(map(str, rules.listeners))} }} "
                      f"{note('open_in', '', INWARD)}")
    inward.append(note("refuse_in", UNBOOKED, INWARD))
    inner = f'iifname "{net.inner_dev}"'
    outward, dialled = [], []
    if rules.vpn is not None:       # `fib` finds the way as the kernel will, by its rules and tables; no output chain has it
        outward = [f'{inner} ip daddr {{ {PRIVATE} }} fib daddr oifname "{net.outer_dev}" jump astray']
        dialled = [f'meta skuid proxy ip daddr {{ {PRIVATE} }} oifname "{net.outer_dev}" jump astray']
    link, shut = [], []
    if net.desktop is not None:                 # the one way to the desktop, in both modes, whatever else leads to its port
        host, port = net.desktop
        shut = [f'ip daddr {net.pod} tcp dport {DESKTOP} iifname . ip saddr != {{ "{net.outer_dev}" . {host} }} {reject}']
        if not none:
            link = [f'iifname "{net.outer_dev}" ip saddr {host} tcp dport {port} dnat ip to {net.pod}:{DESKTOP}']
    chains = {
        **_noted("out", "daddr", verdict, enforce), **_noted("in", "saddr", verdict, enforce), "out": out, "in": inward,
        "refuse_astray": _noted("astray", "daddr", reject, True)["refuse_astray"],
        "astray": [f"{dns} return", note("refuse_astray", NO_WAY)],
        "arriving": ["type filter hook prerouting priority -110; policy accept;", 'iifname "lo" accept', *outward,
                     "ct state established,related accept", f"{inner} ip saddr {net.pod} goto out",
                     f'iifname != "{net.inner_dev}" ip daddr != 127.0.0.0/8 goto in'],
        "aside": ["type nat hook prerouting priority dstnat; policy accept;",
                  f"meta mark {TO_DNS} meta l4proto {{ tcp, udp }} dnat ip to {net.inner}:53",
                  f"meta mark {TO_WEB} meta l4proto tcp dnat ip to {net.inner}:{WEB_PORT}",
                  f"meta mark {TO_TLS} meta l4proto tcp dnat ip to {net.inner}:{TLS_PORT}", *link,
                  *(f'iifname != "{net.inner_dev}" {proto} dport {port} dnat ip to {net.pod}:{to}'
                    for port, to, proto in rules.ports),
                  f'iifname != {{ "{net.inner_dev}", "{net.outer_dev}", "lo" }} dnat ip to {net.pod}'],
        "through": ["type filter hook forward priority filter; policy drop;", "ct state established,related accept",
                    f'{inner} ip saddr {net.pod} oifname != "{net.inner_dev}" accept', *shut,
                    f'iifname != "{net.inner_dev}" ip daddr {net.pod} ct status dnat accept',
                    f"{inner} reject with icmpx admin-prohibited"],
        "itself": ["type filter hook input priority filter; policy drop;", 'iifname "lo" accept',
                   "ct state established,related accept",
                   f"{inner} ip saddr {net.pod} meta mark {{ {TO_DNS}, {TO_WEB}, {TO_TLS} }} accept",
                   f"{inner} reject with icmpx admin-prohibited"],
        "dialled": ["type filter hook output priority filter; policy accept;", *dialled],
        "leaving": ["type nat hook postrouting priority srcnat; policy accept;",
                    f'ip saddr {net.pod} oifname != "{net.inner_dev}" masquerade'],
    }
    address, passing = "typeof meta mark . ip daddr", "flags dynamic,timeout; timeout"
    contact = f"{address} . meta l4proto . th dport"
    memory = {"refused": f"{contact}; {passing} {AGAIN}s; size {REFUSED};",
              "news": f"{contact}; flags dynamic; size {OPENED + REFUSED + REFUSED_ADDRESSES};",
              "refused_addresses": f"{address}; {passing} {AGAIN}s; size {REFUSED_ADDRESSES};",
              "opened": f"{address}; {passing} 1h; size {OPENED};"}
    text = "add table inet gw\nadd counter inet gw missed\n"
    text += "".join(f"add set inet gw {name} {{ {form} }}\n" for name, form in memory.items())
    text += "add set inet gw alive { type ipv4_addr; flags timeout; }\n"
    text += _set("deny", "type ipv4_addr; flags interval;", rules.deny)
    text += _set("whole", "type ipv4_addr; flags interval;", rules.whole)
    text += _set("read", "type ipv4_addr;", read) + _set("open", "type ipv4_addr;", opened)
    for name, lines in chains.items():
        hook = f" {{ {lines.pop(0)} }}" if lines[0].startswith("type ") else ""
        text += f"add chain inet gw {name}{hook}\nflush chain inet gw {name}\n"
        chains[name] = lines
    return text + "".join(f"add rule inet gw {name} {line}\n" for name, lines in chains.items() for line in lines)


def alive(net, rules, now):
    """The commands that keep the pod's way open until the rules are a minute old."""
    left = int(min(FRESH, rules.time + FRESH - now))
    grant = f"add element inet gw alive {{ {net.pod} timeout {left}s }}\n" if left > 0 else ""
    return "flush set inet gw alive\n" + grant


# --- the record

class Record:
    """The lines of contacts.jsonl, from what the kernel noted, and whether they are all there."""

    def __init__(self, before=None):
        self.state = before or {"complete": True, "since": None, "missed": 0}
        self.counted = 0        # the kernel's count at the last reading

    def lines(self, elements, missed, mode, now, names_at):
        """The lines of the kernel's new contacts: (mark, address, protocol, port), the port 0 where a line stands for
        every port of its address. `missed` is the kernel's count of contacts past a cap."""
        if missed > self.counted:
            self.state = {"complete": False, "since": self.state["since"] or now,
                          "missed": self.state["missed"] + missed - self.counted}
            self.counted = missed
        out = []
        for mark, address, proto, port in elements:
            reason = REASONS[mark & ~INWARD]
            out.append({"t": now, "dir": "in" if mark & INWARD else "out",
                        "verdict": VERDICT["enforce" if reason == NO_WAY else mode] if reason else "open",
                        "reason": reason, "dst": address, "proto": str(proto), "port": port,
                        "names": sorted(islice(names_at.get(address, ()), 20))})
        return out


def web_row(ident, t, verdict, reason, method, address, port, sport, name, path, *, ms=0, status=0, sent=0, got=0,
            kind=""):
    """A line of web.log. Squid's CONNECT is a session it did not read into, and says nothing of a request. Of the
    query the `?` alone is kept."""
    session, (path, mark, _) = method == "CONNECT", path.partition("?")
    return {"id": ident, "t": t, "ms": ms, "verdict": verdict, "reason": reason,
            "how": "plain" if port == 80 else "splice" if session else "bump", "method": "" if session else method,
            "status": 0 if session else status, "sent": sent, "got": got, "type": "" if session else kind,
            "name": "" if name == address else name, "addr": address, "port": port, "sport": sport,
            "path": "" if session else path + mark}


def web_line(text, judge):
    """The row of one of Squid's lines (its `gw` format in squid.conf). None for one that tells nothing: a connection
    without a request, the reading of a hello, which its session or its requests follow, and a refusal, which the
    keeper wrote when it judged. A request Squid answered without asking (its server had refused the session) is
    judged here."""
    (ident, t, ms, sport, address, port, method, status, sent, got, kind, host, sni, path, note,
     outcome) = text.rstrip("\n").split("\t")
    session = method == "CONNECT"
    if method == "-" or note.startswith("refused") or (session and outcome.startswith("NONE_NONE")) or (
            note == "-" and status == "0"):
        return None
    kind, sni, host, path = ("" if word == "-" else unquote(word) for word in (kind, sni, host, path))
    name = said_name(method, sni, host)
    if note == "-":
        verdict, reason = judge(name, address, None if session else path)
    else:
        verdict, _, reason = unquote(note).partition(": ")
    return web_row(ident, float(t), verdict, reason, method, address, int(port), int(sport), name, path, ms=int(ms),
                   status=int(status), sent=int(sent), got=int(got), kind=kind)


def said_name(method, sni, host):
    """The name a session's hello or a request bears, empty for none and for what is no name."""
    name = ((sni if method == "CONNECT" else host) or "").lower().rstrip(".")
    return name if is_address(name) or re.fullmatch(_LABELS, name) else ""


@dataclasses.dataclass
class History:
    """Since when the exchanges of what Squid opened are kept, and which are not: how many, of the first and the last
    the times."""
    since: float
    missed: int = 0
    first: float = 0.0
    last: float = 0.0

    def start(self, since):
        """The oldest exchange left is of time `since`."""
        self.since = max(self.since, since)
        if self.missed and self.last < self.since:
            self.missed, self.first, self.last = 0, 0.0, 0.0

    def miss(self, t):
        self.missed, self.first, self.last = self.missed + 1, min(self.first or t, t), max(self.last, t)


def exchange_kept(file, row):
    """Whether the recorder's `file` holds the exchange of `row`: its request, and its answer unless Squid answered in
    the place of a server it did not reach."""
    try:
        with open(file, "rb") as f:
            line = f.readline()
            asked = json.loads(line)
            return (row["status"] in (0, 502, 503, 504)
                    or os.fstat(f.fileno()).st_size > len(line) + asked["head"] + asked["kept"] + 1)
    except (OSError, ValueError, KeyError):
        return False


async def recorder_since():
    """Asks the recorder whether it answers: the time of its oldest exchange once older ones had to leave, else 0."""
    reader, writer = await asyncio.open_connection("127.0.0.1", RECORDER_PORT)
    try:
        writer.write(b"OPTIONS icap://127.0.0.1/request ICAP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
        said = await reader.readuntil(b"\r\n\r\n")
        return float(cast("re.Match[bytes]", re.search(rb"X-Since: ([\d.]+)", said))[1])
    except asyncio.IncompleteReadError as e:
        raise ConnectionResetError from e
    finally:
        writer.close()


# --- the running gateway

QUERY = re.compile(r"dnsmasq\[\d+\]: (\d+ \S+) query\[A\] (\S+) from \S+")
ANSWER = re.compile(r"dnsmasq\[\d+\]: (\d+ \S+) (?:reply|cached) (\S+) is (\S+)")
PUSHED_DNS = re.compile(r"dhcp-option DNS (\d+\.\d+\.\d+\.\d+)|dns server -?\d+ address (\d+\.\d+\.\d+\.\d+)")


class Answers:
    """Reads the resolver's log into a table. Only an address asked for as one counts: the text of a TXT answer is
    logged in the same words."""

    def __init__(self):
        self.rest, self.asked = "", {}

    def read(self, text, table, now):
        *lines, self.rest = (self.rest + text).split("\n")
        for line in lines:
            if m := QUERY.fullmatch(line):
                self.asked[m[1]] = [m[2].lower()]
                if len(self.asked) > 10_000:
                    del self.asked[next(iter(self.asked))]
            elif (m := ANSWER.fullmatch(line)) and (names := self.asked.get(m[1])) is not None:
                if (alias := m[2].lower()) not in names:     # the names of an alias chain all stand on its address
                    names.append(alias)
                with contextlib.suppress(ValueError):
                    address = str(ipaddress.IPv4Address(m[3]))
                    for name in names:
                        table.answer(name, address, now, asked=name == names[0])


def say(*words):
    print(*words, file=sys.stderr, flush=True)


def nft(text):
    done = subprocess.run(["nft", "-j", "-f", "-"], input=text, capture_output=True, text=True, check=False)
    if done.returncode:
        raise RuntimeError(done.stderr[:1000])
    return done.stdout


def ip(*words):
    done = subprocess.run(["ip", "-j", "-4", *words], capture_output=True, text=True, check=False)
    if done.returncode:
        say("ip", *words, "failed:", done.stderr.strip())
    return json.loads(done.stdout or "[]")


def interfaces():
    return {link["ifname"]: [a["local"] for a in link["addr_info"]] for link in ip("addr")}


def listening(port, address=""):
    """Whether something listens on a TCP port of this container, at `address` where one is given."""
    end = f"{socket.inet_aton(address)[::-1].hex().upper() if address else ''}:{port:04X}"
    return any(row.split()[1].endswith(end) and row.split()[3] == "0A"
               for row in Path("/proc/net/tcp").read_text().splitlines()[1:])


def reset(near, far):
    """Resets the TCP connection between this container's (address, port) `near` and `far`."""
    ends = struct.pack(">HH", near[1], far[1]) + b"".join(socket.inet_aton(a[0]).ljust(16, b"\0") for a in (near, far))
    body = struct.pack("=BBBBI", socket.AF_INET, socket.IPPROTO_TCP, 0, 0, 0xFFFFFFFF) + ends + struct.pack(
        "=III", 0, 0xFFFFFFFF, 0xFFFFFFFF)
    sock_diag, sock_destroy, request = 4, 21, 1
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, sock_diag) as s:
        s.send(struct.pack("=IHHII", 16 + len(body), sock_destroy, request, 0, 0) + body)


def question(name):
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return struct.pack(">6H", 0, 0x100, 1, 0, 0, 1) + labels + b"\0\0\1\0\1" + b"\0\0\x29\x04\xd0" + bytes(6)


def asked_name(packet):
    """The name a DNS packet asks for, and where in it the name ends; ValueError or IndexError when it is not one
    question, written out."""
    _that(not packet[2] & 0x80 and packet[4:6] == b"\0\1", packet)
    labels, at = [], 12
    while size := packet[at]:
        _that(size < 64, packet)
        labels.append(packet[at + 1:at + 1 + size].decode("latin-1").lower())
        at += 1 + size
    return ".".join(labels), at


def code(answer):
    return answer[3] & 15 if answer else None


def framed(packet):
    return len(packet).to_bytes(2) + packet


async def message(reader):
    return await reader.readexactly(int.from_bytes(await reader.readexactly(2)))


async def by_udp(packet, resolver, wait):
    """The answer of `resolver`, None when none came within `wait` seconds: a later one finds the socket closed."""
    with contextlib.suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setblocking(False)
        s.connect(RESOLVERS[resolver])
        s.send(packet)
        async with asyncio.timeout(wait):
            return await asyncio.get_running_loop().sock_recv(s, 65535)


async def by_tcp(packet, resolver, wait):
    """As `by_udp`, over a connection of the question's own."""
    with contextlib.suppress(OSError, EOFError):
        async with asyncio.timeout(wait):
            reader, writer = await asyncio.open_connection(*RESOLVERS[resolver])
            try:
                writer.write(framed(packet))
                return await message(reader)
            finally:
                writer.close()



class Keeper:
    def __init__(self):
        env = os.environ
        self.owner_ids = int(env["GW_UID"]), int(env["GW_GID"])
        pod, inner = (str(ipaddress.IPv4Address(env[key])) for key in ("GW_POD", "GW_INNER"))
        dev = {a: name for name, held in interfaces().items() for a in held}
        route = next(iter(ip("route", "show", "default")), {})
        self.net = Net(pod, inner, dev[inner], route.get("dev", "none"),
                       (route["gateway"], int(env["GW_DESKTOP"])) if "GW_DESKTOP" in env else None)
        # the way to an address by the outer interface, as `ip route` takes it
        self.outward = [word for option, key in (("via", "gateway"), ("dev", "dev")) if key in route
                        for word in (option, route[key])]
        self.started = time.time()
        mode, vpn, before = self.earlier("state.json", lambda doc: (
            _one_of("record", "enforce")(doc["mode"]), None if doc["vpn"]["state"] == "none" else "", {
                "complete": _one_of(True, False)(doc["record"]["complete"]), "since": doc["record"]["since"],
                "missed": int(doc["record"]["missed"])})) or ("enforce", None, None)
        self.known = self.earlier("names.json", dict) or {}
        self.history = self.earlier("state.json", lambda doc: History(**doc["history"]))
        self.recording = False              # whether the recorder answers: Squid is told to hand it the request
        self.owed = deque()                 # the lines whose exchange is still to be looked for, each with when it came
        self.table, self.record = Table(no_rules(mode, vpn)), Record(before)
        self.until = 0.0                    # when the kernel closes by itself
        self.seen = self.asking = self.vpn_task = None
        self.asked, self.noting = False, asyncio.Lock()
        self.squid_started = 0              # the second, which every id of web.log begins with
        self.vpn = {"state": "none" if vpn is None else "down", "dev": "", "dns": []}
        self.where = [], []                 # addresses, routes
        self.running = {}                   # a child's name -> its process
        self.logs = {}                      # where a resolver's log is read -> what reads it
        self.at_work = set()                # the tasks that wait for an answer to a DNS question
        self.dialled = {}                   # a name Squid looks up -> [addresses dialled, those last told, when]

    @property
    def rules(self):
        return self.table.rules

    # what it writes

    @contextlib.contextmanager
    def owner(self):
        """As the owner of the mounts: the container's root may not read or write another user's files."""
        os.setegid(self.owner_ids[1])
        os.seteuid(self.owner_ids[0])
        try:
            yield
        finally:
            os.seteuid(0)
            os.setegid(0)

    def earlier(self, name, take):
        """What an earlier start left in a file, None when it left nothing readable."""
        with contextlib.suppress(OSError, ValueError, KeyError, TypeError, AttributeError), self.owner():
            return take(json.loads((OUT / name).read_text()))

    def write(self, name, text):
        with self.owner():
            (OUT / f".{name}").write_text(text)
            os.replace(OUT / f".{name}", OUT / name)

    def append(self, name, rows):
        with self.owner(), open(OUT / name, "a") as f:
            f.writelines(json.dumps(row, separators=(",", ":")) + "\n" for row in rows)
            return f.tell()

    def rotate(self, name, kept):
        """Moves a log aside by rename, its `kept` last generations beside it."""
        with self.owner():
            for n in range(kept, 0, -1):
                older = OUT / (f"{name}.{n - 1}" if n > 1 else name)
                if older.exists():
                    os.replace(older, OUT / f"{name}.{n}")

    def tell(self):
        rules, now = self.rules, time.time()
        closed = None
        if rules.mode == "enforce" and now >= self.until:
            closed = NO_RULES if rules.position is None else STALE
        up = {name: "up" if ok else "down" for name, ok in
              (("resolver", RESOLVERS.keys() <= self.running.keys()),
               ("squid", listening(WEB_PORT) and listening(TLS_PORT)))}
        self.write("state.json", json.dumps({
            "v": 1, "time": now, "started": self.started,
            "ready": self.asked and rules.position is not None and set(up.values()) == {"up"},
            "applied": rules.position, "rules_time": rules.time, "mode": rules.mode, "closed": closed,
            "inner": self.net.inner, "addresses": self.where[0], "routes": self.where[1], "vpn": self.vpn, **up,
            "names": {"count": len(self.table.names), "capped": self.table.capped}, "record": self.record.state,
            "history": self.history and dataclasses.asdict(self.history)}))

    async def note(self):
        """Moves what the kernel noted since the last call into contacts.jsonl, in a process of its own: a scan of
        refused hosts leaves a hundred thousand contacts in five seconds, and the pod's DNS does not wait for them.
        What fails is still in the kernel at the next call."""
        async with self.noting:
            end, write = os.pipe()
            if not (pid := os.fork()):
                try:
                    os.write(write, json.dumps(self.noted()).encode())
                except (RuntimeError, OSError, ValueError, KeyError) as e:
                    say("contacts not read:", repr(e))
                finally:
                    os._exit(0)
            os.close(write)
            told = asyncio.Event()
            asyncio.get_running_loop().add_reader(end, told.set)
            await told.wait()
            asyncio.get_running_loop().remove_reader(end)
            if said := os.read(end, 4096):
                self.record.state, self.record.counted = json.loads(said)
            os.close(end)
            os.waitpid(pid, 0)              # noqa: ASYNC222 - it has written its word and ends

    def noted(self):
        """The file is dated by the reading of the kernel its last lines come from, new ones or none: whoever waits for
        a contact of its own knows by that date that the record holds it."""
        began = time.time()
        listed = [json.loads(line) for line in
                  nft("list set inet gw news\nlist counter inet gw missed\n").splitlines()]
        found = {kind: body for doc in listed for part in doc["nftables"] for kind, body in part.items()}
        elements = [e["concat"] for e in found["set"].get("elem", [])]
        names = {address: self.table.named(address) for _, address, *_ in elements}
        rows = self.record.lines(elements, found["counter"]["packets"], self.rules.mode, began, names)
        if self.append("contacts.jsonl", rows) > CONTACTS_BYTES:
            self.rotate("contacts.jsonl", CONTACTS_KEPT)
            self.append("contacts.jsonl", [])
        if elements:
            nft("delete element inet gw news { " + ", ".join(" . ".join(map(str, e)) for e in elements) + " }")
        with self.owner():
            os.utime(OUT / "contacts.jsonl", (began, began))
        return self.record.state, self.record.counted

    # rules

    async def look(self):
        """Loads the rules file when it changed. A bad one is refused whole and the last good one stays."""
        try:
            with self.owner():
                at = IN.stat()
                if self.seen == (seen := (at.st_ino, at.st_mtime_ns, at.st_size)):
                    return
                self.seen, text = seen, IN.read_text()
        except OSError:
            return
        try:
            await self.load(read_rules(text))
        except (ValueError, RecursionError, RuntimeError) as e:
            say("rules file refused:", e)

    async def load(self, rules):
        turned = rules.mode != self.rules.mode
        if turned:                          # what one mode noted bears its verdict, and the other notes it again
            await self.note()
        old, now = self.rules, time.time()
        fresh = alive(self.net, rules, now)
        if old.position is not None and same(old, rules):
            self.table.rules = rules
            nft(fresh)
        else:
            again = "".join(f"flush set inet gw {s}\n" for s in ("opened", "refused", "refused_addresses") if turned)
            table = Table(rules, self.table.names, unlisted=self.table.unlisted)
            if old.position is None:
                with contextlib.suppress(ValueError, KeyError, TypeError, AttributeError):
                    table.restore(self.known)
            nft(ruleset(rules, self.net, table.read, table.open) + again + fresh)
            self.table = table
            table.touched.clear()
            if rules.resolvers != old.resolvers:
                for server in rules.resolvers:      # a tunnel that takes the default route would take these questions too
                    ip("route", "replace", server, *self.outward)
                self.upstreams(PUBLIC, rules.resolvers or self.own_servers)
            self.ask()
            if (rules.vpn, rules.vpn_auth) != (old.vpn, old.vpn_auth):
                self.carry(rules.vpn, rules.vpn_auth)
        self.until = min(now, rules.time) + FRESH
        self.tell()

    # names

    def settle(self):
        """Reads both resolvers' logs to their end and loads what they changed."""
        for log, answers in self.logs.items():
            with contextlib.suppress(BlockingIOError):
                while text := os.read(log, 1 << 20):
                    answers.read(text.decode("ascii", "replace"), self.table, time.time())
        if changes := self.table.changes():
            nft(changes)

    async def answer(self, packet, put):
        """What is answered to a question, by `put` (`by_udp`, `by_tcp`); None for nothing. The client's "no such name" is not
        told where the public servers were asked too and silent: the pod asks again for a name that is slow to be found."""
        try:
            name, _ = asked_name(packet)
        except (ValueError, IndexError):
            return None
        if len(self.at_work) >= QUESTIONS:
            return None
        self.at_work.add(task := asyncio.current_task())
        try:
            first, *then = whom(self.rules, name)
            said = await put(packet, first, FIRST if then else ALONE)
            if then and (code(said) == NXDOMAIN if first == CLIENT else code(said) != NOERROR):
                other = await put(packet, *then, SECOND)
                if first == CLIENT or code(other) == NOERROR:
                    said = other
        finally:
            self.at_work.discard(task)
        self.settle()                       # dnsmasq logs an answer before it sends it
        return said

    def beside(self, work):
        """Runs `work` as a task of its own, whose fault is the gateway's."""
        task = asyncio.create_task(work)
        task.add_done_callback(lambda done: done.cancelled() or done.result())
        return task

    def from_pod(self):
        with contextlib.suppress(OSError):
            for _ in range(256):
                self.beside(self.over_udp(*self.front.recvfrom(65535)))

    async def over_udp(self, packet, peer):
        if answer := await self.answer(packet, by_udp):
            with contextlib.suppress(OSError):
                self.front.sendto(answer, peer)

    async def over_tcp(self, reader, writer):
        """The questions of one connection, one after the other, until one gets no answer."""
        with contextlib.suppress(OSError, EOFError):
            while answer := await self.answer(await asyncio.wait_for(message(reader), IDLE), by_tcp):
                writer.write(framed(answer))
                await writer.drain()
        writer.close()

    def ask(self):
        """Asks for every name again, in place of a round still going."""
        if self.asking:
            self.asking.cancel()
        self.asking = self.beside(self.round())

    async def round(self):
        window = asyncio.Semaphore(400)

        async def one(name):
            async with window:
                await self.answer(question(name), by_udp)
        while not all(listening(port, address) for address, port in RESOLVERS.values()):
            await asyncio.sleep(0.1)
        await asyncio.gather(*map(one, self.table.to_ask()))
        self.asked = True

    def upstreams(self, resolver, servers):
        """Gives a resolver other servers to ask, and asks for every name again."""
        (RUN / resolver).write_text("".join(f"server={s}\n" for s in servers))
        if proc := self.running.get(resolver):
            proc.send_signal(signal.SIGHUP)
            self.ask()

    # Squid

    def dialling(self, name):
        """What is known of a name Squid looks up: the addresses dialled, those last told, when they were told."""
        entry = self.dialled.pop(name, None) or [{}, (), 0.0]
        self.dialled[name] = entry
        if len(self.dialled) > 10_000:
            del self.dialled[next(iter(self.dialled))]
        return entry

    def dial(self, name, address):
        """Notes that the pod dialled `address` for `name`; how long Squid may still hold an answer without it.

        Squid splices a session only when the name of its hello resolves to the address dialled, and an address the
        name's DNS does not give is ordinary work (a virtual host tried on another server). Its lookups come to
        `for_squid` after the verdict on the session and are told the addresses dialled beside the name's own; it
        keeps an answer for a second of its own clock."""
        dialled, told, at = self.dialling(name)
        dialled.pop(address, None)
        dialled[address] = None
        if len(dialled) > 60:
            del dialled[next(iter(dialled))]
        return 0 if address in told else at + 2 - time.monotonic()

    def for_squid(self):
        packet, peer = self.lookups.recvfrom(4096)
        (name, at), told = asked_name(packet), ()
        if packet[at + 1:at + 3] == b"\0\1":             # an address, of IPv4
            entry = self.dialling(name)
            told = tuple({**entry[0], **dict.fromkeys(islice(self.table.names.get(name, ()), 60))})
            entry[1:] = told, time.monotonic()
        self.lookups.sendto(packet[:2] + struct.pack(">5H", 0x8580, 1, len(told), 0, 0) + packet[12:at + 5] + b"".join(
            b"\xc0\x0c\0\1\0\1\0\0\0\0\0\4" + socket.inet_aton(a) for a in told), peer)

    async def judging(self, reader, writer):
        """Answers the helper, a line for a line (the format of squid.conf's `keeper`). A refused connection is reset
        here: Squid's own reset does not follow a verdict it waited for."""
        loop = asyncio.get_running_loop()
        while line := await reader.readline():
            channel, number, port, address, to, method, mode, *said, asked = line.decode("ascii", "replace").split()
            sni, host, path = (None if word == "-" else unquote(word) for word in said)
            session, name = method == "CONNECT", said_name(method, sni, host)
            ends = (self.net.inner, TLS_PORT if to == "443" else WEB_PORT), (self.net.pod, int(port))
            if asked == "cut":                                  # the target gave no answer: neither does the gateway
                reset(*ends)
                writer.write(b"%s OK\n" % channel.encode())
                continue
            if asked == "open":
                writer.write(b"%s %s\n" % (channel.encode(), b"OK" if self.table.opened(name, address) else b"ERR"))
                continue
            if session:         # one that goes on unread, though its host has paths, was a hello or is never opened
                path = None if mode == "peek" or (to == "443" and self.table.sealed(name, address)) else ""
            verdict, reason = self.table.judge(name, address, path if session else path or "/")
            said = f"{verdict}: {reason}" if reason else verdict
            answer = f'{channel} {"ERR" if verdict == "refused" else "OK"} log="{said}"\n'.encode()
            if verdict == "refused":
                reset(*ends)
                self.enter(web_row(f"{self.squid_started}-{number}", round(time.time(), 3), verdict, reason, method,
                                   address, int(to), int(port), name, path or ""))
                writer.write(answer)
            elif session and name and (wait := self.dial(name, address)) > 0:
                loop.call_later(wait, writer.write, answer)
            else:
                if self.recording and self.rules.bump and not session:
                    answer = answer.replace(b"\n", b" recorded_=yes\n")
                writer.write(answer)

    async def web(self, reader, _):
        while line := await reader.readline():
            if row := web_line(line.decode("utf-8", "replace"), self.table.judge):
                self.enter(row)
                if self.history and row["how"] != "splice":
                    self.owed.append((time.time(), row))

    def enter(self, row):
        if self.append("web.log", [row]) > LOG_BYTES:
            self.rotate("web.log", LOGS_KEPT)

    # the recorder

    async def recorder(self):
        """Runs the recorder while the rules open every session. One that does not answer for five seconds is killed:
        Squid then goes on without it, as it does until the next one answers."""
        while True:
            await asyncio.sleep(0.5)
            if not self.rules.bump:
                self.history = None
                continue
            self.history = self.history or History(time.time())
            proc = await asyncio.create_subprocess_exec(
                "python3", "-I", str(HERE / "recorder.py"), str(OUT / "web"), stdin=subprocess.DEVNULL,
                user=self.owner_ids[0], group=self.owner_ids[1])
            self.running["recorder"] = proc
            ended = asyncio.create_task(proc.wait())
            while self.rules.bump and not ended.done():
                try:
                    since = await asyncio.wait_for(recorder_since(), 5)
                except TimeoutError:
                    proc.kill()
                    break
                except OSError:             # not up yet, or gone
                    self.recording = False
                else:
                    self.recording = True
                    self.history.start(since)
                await asyncio.wait([ended], timeout=1 if self.recording else 0.1)
            self.recording = False
            if not ended.done():
                proc.terminate()
            say("recorder ended with", await ended)
            del self.running["recorder"]

    def look_up(self):
        """Looks for the exchange of each line that came five seconds ago or before, and notes those without one."""
        with self.owner():
            while self.owed and time.time() - self.owed[0][0] > 5:
                _, row = self.owed.popleft()
                if self.history and not exchange_kept(OUT / "web" / row["id"].replace("-", "/"), row):
                    self.history.miss(row["t"])

    def authority(self):
        if not CA.exists():
            old = os.umask(0o027)
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                            "-nodes", "-days", "3650", "-subj", "/CN=MAGI gateway CA", "-keyout", f"{CA}.key",
                            "-out", f"{CA}.crt", "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
                           check=True, capture_output=True)
            CA.write_text(Path(f"{CA}.crt").read_text() + Path(f"{CA}.key").read_text())
            os.umask(old)
        self.write("ca.pem", CA.read_text().partition("-----BEGIN PRIVATE")[0])

    # the VPN

    def carry(self, name, auth):
        self.upstreams(CLIENT, ())
        if self.vpn_task:
            self.vpn_task.cancel()
        self.vpn = {"state": "down" if name else "none", "dev": "", "dns": []}
        self.vpn_task = asyncio.create_task(self.tunnel(name, auth, self.vpn_task))

    async def tunnel(self, name, auth, before):
        """Carries one VPN until cancelled, once the one before it is down."""
        if before:
            await asyncio.wait([before])
        while name:
            try:
                with self.owner():
                    files = {p.name: p.read_bytes() for p in VPN.iterdir() if p.is_file()}
                await (self.openvpn if name.endswith(".ovpn") else self.wireguard)(files, name, auth)
            except (OSError, KeyError) as e:
                say("vpn:", repr(e))
            self.disconnected()
            await asyncio.sleep(5)

    def connected(self, dns):
        self.vpn.update(state="up", dns=dns)
        self.upstreams(CLIENT, dns)

    def disconnected(self):
        """The address of the client's server leads elsewhere now, by the outer interface: nothing is asked there."""
        if self.vpn["dns"]:
            self.upstreams(CLIENT, ())
        self.vpn.update(state="down", dns=[])

    async def openvpn(self, files, name, auth):
        place = RUN / "vpn"
        place.mkdir(mode=0o700, exist_ok=True)
        for file, body in files.items():
            (place / file).write_bytes(body)
        # a configuration's own up script would look for a resolv.conf to change; the kernel's offload asks for more
        # rights than the container has where Docker maps users
        proc = await asyncio.create_subprocess_exec(
            "openvpn", "--cd", str(place), "--config", name, *(("--auth-user-pass", auth) if auth else ()),
            "--auth-retry", "nointeract", "--verb", "3", "--suppress-timestamps", "--script-security", "2",
            "--up", "/bin/true", "--down", "/bin/true", "--dns-updown", "disable", "--disable-dco",
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, limit=1 << 20)
        assert proc.stdout is not None
        try:
            dns = []
            while line := (await proc.stdout.readline()).decode("utf-8", "replace"):
                say("openvpn:", line.rstrip())
                if "PUSH_REPLY" in line:
                    dns += [a or b for a, b in PUSHED_DNS.findall(line) if a or b]
                elif "Initialization Sequence Completed" in line:
                    self.connected(list(dict.fromkeys(dns)))
                elif "process restarting" in line or "process exiting" in line:
                    dns = []
                    self.disconnected()
        finally:
            with contextlib.suppress(ProcessLookupError):
                proc.terminate()
            await proc.wait()

    async def wireguard(self, files, name, _):
        conf, dns = [], []
        for line in files[name].decode().splitlines():
            key, _, value = line.partition("=")
            if key.strip().lower() == "dns":
                dns += re.findall(r"(?<![\w.])\d+\.\d+\.\d+\.\d+(?![\w.])", value)
            else:
                conf.append(line)
        place = RUN / "wg0.conf"
        place.touch(0o600)
        place.write_text("\n".join(conf) + "\n")
        try:
            proc = await asyncio.create_subprocess_exec("wg-quick", "up", str(place), stdin=subprocess.DEVNULL)
            if await proc.wait() == 0:
                self.connected(dns)
                await asyncio.Event().wait()
        finally:
            await (await asyncio.create_subprocess_exec("wg-quick", "down", str(place))).wait()

    # running

    def number(self):
        """Gives Squid its configuration, with the second of this start: two starts are a second apart, so an id made
        of it and of Squid's own number stands on one line of the engagement alone."""
        self.squid_started = int(time.time())
        (RUN / "squid.conf").write_text(
            (HERE / "squid.conf").read_text().replace("@START@", str(self.squid_started)))

    async def child(self, name, argv, before=lambda: None, **how):
        while True:
            before()
            self.running[name] = proc = await asyncio.create_subprocess_exec(*argv, stdin=subprocess.DEVNULL, **how)
            code = await proc.wait()
            del self.running[name]
            say(name, "ended with", code)
            await asyncio.sleep(1)

    async def every(self, seconds, do):
        while True:
            await asyncio.sleep(seconds)
            if work := do():
                await work

    def watch(self):
        links = interfaces()
        tunnels = [dev for dev in links if dev not in (self.net.inner_dev, self.net.outer_dev, "lo")]
        self.vpn["dev"] = tunnels[0] if tunnels and self.vpn["state"] == "up" else ""
        out = sorted(links.keys() - {self.net.inner_dev, "lo"}, key=lambda dev: (dev != self.net.outer_dev, dev))
        self.where = ([a for dev in out for a in links[dev]],                # the outer one first, as the harness reads them
                      [[route["dst"], route["dev"]] for route in ip("route") if "dev" in route])
        self.tell()

    def tidy(self):
        self.look_up()
        self.table.expire(time.time())
        self.settle()
        if self.rules.position is not None:
            self.write("names.json", json.dumps(self.table.dump()))

    async def run(self):
        """Closes first, by the last mode it ran in and whether it carried a VPN, then opens what the rules open."""
        nft(ruleset(self.rules, self.net))
        self.tell()
        RUN.mkdir(exist_ok=True)
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft < FILES:
            resource.setrlimit(resource.RLIMIT_NOFILE, (min(FILES, hard), hard))
        self.own_servers = re.findall(r"^nameserver\s+([\d.]+)\s*$", Path("/etc/resolv.conf").read_text(), re.MULTILINE)
        self.upstreams(PUBLIC, self.own_servers)
        self.upstreams(CLIENT, ())
        self.authority()
        loop = asyncio.get_running_loop()
        self.front, self.lookups = (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2))
        self.front.bind((self.net.inner, 53))
        self.lookups.bind(("127.0.0.2", 53))
        for sock, take in ((self.front, self.from_pod), (self.lookups, self.for_squid)):
            sock.setblocking(False)
            loop.add_reader(sock, take)
        log_ends = {}
        for resolver in RESOLVERS:
            log, log_ends[resolver] = os.pipe()
            os.set_blocking(log, False)
            self.logs[log] = Answers()
            loop.add_reader(log, self.settle)
        servers = [await asyncio.start_server(self.over_tcp, self.net.inner, 53),
                   await asyncio.start_server(self.web, "127.0.0.1", LOG_PORT, limit=1 << 20),
                   await asyncio.start_unix_server(self.judging, RUN / "judge", limit=1 << 20)]
        os.chmod(RUN / "judge", 0o666)
        stop, faults = asyncio.Event(), []

        def fault(_, context):
            """A kernel that refuses a change holds rules the keeper does not know of: the gateway ends."""
            say(context.get("message"), repr(context.get("exception")))
            if isinstance(context.get("exception"), RuntimeError):
                faults.append(context["exception"])
                stop.set()
        loop.set_exception_handler(fault)
        for sign in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sign, stop.set)
        works = [
            *(self.child(resolver, [
                "dnsmasq", "--keep-in-foreground", "--conf-file=/dev/null", "--pid-file=", f"--listen-address={address}",
                "--bind-interfaces", "--no-resolv", "--no-hosts", f"--servers-file={RUN / resolver}", "--cache-size=10000",
                f"--dns-forward-max={QUESTIONS}", "--log-queries=extra", "--log-facility=-"], stderr=log_ends[resolver])
              for resolver, (address, _) in RESOLVERS.items()),
            self.child("squid", ["squid-openssl", "-N", "-d", "1", "-f", str(RUN / "squid.conf")], self.number),
            self.every(0.5, self.look), self.every(1, self.note), self.every(2, self.watch), self.every(5, self.tidy),
            self.every(ASK_EVERY, self.ask), self.recorder()]
        await self.look()
        self.ask()
        tasks = [asyncio.create_task(work) for work in works]
        ended = asyncio.create_task(stop.wait())
        await asyncio.wait([ended, *tasks], return_when=asyncio.FIRST_COMPLETED)
        if faults:
            raise faults[0]
        await self.note()
        self.tidy()
        for proc in self.running.values():
            proc.terminate()
        for server in servers:
            server.close()
        for task in tasks:
            if task.done():
                task.result()               # a work that ended did so by a fault: the gateway ends with it


if __name__ == "__main__":
    asyncio.run(Keeper().run())
