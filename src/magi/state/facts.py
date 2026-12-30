"""Fact names: one key per name, the registered names, and their shapes.

A fact name has one key: lower case, with each run of spaces, underscores and dashes as one dash (`key`). A map record
writes a registered name under its canonical name, rewriting its aliases (`READ`, `ALIASES`), and every reader compares
keys. A fact under a registered name is admitted only in that name's shape (`check`), the refusal naming the values it
takes; a name outside the registry is admitted as written.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .refusal import Refused

_SEPARATORS = re.compile(r"[ _-]+")


def key(name: str) -> str:
    """A fact name's key: lower case, each run of spaces, underscores and dashes one dash."""
    return _SEPARATORS.sub("-", name.strip().lower())


@dataclass(frozen=True)
class FactName:
    """One registered fact name: the shape of its value (`version:named`: a version that may follow the name of what it
    numbers) and its aliases."""
    shape: str
    aliases: tuple[str, ...] = ()


STACK = ("language", "stack", "tech")
PRODUCT = ("service", "product", "webapp", "app", "application", "framework", "cms", "platform", "software")
READ: dict[str, FactName] = {
    "os": FactName("text"),
    "os-build": FactName("version:named"),
    "windows-build": FactName("version"),      # what a service told, with no update revision
    "kernel": FactName("version"),
    "domain": FactName("text", ("ad", "active-directory", "domain-joined")),
    **{n: FactName("text") for n in (*STACK, *PRODUCT)},
    "smb-signing": FactName("one-of:required,not required"),
    "smbv1": FactName("one-of:enabled,disabled"),
    "ldap-signing": FactName("one-of:required,not required"),
    "ldap-channel-binding": FactName("one-of:never,when supported,always,no tls cert"),
    "reach": FactName("reach"),
    "route": FactName("text"),
    "foothold.<check>": FactName("foothold"),
    "object:<type>": FactName("object"),
    "CVE-<id>": FactName("cve"),
}
ALIASES: dict[str, str] = {key(alias): name for name, f in READ.items() for alias in f.aliases}

_REACH = re.compile(r"(?:direct|unrouted|unknown|via\s+\S.*)", re.IGNORECASE)
_TEXT_MAX = 300             # a registered text names a system, a product or a route: every brief of the host prints it whole
_VERSION_MAX = 80
# per version shape, the values it takes and those a refusal shows
_VERSIONS: dict[str, tuple[re.Pattern[str], str]] = {
    "version": (re.compile(r"\d+(?:\.\d+)*"), "19045.2965"),
    "version:named": (re.compile(r"(?:[A-Za-z].*\s)?\d+(?:\.\d+)*"), "19045.2965, or after a name: Ubuntu 22.04.3")}


def name(what: str) -> str:
    """The canonical fact name a map record stores for `what`: an alias rewritten to its name, any other plain
    name under its key, and a structured one (a URL, a CVE or object fact, a parser's own key) as written."""
    k = key(what)
    if k in ALIASES:
        return ALIASES[k]
    if k in READ:
        return k
    if k.startswith("foothold."):
        return k
    if what.startswith("object:") or what[:4].upper() == "CVE-" or "://" in what or any(c in what for c in ":/\\"):
        return what
    return k


def _refuse(what: str, value: str, takes: str) -> None:
    raise Refused(f"bad fact {what}={value!r}: its value is {takes}")


def check(what: str, value: str, shown: str | None = None) -> None:
    """Refuse `what=value` when `what` is a registered name whose shape `value` does not take, naming the
    values it takes. The map admission checks `object:<type>` and `CVE-<id>` facts itself."""
    w = key(what)
    if w.startswith("foothold."):
        entry = READ["foothold.<check>"]
    elif what.startswith("object:") or what[:4].upper() == "CVE-":
        return
    else:
        entry = READ.get(w)
    if entry is None:
        return
    v = value.strip()
    shape = entry.shape
    if shape == "text":
        if not v or len(v) > _TEXT_MAX:
            _refuse(what, value, f"a non-empty text of at most {_TEXT_MAX} characters")
    elif shape in _VERSIONS:
        takes, shown_as = _VERSIONS[shape]
        if len(v) > _VERSION_MAX or not takes.fullmatch(v):
            _refuse(what, value, f"a dotted number of at most {_VERSION_MAX} characters (e.g. {shown_as})")
    elif shape.startswith("one-of:"):
        allowed = shape.removeprefix("one-of:").split(",")
        if v.lower() not in allowed:
            _refuse(what, value, "one of " + ", ".join(allowed))
    elif shape == "reach":
        if not _REACH.fullmatch(v):
            _refuse(what, value, "direct, `via <proxy>`, unrouted or unknown")
    elif shape == "foothold":
        from . import accounts as AC
        from .obligations import CHECKS, FOOTHOLD
        checks = {c for c, _ in CHECKS}
        if not w.startswith(FOOTHOLD) or w[len(FOOTHOLD):] not in checks:
            _refuse(what, value, "one of the five foothold checks: " + ", ".join(sorted(checks)))
        if AC.named(v) is None:
            _refuse(what, value, "one account name (REALM\\name, name@realm or name)")
        if shown is None or not shown.strip():
            _refuse(what, value, "the account and, after `|`, what the check showed or why it does not apply")
