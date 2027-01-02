"""The products a host runs, as its map entries hold them: the one reading that the checklist scan opens a product's steps
by (`of`) and that tells which hosts run a product looked up (`run`, `run_by`)."""
from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Mapping, Sequence
from typing import NamedTuple

from . import facets as FC
from . import facts as FT
from . import placement as PL
from . import rows as RW
from . import triggers as TG

# one exact version: a token that does not restart on its own first number after a hyphen (`3.5-3.10`, a range), then at
# most a packager's name and its revision (`8.2p1 Ubuntu 4ubuntu0.5`)
_EXACT = re.compile(r"(?!\S*?(?<![\d.])(\d+)\.\d\S*?-\1\.\d)"
                    r"(?:\d+:)?[^\d\s]*\d+\.\d+\S*(?: [A-Za-z]+ (?!\d+\.\d)\d\S*)?")
# the token a product's version starts in, and the slash that joins its name to the version's number there, if any
_VERSION_AT = re.compile(r"(?<!\S)(?:\d+:)?[^\d\s]*?(?P<join>/?)\d+\.\d")
_QUALIFIER = re.compile(r"\([^)]*\)")
_REPEATED = re.compile(r"(?<!\S)(\S+)(?:\s+\1)+(?!\S)")


class Build(NamedTuple):
    """How a fact that names the host's OS or kernel version becomes a product to research. The build number a value of
    `form` holds is the key, and `unrevised` is added to the words when the value shows no revision."""
    prefix: str
    words: str
    form: re.Pattern[str] | None = None
    unrevised: str = ""


BUILDS: dict[str, Build] = {
    "os-build": Build("os", "os build", TG.WINDOWS_BUILD, ", update revision unknown: remote exploits only"),
    "windows-build": Build("os", "os build", TG.WINDOWS_BUILD, ", update revision unknown: remote exploits only"),
    "kernel": Build("linux kernel", "linux kernel")}


def of(hosts: Iterable[Mapping]) -> dict[str, str]:
    """Each product to research on `hosts`, key -> words: a product at an exact version, unless that version only
    repeats the host's OS build, and the host's latest OS and kernel builds."""
    out: dict[str, str] = {}
    builds: dict[str, str] = {}
    for h in hosts:
        facts = h.get("facts") or ()
        latest = {f["what"]: str(f["value"]) for f in facts if f.get("what") in BUILDS and f.get("value")}
        own, said = None, set[str]()                # the number of the host's build, and the prefixes a fact gave already
        for what in (w for w in BUILDS if w in latest):
            b, value = BUILDS[what], latest[what]
            if b.prefix in said:
                continue
            said.add(b.prefix)
            key, limit = value.lower(), ""
            if b.form is not None and (m := b.form.fullmatch(value)):
                own, key, limit = m["build"], m["key"], "" if m["revision"] else b.unrevised
            builds.setdefault(f"{b.prefix} {key}", f"{b.words} {value}{limit}")
        held = [(f"{p['product']} {p['version']}", _unqualified(p["version"])) for p in RW.open_ports([h])
                if p.get("product") and p.get("version")]
        for f in facts:
            value = _unqualified(f.get("value"))
            if FT.key(f.get("what") or "") in FT.PRODUCT and (at := _VERSION_AT.search(value)):
                held.append((" ".join(f["value"].split()), value[at.start():]))
        for name, version in held:
            if _EXACT.fullmatch(version) and own not in re.findall(r"\d+", version):
                out.setdefault(_product_key(name), name)
    return out | builds


def _product_key(words: str) -> str:
    """One key for the spellings of a product at its version, such as `nginx/1.26.2` and `nginx 1.26.2`. A parenthesised
    qualifier stays in the key, but the version is not looked for in it."""
    key = words.lower()
    at = _VERSION_AT.search(_QUALIFIER.sub(lambda q: " " * len(q[0]), key))
    if at and at["join"]:
        key = f"{key[:at.start('join')]} {key[at.end('join'):]}"
    return _REPEATED.sub(r"\1", key)


def _unqualified(words: object) -> str:
    return " ".join(_QUALIFIER.sub(" ", str(words or "")).split())


def run(hosts: Iterable[Mapping]) -> list[str]:
    """The products of `hosts`, map entries of one host, each by the key its step keeps."""
    return [FC.subject_key(key, words) for key, words in of(hosts).items()]


def run_by(st: Mapping, mp: Mapping, rows: Collection[str]) -> Mapping[str, Sequence[str]]:
    """`run` for each of `rows`. A ledger's map keeps the answer for the rows asked last until one of its hosts, their
    addresses or a row changes."""
    def read() -> dict[str, list[str]]:
        return {si: run(hosts) for si, hosts in RW.machines(st, mp, rows).items()}
    return (mp.tables.kept("products", frozenset(rows), read, frozenset({"hosts", "coverage", PL.ADDRESSES}))
            if isinstance(mp, RW.MapView) else read())
