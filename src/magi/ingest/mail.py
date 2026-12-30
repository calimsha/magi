"""`mail-answers`: what the pipeline `ext-mail` was told of a domain's mail, a JSON object a line. A domain that exists gets
an inventory entry with its MX hosts, and what its records say is its facts `mail:spf`, `mail:dmarc` and `mail:dkim`. A
record nobody answered for is null in the file and no fact.

Whoever holds the zone wrote the records, so a fact is made of the words, numbers and hostnames below and of no text of
theirs. `content/families.yaml` reads how a value opens: that of an internal domain opens with `internal`, as nobody
outside gets mail in its name. A line of another shape refuses the file (ValueError)."""
from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from magi.addresses import network
from magi.state import models as M

from . import web as W
from .dnsx import MX_MAX
from .names import name_key

METHOD = "mail-records"
NAMED = 5                   # the includes, and the selectors, a fact names
_NOT_ONE = {True: "more than one record", False: "no record"}       # by whether there is any
_UNREADABLE = "unreadable record"
_POLICIES = frozenset({"none", "quarantine", "reject"})
# a term of an SPF record (RFC 7208, section 12): one that is none makes the record an error, which authorises nobody
_V4, _V6 = r"/(?:3[0-2]|[12]?\d)", r"/(?:12[0-8]|1[01]\d|[1-9]?\d)"
_TERM = re.compile(rf"[+?~-]?(?:all|(?:include|exists):.+|ip4:[\d.]+(?:{_V4})?|ip6:[\da-f.]*:[\da-f:.]*(?:{_V6})?|"
                   rf"(?:a|mx)(?::(?:%\{{[^}}]*\}}|[^/])+)?(?:{_V4})?(?:/{_V6})?|ptr(?::.+)?)|[a-z][a-z0-9_.-]*=.*", re.IGNORECASE)


def parse_mail_answers(text: str, *, source: str = "", confidence: M.Confidence = "high") -> list[dict]:
    events: list[M.MapUpsertHost | M.InventoryUpsert] = []
    for n, line in enumerate(W.json_lines(text, "mail answers"), 1):
        try:
            domain, side, state = _name(line, "mail-of"), _word(line, "asked", "inside", "outside"), _word(line, "state", "exists", "gone", "no answer")
            said = {"spf": _spf(line), "dmarc": _dmarc(line, domain), "dkim": _dkim(line, domain)}
            mx = [name for x in _records(line, "mx") or () if (name := name_key(x.rpartition(" ")[2]))]
        except ValueError as e:
            raise ValueError(f"not mail answers: line {n}: {e}") from None
        facts: list[str | M.FactSpec] = [M.FactSpec(what=f"mail:{what}", value=f"internal, {value}" if side == "inside" else value, method=METHOD)
                                         for what, value in said.items() if value]
        if facts:
            events.append(M.MapUpsertHost(host=domain, source=source, confidence=confidence, facts=facts))
        if state == "exists":
            events.append(M.InventoryUpsert(asset=domain, mx=mx[:MX_MAX], sources=[METHOD], confidence=confidence))
    return [e.model_dump(exclude={"actor"}, exclude_none=True) for e in events]


def _is_term(term: str) -> bool:
    """Whether `term` is one of an SPF record, the network it names included."""
    kind, _, named = term.lower().lstrip("+?~-").partition(":")
    return _TERM.fullmatch(term) is not None and (kind not in ("ip4", "ip6") or network(named) is not None)


def _spf(line: dict[str, Any]) -> str | None:
    """How the record ends for a sender it does not list, and whom it hands the answer to."""
    if (records := _records(line, "spf")) is None:
        return None
    if len(records) != 1:
        return _NOT_ONE[bool(records)]
    terms = [t for t in records[0].split(" ")[1:] if t]
    if not all(map(_is_term, terms)):
        return _UNREADABLE
    ends, includes = "", list[str]()
    for term in terms:
        kind, _, rest = term.lower().lstrip("+?~-").partition(":")
        if kind == "all":                       # nothing after it is read, nor a redirect before it
            ends = f"{term[0] if term[0] in '?~-' else '+'}all"
            break
        if kind == "include" and (name := name_key(rest)):
            includes.append(name)
    handed = next((t.partition("=")[2] for t in terms if t.lower().startswith("redirect=")), None)
    if not ends:
        ends = "no all" if handed is None else f"redirect {name_key(handed) or 'not told'}"
    return ends + (f", includes {_named(includes)}" if includes else "")


def _dmarc(line: dict[str, Any], domain: str) -> str | None:
    """The policy that holds for mail in the name of `domain`, and what weakens it (RFC 9989, sections 4.7 and 4.10)."""
    records, of, under = _records(line, "dmarc"), _name(line, "dmarc_of"), W.field(line, "under", str, required=True)
    if records is None:
        return None
    above = f", from {of}" if records and of != domain else ""
    if len(records) != 1:
        return _NOT_ONE[bool(records)] + above
    tags = _tags(records[0])
    asks = {tag: tags[tag].lower() for tag in ("p", "sp", "np") if tag in tags}
    if tags.get("v") != "DMARC1" or not _POLICIES.issuperset(asks.values()):
        return _UNREADABLE + above
    policy = asks.get("p", "none")
    if above:
        policy = (line["state"] == "gone" and asks.get("np")) or asks.get("sp", policy)
    said = [policy if policy == "none" or tags.get("t", "").lower() != "y" else f"testing, {policy}"]
    if policy != "none" and re.fullmatch(r"[0-9]{1,2}", part := tags.get("pct", "")):
        said.append(f"for {int(part)} percent")
    if not under:                               # below the registered domain a record speaks for its own name alone
        below = asks.get("sp", policy)
        said += [f"subdomains {below}"] if below != policy else []
        said += [f"unused names {asks['np']}"] if asks.get("np", below) != below else []
    if "mailto:" not in tags.get("rua", "").lower():
        said.append("reports to nobody")
    return ", ".join(said) + above


def _dkim(line: dict[str, Any], domain: str) -> str | None:
    """The selectors that have a key and those whose key was revoked (RFC 6376, section 3.6.1); None for neither, since
    selectors cannot be listed."""
    held: dict[bool, list[str]] = {True: [], False: []}
    asked = W.field(line, "dkim", dict, required=True)
    for name in asked:
        selector, _, of = (name_key(name) or "").rpartition("._domainkey.")
        if of != domain:
            raise ValueError("dkim holds a name that is no selector of the domain")
        keys = [tags["p"] for tags in map(_tags, _records(asked, name) or ()) if "p" in tags and tags.get("v", "DKIM1") == "DKIM1"]
        if keys:
            held[any(keys)].append(selector)
    if not any(held.values()):
        return None
    return ", ".join([f"keys {len(held[True])}", *(f"{word} {_named(names)}" for word, names in (
        ("selectors", held[True]), ("revoked", held[False])) if names)])


def _tags(record: str) -> dict[str, str]:
    """The `tag=value` parts of a DMARC or a DKIM record, by tag; none of a record that names a tag twice, which is invalid whole
    (RFC 6376, section 3.2)."""
    parts = [(tag.strip(), value.strip()) for tag, eq, value in (part.partition("=") for part in record.split(";")) if eq]
    return {tag.lower(): value for tag, value in parts} if len(dict(parts)) == len(parts) else {}


def _named(names: Sequence[str]) -> str:
    return W.list_text(names[:NAMED]) + (f" and {len(names) - NAMED} more" if len(names) > NAMED else "")


def _records(line: dict[str, Any], key: str) -> list[str] | None:
    """The records under `key`, None where nobody answered."""
    return None if W.field(line, key, list, required=True, nullable=True) is None else W.strings(line, key)


def _name(line: dict[str, Any], key: str) -> str:
    if (name := name_key(W.field(line, key, str, required=True))) is None:
        raise ValueError(f"{key} is no hostname")
    return name


def _word(line: dict[str, Any], key: str, *words: str) -> str:
    if (word := W.field(line, key, str, required=True)) not in words:
        raise ValueError(f"{key} is none of {', '.join(words)}")
    return word
