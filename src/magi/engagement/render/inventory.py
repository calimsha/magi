"""The client's inventory of the surface: every host of a seed and every target in the order of `state/rank.py`, with
what the scans recorded of it, then what the recon left. No selection cuts it and it holds no prose.

A host under no seed and no target is listed only where a run recorded more of it than its name. Of the others the
document gives the number alone, since a name found on the way may be another company's.

Nothing a session recorded stands here as a scan's. A leaked secret is told by its kind and place, never by its value. A
text is printed without a URL's query, with what reads as a secret redacted and through `scrub.Facts`: the promotion's
audit and the scrub would refuse the whole document for one page's title."""
from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Mapping
from functools import cache
from itertools import islice
from typing import TYPE_CHECKING, Final, NamedTuple

from magi.addresses import address
from magi.redaction import REDACTED_SECRET, redact_secret_text
from magi.state import families as FAM
from magi.state import lifecycle as LC
from magi.state import not_tested as NT
from magi.state import rank as RK
from magi.state import recon as RCN
from magi.state import replies as RP
from magi.state import rows as RW
from magi.state import scanned as SC

from ..endpoints import SECRET
from . import markdown as MD
from .model import Rendered
from .scrub import Facts

if TYPE_CHECKING:
    from magi.state.store import EventStore

INVENTORY = "inventory"
SHOWN = 20                           # how many facts of one part, and how many names of one list, are printed
PORTS, DETECTED, REPLIES = "Open ports", "Detected, observed and not verified", "Read in its stored replies"
SCRIPTS, OTHER, LEAKED = "What its scripts build", "Also recorded by the scans", "Leaked secrets"
LOGINS = "Ships with a default login"
WEB, CERTIFICATES, NAMES = "Web replies", "Certificates", "Named by its pages and scripts"
# The part a fact stands in, by its method, and by how its name opens where the method records several kinds.
# Any other fact stands in OTHER when a family holds it, else nowhere.
_TOLD: Final[Mapping[str | tuple[str, str], str]] = {
    "httpx": WEB, "tlsx": CERTIFICATES, ("nuclei", "nuclei"): DETECTED, ("crawl", "reply"): REPLIES,
    ("nuclei", "default-login"): LOGINS, ("jsluice", "scripts"): SCRIPTS,
    "katana": NAMES, "trufflehog": LEAKED, ("jsluice", "leaked-secret"): LEAKED}
_PARTS = tuple(dict.fromkeys((PORTS, *_TOLD.values(), OTHER)))
_WHOLE = frozenset({REPLIES, SCRIPTS, LEAKED})       # whose facts' names say no place: the value tells them apart
_SAID = frozenset({DETECTED, REPLIES, OTHER})        # whose facts are told with what their family says
# the labels of a value that are told, each as it reads; a part with no entry here tells its values whole
_LABELS: Final[Mapping[str, tuple[tuple[str, str], ...]]] = {
    WEB: (("status", "status {}"), ("title", "title {}"), ("server", "server {}"), ("tech", "technologies {}"),
              ("redirect", "redirects to {}")),
    CERTIFICATES: (("issuer", "issued by {}"), ("subject-cn", "to {}"), ("san", "names {}"), ("not-after", "valid until {}"),
                   *((flag, flag) for flag in sorted(RP.TLS_FLAGS)), ("version", "version {}")),
    DETECTED: (("name", "{}"), ("cve", "{}")), LOGINS: (("product", "{}: none tried"), ("asked", "{}: tried once")), NAMES: ()}
_HEADINGS: Final = (("wrong", "What looks wrong", "Nothing the runs recorded looks wrong."),
                    ("posture", "Weak encryption and missing headers",
                     "No weak encryption was recorded, and the hosts were not checked for missing security headers in general."))
_OWN = re.compile(r"^(?:nuclei:|default-login )")     # what opens a name for the harness's own use
# a leaked secret's state, kind and place: the script's URL where its parser knew it, else the pod's file
_LEAK = re.compile(r"((?:un)?verified) ([^:]+?)(?: \(\w+\))?: (?:.*, at (?=https?://)|.*/scripts/)?(.+)")
_RATED = re.compile(r"severity ([^,]+)|(low|medium|high|critical) |(?:un)?verified [^:(]+ \((\w+)\): ")   # how a tool rates
_QUERY = re.compile(r"(?<=\S)[?#]\S+")
_ROOT = re.compile(r"https?://[^/]+/?")


class _Told(NamedTuple):
    """One thing recorded of a host."""
    part: str
    about: str                          # a port, a URL, a template and its endpoint; the whole fact in a part of _WHOLE
    method: str
    value: str
    family: FAM.Family | None = None
    place: int = 0                      # the family's place in the table
    severity: str = ""                  # as the tool gave it, "" for a tool that gives none


def _told(facts: Iterable[Mapping], ports: Iterable[Mapping] = ()) -> dict[tuple[str, str], _Told]:
    """What `facts` and the open ones of `ports` tell, by part and subject, the last recorded of each. The root of a
    site, where a crawl starts, is no name its pages gave."""
    found = [_Told(PORTS, f"{p['port']}/{p['proto']}", "", " ".join(filter(None, map(p.get, ("service", "product", "version")))))
             for p in ports if p.get("state") == "open"]
    places = {name: n for n, name in enumerate(FAM.table())}
    for f in facts:
        method, what, value, family = f.get("method") or "", f["what"], f["value"], FAM.of(f)
        rated = _RATED.match(value)
        part = _TOLD.get(method) or _TOLD.get((method, FAM.opening(what))) or (OTHER if family else None)
        about = f"{what} {value}" if part in _WHOLE else _QUERY.sub("", what)
        if part and not (part == NAMES and _ROOT.fullmatch(about)):
            found.append(_Told(part, about, method, value, family,
                               places[family.id] if family else len(places),
                               next(filter(None, rated.groups())) if rated else ""))
    return {(t.part, t.about): t for t in found}


def _labelled(value: str) -> dict[str, str]:
    """The `label text` parts of a value whose texts hold no `, `."""
    return {label: text for label, _, text in (part.partition(" ") for part in value.split(", "))}


class _Words:
    """The ledger's text as the document prints it (the module docstring)."""

    def __init__(self, ledger: EventStore, facts: Facts) -> None:
        self._ledger, self._facts = ledger, facts
        self.shown, self._runs = cache(self._shown), ledger.terms().runs

    def _shown(self, text: str) -> str:
        text = " ".join(_QUERY.sub("", text).split())
        code = MD.code(redact_secret_text(text) if self._ledger.redacts(text) else text)
        return REDACTED_SECRET if self._ledger.literal_secret(code) else str(self._facts.cell(code, "", INVENTORY))

    def of(self, t: _Told) -> str:
        """What was observed, less what its family and its severity say."""
        if t.part == LEAKED:
            leak = _LEAK.fullmatch(t.value)
            return f"{self.shown(leak[2])}, {leak[1]}, in {self.shown(leak[3])}" if leak else SECRET
        if t.part == REPLIES:
            got = _labelled(t.value)
            urls = dict.fromkeys(_QUERY.sub("", u) for u in got["urls"].split(";"))
            many = f"replies: {got['replies']}, the first with " if got["replies"] != "1" else ""
            return f"{many}status {self.shown(got['status'])}, at {self.names([*urls])}"
        if t.part == SCRIPTS:
            return self._scripts(_labelled(t.value))
        if t.part in _LABELS:
            parts = RP.fact_parts(t.method, t.value) or _labelled(t.value)
            said = [reads.format(parts[label] and self.shown(parts[label].replace(";", ", ")))
                    for label, reads in _LABELS[t.part] if label in parts]
        else:
            rest = t.value.removeprefix(f"{t.severity} ").replace(";", ", ")
            said = [self.shown(rest)] if rest else []
        return ": ".join(filter(None, (self.shown(_OWN.sub("", t.about)), ", ".join(said))))

    def _scripts(self, got: Mapping[str, str]) -> str:
        """The counts of what a host's scripts ask for, each a floor where the reading was cut (`ingest/jsluice.py`)."""
        first, _, rest = got["hosts"].partition(" ")
        many, listed = (first, rest) if first.isdigit() else ("", got["hosts"])       # a count is left out with its name
        named = [n for n in listed.split(";") if n]
        least = "at least " if "cut" in got else ""
        more = int(many or 0) - len(named)
        hosts = f" ({self.names(named)}{f' and {more} more' if more > 0 else ''})" if named else ""
        return (f"requests to the host itself that take a parameter: {least}{got['requests']}, "
                f"its endpoints: {least}{got['endpoints']}, other hosts named: {least}{many or len(named)}{hosts}")

    def entry(self, t: _Told) -> str:
        """`t` as a line of its host's entry: what its family says, a detection of none by the tool's own class."""
        says = t.family.says if t.family else f"class {self.shown(FAM.tool_class(t.about, t.value))}"
        rated = f", severity {self.shown(t.severity)}" if t.severity else ""
        return (f"{says}: " if t.part in _SAID else "") + self.of(t) + rated

    def looks(self, pipelines: Iterable[str]) -> str:
        """What the runs of `pipelines` are called where no pipeline is named (`not_tested.Terms`)."""
        return ", ".join(dict.fromkeys(self._runs.get(p, NT.A_RUN) for p in pipelines))

    def why(self, h: RK.Host) -> str:
        """Why `h` stands where it does, and where it was found, the run called as `looks` calls it."""
        if h.found is None:
            return h.stands
        where = h.found._replace(run=h.found.run and self.looks([h.found.run]), on=h.found.on and self.shown(h.found.on))
        return f"{h.stands}; {where.said()}"

    def names(self, names: Collection[str], but: str = "") -> str:
        """The first SHOWN of `names`, the one of them `but` left out, and how many more there are."""
        first = [n for n in islice(names, SHOWN + 1) if n != but][:SHOWN]
        more = len(names) - len(first) - (but in names)
        return ", ".join(map(self.shown, first)) + (f" and {more} more" if more else "")


def _left(st: Mapping, seeds: Iterable[RCN.Seed], words: _Words) -> list[str]:
    """What the recon left, a line each, in the words a client is told a step by (`not_tested`)."""
    out = []
    for s in seeds:
        called = s.called if s.row == RW.HOSTS else words.shown(s.row)
        out += [f"- {called}: every automated run failed the same way: the tooling failed, and this is no recon."] if s.fault else []
        for x in s.missing:
            how = NT.STEP_SAID.get(x.state) or (NT.RUN_SAID[x.run.status] if x.run is not None else NT.STEP_SAID["open"])
            out.append(f"- {called}: {x.name}: {how}. Hosts it leaves unseen: {s.hosts_said([words.shown(h) for h in x.unseen])}.")
        out += [f"- {called}: {x.name}: " + (f"not asked for {', '.join(f'`{name}`' for name in g.names)}, as {g.why}:" if g.names else
                                             "no source answered for" if g.cause == "unanswered" else f"{g.why}:")
                + f" {s.hosts_said([words.shown(h) for h in g.hosts])}." for x in s.steps for g in x.silent]
        if s.unsurveyed:
            out.append(f"- {called}: not surveyed, held back or added after a run started: "
                       f"{s.hosts_said([words.shown(h) for h in s.unsurveyed])}.")
        done = LC.done(RW.find(st["coverage"], "scope_item", s.row) or {})
        out.append(f"- {called}: " + ("what the runs recorded was read." if done else "the recon is not finished."))
    return out


def document(ledger: EventStore) -> Rendered | None:
    """The inventory of `ledger` as it stands, None while it holds no asset."""
    with ledger.borrowed() as (st, mp):
        if not ledger.inventory.seen():
            return None
        seeds, ranked = RCN.recon(ledger), ledger.ranking()
        recorded, resolved, components = RK.evidence(mp), SC.addresses(mp), RW.components(mp)
    facts = Facts(st["engagement"]["slug"])
    words = _Words(ledger, facts)
    named = {own for r in st["coverage"] if (own := RW.own_host(st, r["scope_item"])) is not None}.union(*(s.hosts for s in seeds))
    ours = {h.host for n in named if (h := ranked.get(n)) is not None}
    hosts = [h for h in ranked.hosts if h.host in ours or h.host in recorded]
    unlisted = sorted(n for n in named if ranked.get(n) is None)
    addresses = {h.host: [h.host] if address(h.host) else resolved.get(h.host, []) for h in hosts}
    at: dict[str, dict[str, None]] = {}                             # an address -> the hosts that share it
    for name, its in addresses.items():
        for a in its:
            at.setdefault(a, {})[name] = None
    read: dict[str, dict[tuple[str, str], _Told]] = {}
    order: list[list[object]] = []
    sections: list[str] = []
    answering, refused = 0, sum(h.refused for h in hosts)
    met = sum(h.found is not None for h in ranked.hosts) - sum(h.found is not None for h in hosts)
    for h in hosts:
        found: dict[tuple[str, str], _Told] = {}
        for o in (on := recorded.get(h.host, ())):
            if o.at not in read:
                read[o.at] = _told(o.facts, o.ports)
            for key, t in read[o.at].items():
                if key not in found or len(t.value) >= len(found[key].value):       # the fuller account of one thing
                    found[key] = t
        by_part: dict[str, list[_Told]] = {}
        for t in found.values():
            by_part.setdefault(t.part, []).append(t)
        answers = PORTS in by_part or any(RP.web(f["what"], f["value"]) for o in on for f in o.facts)
        answering += answers
        missed, why, labels = words.looks(h.missed), words.why(h), ", ".join(x.says for x in h.labels)
        order.append([h.place, words.shown(h.host), why, missed, labels])
        sections += [f"### {words.shown(h.host)}", "", f"- Place {h.place}. {why}",
                     *([f"- Labels: {labels}"] if labels else []),
                     f"- Answers: {'yes' if answers else 'no reply was recorded'}",
                     *([f"- Not reached by: {missed}"] if missed else [])]
        sections += [f"- Address: {words.shown(a)}" + (f", shared with {words.names(at[a], h.host)}" if len(at[a]) > 1 else "")
                     for a in addresses[h.host]]
        for part in (p for p in _PARTS if p in by_part):
            told = sorted(by_part[part], key=lambda t: t.place)
            sections += [f"- {part}:", *(f"  - {words.entry(t)}" for t in told[:SHOWN]),
                         *([f"  - and {len(told) - SHOWN} more"] if len(told) > SHOWN else [])]
        sections.append("")
    # a repository's facts that point into an artifact: no session's tool can write such a pointer
    leaks = ((c["component"], _told(x for x in c.get("facts") or () if x.get("pointer"))) for c in components)
    classed = sorted(((t.place, n, t.about, name, t.family, t) for n, (name, told) in enumerate((*read.items(), *leaks))
                      for t in told.values() if t.family),
                     key=lambda row: row[:3])

    def table(heading: str) -> list[str]:
        """What stands under `heading` of the families, in their order, then in that of the hosts, and never by
        severity."""
        return MD.table(["Host", "What", "Severity", "Observed"], [
            [words.shown(name) + (f" ({words.names(at[name], name)})" if at.get(name, {name: None}) != {name: None} else ""), f.says,
             t.severity and words.shown(t.severity), words.of(t)] for _, _, _, name, f, t in classed if f.heading == heading])
    lines = ["# Inventory", "",
             (f"Hosts: {len(hosts)}, of which {answering} answered. " + (
                 f"Of these, {refused} refused every page asked of them, and what is behind was not seen. " if refused else "")
              + (f"Names found on the way that no entry of the scope names: {met}. They are not listed here and were passed to "
                 "the tester's side for a decision. " if met else "")
              + "This is what the recon observed: a detection is a "
              "scanner's match that nobody verified, and none is a finding of the assessment."), "",
             "## The hosts, in the order to look at them", "",
             ("A host stands at the first of the reasons to look at it. Its place is the one it has in the assessment's whole "
              "list, which may hold hosts that are not of this document."), "",
             *(MD.table(["Place", "Host", "Why it stands there", "Not reached by", "Labels"], order) or ["No host is recorded.", ""]),
             *([f"In no place, nothing was recorded of them: {', '.join(map(words.shown, unlisted))}.", ""] if unlisted else []),
             *(x for name, title, none in _HEADINGS for x in (f"## {title}", "", *(table(name) or [none, ""]))),
             "## Hosts", "", *(sections or ["No host is recorded.", ""]),
             "## What the recon left", "", *(_left(st, seeds, words) or ["No range, wildcard or list of hosts was surveyed."]), ""]
    return Rendered(INVENTORY, "\n".join(lines), {}, (), tuple(facts.withheld))
