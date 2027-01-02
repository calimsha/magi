"""What the run holds now, what it held and lost, and how one foothold led to the next: the one reader of both.

A *foothold* is a host, a place on it and a level. The host is the machine (`access.machines`), the place the machine itself or
one service of it. Three levels are an account's (`access.STRENGTH`); `reads`, data of the service, and `sends`, requests that
leave from there, are below no account.

Who holds what, how strongly and whether it still stands is `access.held`'s alone: no copy of a right is kept. The projection
`footholds` (`fold/footholds.py`) keeps what that cannot tell, each place and level a record ever gave, since when and on what.
What it holds that nothing standing covers (`covers`) is lost, with the reason, and so is every foothold behind a support whose
path is down. The names of a host are tied when asked, so a foothold is one whichever address or name its records used.

A session's word counts at once. It is marked as long as neither a tool showed the level for one account of the foothold nor a
finding it rests on was accepted.

docs/architecture/ledger.md (Footholds) tells what the records are."""
from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Mapping
from typing import Any, Final, Literal, NamedTuple, get_args

from magi.addresses import host_matches, network

from . import access as AC
from . import chain_links as CL
from . import models as M
from . import neutral as N
from . import reach as R
from . import rows as RW
from . import supports as SU
from . import tracks as TR
from .findings import LEAD, accepted
from .leases import PROVIDED_FOUND_ON
from .secret_gate import shown_cred
from .text import cut

FOOTHOLDS: Final = "footholds"          # the name of the projection
KEY: Final = ("host", "service", "level", "account", "realm", "finding", "link")       # under the names the record used
COLUMNS: Final = (*KEY, "first_seq", "first_ts", "cred", "row", "last_seq", "shown")       # `shown`: how many of its records are a tool's
RANK: Final[Mapping[M.Level, int]] = {level: n for level, n in AC.STRENGTH.items()}        # the levels an account holds, by strength
NO_START: Final = "start not recorded"         # the `from` of a link that left its start out
LEVEL_OF: Final[Mapping[int, M.Level]] = {n: level for level, n in AC.STRENGTH.items()}
WORDS: Final[Mapping[M.Level, str]] = {"administers": "administers", "runs": "runs commands", "logs-in": "logs in", "reads": "reads data",
                                       "sends": "sends requests"}
HOST_MAX, PLACE_MAX, ACCOUNT_MAX, SECRET_MAX, VIA_MAX = 60, 30, 40, 60, 80      # characters in a line
_NO_EFFECT: Final = (LEAD, "reject")      # the reviews of a finding that shows no effect
Standing = Literal["held", "lost", "reached", "no way in"]
STANDINGS: Final[tuple[Standing, ...]] = get_args(Standing)

Row = Mapping[str, Any]


class Foothold(NamedTuple):
    """A place the run holds or held, with the level it holds there."""
    host: str               # the machine, as `access.Machine.key` gives it
    service: str            # the service of it, "" for the machine itself
    level: M.Level


class Held(NamedTuple):
    """A foothold as it stands, or as it was lost."""
    at: Foothold
    accounts: tuple[str, ...]       # the labels of those that hold it, the oldest first; none of a level no account holds
    claimed: bool                   # a session says it, no tool showed it and no finding it rests on is accepted (`_claimed`)
    shown: M.Level | None           # of a claimed one that stands: the strongest level a tool showed of its accounts there
    doubt: bool                     # a tool was refused since with each of its accounts
    since: int                      # the position of the first record that gave it
    since_ts: str                   # … and its time
    lost: str                       # why nothing stands of it, "" while it does


class Secret(NamedTuple):
    """A secret that was used, as a step of a way."""
    credential: str


class Effect(NamedTuple):
    """What a finding shows, as a step of a way."""
    finding: str


Gain = Foothold | Secret | Effect


class Step(NamedTuple):
    """How one thing was gained: a step of a way (`way`)."""
    at: Gain
    start: Gain | None              # None: from outside where `by` is `link` or `record`, else nobody knows from where
    by: Literal["link", "record", "credential", "support", ""]  # who says the start: a link; one record that names both; code, which worked
    #                                 it out from where the credential was found or from the tunnel; "" nobody
    link: int                       # the number of the link that tells it, 0 for none
    credential: str                 # the secret used beside a start that is none, "" for none
    seq: int                        # the position of the record


def in_code(host: str) -> bool:
    """Whether the end of a link names a repository by its path: a place read in the code, which the run does not hold."""
    return "/" in host


def given(ev: M.LoginSeen | M.ChainLink) -> list[tuple[Any, ...]]:
    """What record `ev` gives, each as its `KEY`. A login that gives no right (`access.rights`) gives no foothold, and a link gives
    the levels that no account holds: the login recorded with it gives the others."""
    if isinstance(ev, M.ChainLink):
        if not isinstance(end := ev.end, M.LinkEnd) or end.level in RANK or ev.status == "failed" or in_code(end.host):
            return []
        return [(AC.host_key(end.host), end.service, end.level, "", "", ev.finding or "", CL.key_of((ev.from_, ev.to, ev.via)))]
    link = CL.key_of(ev.link) if ev.link else ""
    return [(host, service if place == AC.SERVICE else "", LEVEL_OF[strength], account, realm, ev.finding or "", link)
            for (account, realm, host, service, _, place), answer in AC.observed(ev)
            if (strength := AC.right(answer)) and (ev.cred or ev.basis == AC.WORD or strength == AC.ADMINISTERS)]


def covers(a: Foothold, b: Foothold) -> bool:
    """Whether who holds `a` holds `b` too, the one comparison of two footholds. The administration of a machine covers all there
    is on it. At one place administering covers running commands, and that covers logging in."""
    return a.host == b.host and (a[1:] == ("", "administers") or a.service == b.service and (
        a.level == b.level or a.level in RANK and b.level in RANK and RANK[a.level] > RANK[b.level]))


def _rows(mp: Mapping, hosts: Collection[str] | None = None) -> list[Row]:
    """The rows of the projection, the oldest first, of every host or of those recorded as one of `hosts`; none for a plain map."""
    return mp.tables.footholds(lambda view: view.rows(hosts)) if isinstance(mp, RW.MapView) else []


def _void(st: Mapping, rows: Iterable[Row]) -> dict[str, str]:
    """What `rows` rest on and does not stand, each with why: a finding a review rejected, a link that was taken back."""
    rests = {(r["finding"], r["link"]) for r in rows}
    return {**{f: f"{f} was rejected" for f, _ in rests if f and (RW.find(st["findings"], "id", f) or {}).get("review") == "reject"},
            **{key: f"link {n} was taken back" for key, n in CL.taken_back(st, {link for _, link in rests} - {""}).items()}}


def _counting(st: Mapping, mp: Mapping, rows: list[Row]) -> list[tuple[Foothold, Row]]:
    """Those of `rows` whose record stands, each with its foothold: a wrong word counts for nothing that is told of before."""
    void, at = _void(st, rows), AC.machines(st, mp, {r["host"] for r in rows})
    return [(Foothold(at[r["host"]].key, r["service"], r["level"]), r) for r in rows if r["finding"] not in void and r["link"] not in void]


def news(st: Mapping, mp: Mapping, view: Any, keys: Collection[tuple[Any, ...]]) -> list[M.Gained]:
    """What of `keys` (`given`), a record not written yet, no record before gave: a foothold that none covers, and at one that is held
    already an account of a domain of the directory that had as much nowhere at that place. `view`: of the projection."""
    at = AC.machines(st, mp, {k[0] for k in keys})
    had = _counting(st, mp, view.rows({n for m in at.values() for n in m.called})) if at else []
    domains, out = {d["domain"] for d in st.get("directory") or ()}, dict[tuple, M.Gained]()
    for host, service, level, account, realm, *_ in keys:
        f, domain = Foothold(at[host].key, service, level), AC.domain_of(st, realm) if realm else ""
        over = [r for g, r in had if covers(g, f)]
        if not over:
            out.setdefault(f, M.Gained(host=f.host, service=service, level=level))
        elif account and domain in domains and not any(
                r["account"].casefold() == account.casefold() and AC.domain_of(st, r["realm"]) == domain for r in over):
            out.setdefault((f, account.casefold(), domain), M.Gained(host=f.host, service=service, level=level, account=AC.account_label(
                {"account": account, "realm": domain, "host": f.host})))
    return [*out.values()]


def end_text(end: M.End | str | None) -> str:
    """An end of a link as its `from` or `to` has it: equal fields give equal text. A secret and an effect are told by their
    reference and id, since a title changes and the text is the link's identity."""
    if isinstance(end, M.SecretEnd):
        return f"credential {end.credential}"
    if isinstance(end, M.EffectEnd):
        return f"finding {end.finding}"
    if not isinstance(end, M.LinkEnd):
        return end or NO_START
    return " ".join(filter(None, (end.host, end.service, f"as {end.account}" if end.account else "", f"({WORDS[end.level]})")))


def _sources(mp: Mapping, creds: Collection[str]) -> Mapping[str, str]:
    """Each credential up the chains of `creds` with what it was derived from; none for a plain map."""
    return mp.tables.derived(creds) if creds and isinstance(mp, RW.MapView) else {}


def _secret(st: Mapping, sources: Mapping[str, str], ref: str) -> Secret:
    """The secret recorded as `ref`. A session is its account: a token or a ticket that derives (`sources`) from a credential of the
    same user, or that names none, is that credential."""
    seen = set[str]()
    while ref not in seen and (c := RW.find(st["cred_approvals"], "cred", ref)) is not None:
        seen.add(ref)
        source = c.get("session_of") or (sources.get(ref) if c.get("type") in ("token", "ticket") else None)
        of = RW.find(st["cred_approvals"], "cred", source or "")
        if of is not None and (not c.get("username") or c["username"].casefold() == (of.get("username") or "").casefold()):
            ref = of["cred"]
    return Secret(ref)


def _reading(st: Mapping, mp: Mapping, ends: Collection[Mapping]) -> Callable[[Mapping], Gain]:
    """What each of `ends`, ends of links as their rows keep them, stands for. Their machines are read in one question."""
    at = AC.machines(st, mp, {AC.host_key(h) for e in ends if (h := e.get("host")) and not in_code(h)})
    sources = _sources(mp, [c for e in ends if (c := e.get("credential"))])

    def read(e: Mapping) -> Gain:
        if e.get("credential"):
            return _secret(st, sources, e["credential"])
        if e.get("finding"):
            return Effect(e["finding"])
        return Foothold(h if in_code(h := e["host"]) else at[AC.host_key(h)].key, e.get("service") or "", e["level"])
    return read


def gain(st: Mapping, mp: Mapping, end: M.End) -> Gain:
    """What `end` of a link stands for."""
    return _reading(st, mp, (e := end.model_dump(),))(e)


def gain_text(g: Gain) -> str:
    """A step's end as a text names it, as `end_text` does the end of a link."""
    if isinstance(g, Secret):
        return f"credential {shown_cred({'cred': g.credential})[0]}"
    return f"finding {g.finding}" if isinstance(g, Effect) else " ".join(filter(None, (g.host, place_text(g), f"({WORDS[g.level]})")))


def _unrecorded(st: Mapping, end: M.End) -> str | None:
    """Why a link may not name `end`: no host alone, no credential recorded, or no finding that stands."""
    if isinstance(end, M.LinkEnd):
        return None if in_code(end.host) or AC.host_key(end.host) == end.host else (
            f"{end.host!r} is no host alone: name the host, and the service in `service`")
    if isinstance(end, M.SecretEnd):
        return None if RW.find(st["cred_approvals"], "cred", end.credential) is not None else (
            f"no credential {shown_cred({'cred': end.credential})[0]}: record it first (record_cred)")
    return None if (RW.find(st["findings"], "id", end.finding) or {"review": "lead"}).get("review") not in _NO_EFFECT else (
        f"{end.finding} is no finding that stands: an effect is named by the id a finding's record reply gave (record_finding)")


def _never_held(st: Mapping, mp: Mapping, view: Any, start: M.LinkEnd) -> str | None:
    """Why no link may start at `start`: no record that stands gave the run that foothold or one that covers it."""
    if in_code(key := start.host):
        ends = CL.ended(st)
        had = [Foothold(key, e.get("service") or "", e["level"]) for _, x in CL.crossed(st)
               if (e := (ends.get(CL.ends(x)) or {}).get("end") or {}).get("host") == key]
    else:
        m = AC.machines(st, mp, (key,))[key]
        key, had = m.key, [f for f, _ in _counting(st, mp, view.rows(m.called))]
    if any(covers(f, Foothold(key, start.service, start.level)) for f in had):
        return None
    on = "; ".join(dict.fromkeys(f"{place_text(f)} {WORDS[f.level]}".strip() for f in had)) or "nothing"
    return (f"the run never held `start`, {end_text(start)}: on {key} it holds {on}. Record first how that start was gained, with a link "
            "that ends there, or leave `start` out")


def link_refusal(st: Mapping, mp: Mapping, view: Any, start: M.End | str | None, end: M.End) -> str | None:
    """Why no link may go from `start` to `end`: one of them is not recorded, the run never held the foothold it starts at, or both are
    one thing, where two footholds name no second account. `view`: of the projection."""
    said = [x for x in (start, end) if x is not None and not isinstance(x, str)]
    if (why := next(filter(None, (_unrecorded(st, x) for x in said)), None)) is not None or len(said) < 2:
        return why
    first, last = said
    if isinstance(first, M.LinkEnd):
        if (why := _never_held(st, mp, view, first)) is not None:
            return why
        if isinstance(last, M.LinkEnd) and first.account and last.account and first.account.casefold() != last.account.casefold():
            return None
    return None if gain(st, mp, first) != gain(st, mp, last) else (
        f"both ends are {end_text(end)}, which the run holds already: say what changed, or name on each end the account, where the link "
        "tells how the second was gained")


def _label(st: Mapping, r: Row, host: str, names: Collection[str]) -> str:
    """The account of row `r` on machine `host`, which goes by `names`, as a text names it."""
    if not r["account"]:
        return shown_cred({"cred": r["cred"]})[0] if r["cred"] else "account not recorded"
    realm = host if r["realm"] in names else AC.domain_of(st, r["realm"])
    return AC.account_label({"account": r["account"], "realm": realm, "host": host})


def _of_right(r: AC.Right) -> tuple[Foothold, str]:
    return (Foothold(r.host, r.service if r.place == AC.SERVICE else "", LEVEL_OF[r.strength]),
            AC.account_label(r._asdict()) if r.account else shown_cred({"cred": r.creds[0]})[0])


def _why(r: Row, barred: Collection[str], void: Mapping[str, str]) -> str:
    """Why what row `r` gave stands no more."""
    if (why := void.get(r["finding"]) or void.get(r["link"])) is not None:
        return why
    if r["cred"] in barred:
        return f"credential {cut(shown_cred({'cred': r['cred']})[0], SECRET_MAX)} is denied"
    return "a session says it holds no more"


def held(st: Mapping, mp: Mapping, hosts: Collection[str] | None = None) -> list[Held]:
    """Each foothold of the run, those that stand and those it lost, the oldest first: on every host, or on the machines that `hosts`
    name, by any name or address of them. Two accounts with one level at one place are one foothold that lists both, and an
    account is listed at the strongest level it has there. A lost one is told once nothing that stands covers it."""
    names = None if hosts is None else set[str]().union(*(m.called for m in AC.machines(st, mp, map(AC.host_key, hosts)).values()))
    rights = AC.held(st, mp) if names is None else dict.fromkeys(r for of in AC.held_at(st, mp, hosts or ()).values() for r in of)
    rows = _rows(mp, names)
    at, of = AC.machines(st, mp, {r["host"] for r in rows}), dict[Foothold, dict[str, AC.Right]]()
    called, labels = {n: m.called for n, m in at.items()}, dict[str, str]()     # an account is one in any case
    for r in rights:
        f, who = _of_right(r)
        of.setdefault(f, {})[labels.setdefault(who.casefold(), who)] = r
    gave: dict[Foothold, dict[str, list[Row]]] = {}
    for r in rows:
        f = Foothold(host := at[r["host"]].key, r["service"], r["level"])
        who = _label(st, r, host, called[r["host"]])
        gave.setdefault(f, {}).setdefault(labels.setdefault(who.casefold(), who), []).append(r)
    void = _void(st, rows)
    out = [_standing(st, mp, f, whose, gave.get(f, {}), void) for f, whose in of.items()]
    for f, whose in gave.items():
        if f.level not in RANK and (on := [r for rs in whose.values() for r in rs if r["finding"] not in void and r["link"] not in void]):
            out.append(Held(f, (), _claimed(st, on, void), None, False, on[0]["first_seq"], on[0]["first_ts"], _cut_off(st, mp, f.host)))
    return sorted([*out, *_lost(st, mp, {h.at for h in out}, gave, void)], key=lambda h: h.since)


def _cut_off(st: Mapping, mp: Mapping, host: str) -> str:
    return f"{su} is down" if (su := SU.down(st, mp, host)) is not None else ""


def _claimed(st: Mapping, rows: Iterable[Row], void: Mapping[str, str]) -> bool:
    """Whether sessions alone say what `rows` gave, read alike of what stands and of what was lost: no tool showed it, and no finding
    that it rests on is accepted, where the link that names the finding stands."""
    return not any(r["shown"] or r["finding"] and r["link"] not in void and accepted(RW.find(st["findings"], "id", r["finding"]) or {}) for r in rows)


def _standing(st: Mapping, mp: Mapping, f: Foothold, whose: Mapping[str, AC.Right], gave: Mapping[str, list[Row]],
              void: Mapping[str, str]) -> Held:
    """Foothold `f`, which the accounts `whose` hold. `gave`: the records of it, by account."""
    rows = sorted((r for who in whose for r in gave.get(who, ())), key=lambda r: r["first_seq"])
    claimed = _claimed(st, rows, void)
    shown = max(r.shown for r in whose.values())
    return Held(f, (*whose,), claimed, LEVEL_OF.get(shown) if claimed else None, all(r.doubt for r in whose.values()),
                rows[0]["first_seq"] if rows else 0, rows[0]["first_ts"] if rows else "",
                _cut_off(st, mp, f.host))


def _lost(st: Mapping, mp: Mapping, stand: Iterable[Foothold], gave: Mapping[Foothold, Mapping[str, list[Row]]],
          void: Mapping[str, str]) -> list[Held]:
    """What the records `gave`, by foothold and account, that nothing of `stand` covers: each account at the strongest level it had
    at a place, with the reason of its last record."""
    on: dict[str, list[Foothold]] = {}
    for f in stand:
        on.setdefault(f.host, []).append(f)
    gone = {f: of for f, of in gave.items() if not any(covers(s, f) for s in on.get(f.host, ()))}
    out, barred = list[Held](), AC.denied(st, mp, {r["cred"] for of in gone.values() for rows in of.values() for r in rows} - {""})
    for f, of in gone.items():
        whose = {who: rows for who, rows in of.items() if not any(covers(g, f) and g != f and who in gone[g] for g in gone if g.host == f.host)}
        if rows := sorted((r for rows in whose.values() for r in rows), key=lambda r: r["first_seq"]):
            out.append(Held(f, (*whose,) if f.level in RANK else (), _claimed(st, rows, void), None, False, rows[0]["first_seq"], rows[0]["first_ts"],
                            _why(max(rows, key=lambda r: r["last_seq"]), barred, void)))
    return out


class _Link(NamedTuple):
    """A standing link that names its end."""
    n: int
    at: Gain
    start: Gain | Literal["outside"] | None
    secret: Secret | None
    seq: int


class Ways:
    """How each thing the run gained was gained. `every` is the steps, in the order of the records: every standing link that names its
    end, each foothold that no link leads to and none before it covers, each secret that one of these used and each effect one starts
    at. A link's start is the recorded one. One left out is joined where a record names both ends, else worked out as what the run held
    by then, so nothing gained later changes it."""

    def __init__(self, st: Mapping, mp: Mapping) -> None:
        self.st, self.mp, self._keys, ends = st, mp, dict[str, str](), CL.ended(st)
        self._found = mp.tables.footholds(lambda view: view.found()) if isinstance(mp, RW.MapView) else {}
        self._sources = _sources(mp, [c["cred"] for c in st["cred_approvals"]])
        self._first: dict[Foothold, Row] = {}               # each foothold that none before it covers, by the record that first gave it
        self._on: dict[str, list[Foothold]] = {}            # … by its host
        self._proves: dict[str, Gain] = {}                  # a finding -> the first foothold or link's end that a record rests on it
        told: dict[str, int] = {}                           # a link -> the position of the right recorded with it
        for f, r in _counting(st, mp, _rows(mp)):
            on = self._on.setdefault(f.host, [])
            if not any(covers(g, f) for g in on):
                on.append(f)
                self._first[f] = r
            told.setdefault(r["link"], r["first_seq"])
            self._proves.setdefault(r["finding"], f)
        read = _reading(st, mp, [e for x in ends.values() for e in (x["end"], x.get("start")) if e])
        self._links: list[_Link] = []
        for n, x in CL.crossed(st):
            if (e := ends.get(CL.ends(x))) is not None:
                start = "outside" if e.get("outside") else read(e["start"]) if e.get("start") else None
                at = read(e["end"])
                self._links.append(_Link(n, at, start, self._secret(x.get("credential")), told.get(CL.key_of(CL.ends(x))) or self._seq(at)))
                self._proves.setdefault(x.get("finding") or "", at)
        self._files: dict[str | None, list[str]] = {}       # a file -> the findings that rest on it
        for f in st["findings"]:
            if f.get("review") not in _NO_EFFECT:
                for path in {f.get("container_artifact") or "", (f.get("proof") or {}).get("ref") or ""}:
                    self._files.setdefault(RW.pod_key(path), []).append(f["id"])
        self.every = self._steps()

    def _secret(self, ref: str | None) -> Secret | None:
        return _secret(self.st, self._sources, ref) if ref else None

    def _key(self, host: str) -> str:
        if host not in self._keys:
            self._keys[host] = AC.machines(self.st, self.mp, (host,))[host].key if host else ""
        return self._keys[host]

    def _seq(self, g: Gain) -> int:
        """The position of the record that first gave `g`, 0 where the ledger's state keeps none."""
        if isinstance(g, Foothold):
            return next((self._first[f]["first_seq"] for f in self._on.get(g.host, ()) if covers(f, g)), 0)
        return self._found.get(g.credential, ("", 0))[1] if isinstance(g, Secret) else 0

    def one(self, g: Gain) -> Gain:
        """`g`, or where it is the effect of a finding that a right or a link names, what that gave: the two are one step."""
        return self._proves.get(g.finding, g) if isinstance(g, Effect) else g

    def strongest_on(self, host: str, upto: int) -> Foothold | None:
        """The strongest foothold of the run on `host`, by any name of it, by position `upto`."""
        return max((f for f in self._on.get(self._key(host), ()) if self._first[f]["first_seq"] <= upto),
                   key=lambda f: (*_strength(f), -self._first[f]["first_seq"]), default=None)

    def _through(self, g: Gain, seq: int) -> Foothold | None:
        """The foothold, held before position `seq`, on a host where the support stands that carries `g`: of several supports the one
        with the smallest network."""
        if not isinstance(g, Foothold):
            return None
        on = RW.on_addresses(self.st, self.mp, g.host)
        carry = [(net.prefixlen, s["stands_on"]) for s in self.st.get(SU.SECTION) or () for text in s["nets"]
                 if any(host_matches(a, text) for a in on) and (net := network(text)) is not None]
        hosts = map(AC.host_key, max(carry, key=lambda c: c[0])[1] if carry else ())
        return next((f for h in hosts if self._key(h) != g.host and (f := self.strongest_on(h, seq - 1)) is not None), None)

    def _from_record(self, s: Secret) -> Step:
        """The step into secret `s` that no link tells."""
        c, (host, seq) = RW.find(self.st["cred_approvals"], "cred", s.credential) or {}, self._found.get(s.credential, ("", 0))
        if c.get("found_on") == PROVIDED_FOUND_ON:
            return Step(s, None, "record", 0, "", seq)
        if (of := self._secret(self._sources.get(s.credential))) not in (None, s):
            return Step(s, of, "record", 0, "", seq)
        for finding in self._files.get(RW.pod_key(s.credential) or "", ()):
            start = self.one(Effect(finding))
            by = next((self._first[f] for f in self._on.get(start.host, ()) if covers(f, start)), None) if isinstance(start, Foothold) else None
            if by is None or self._secret(by["cred"]) != s:         # one that shows nothing but the login with the secret is no start of it
                return Step(s, start, "record", 0, "", seq)
        used = (x.start for x in self._links if x.secret == s and isinstance(x.start, Foothold) and host and x.start.host == self._key(host))
        start = next(used, None) or self.strongest_on(host, seq)
        return Step(s, start, "credential" if start is not None else "", 0, "", seq)

    def _into(self, at: Gain, seq: int, used: Secret | None, link: int = 0, start: Gain | Literal["outside"] | None = None) -> Step:
        """The step into `at`, a foothold or what link number `link` ends at. `used`: the secret; `start`: as the link records it."""
        used = None if used == at else used
        if start is not None and (start == "outside" or self.one(start) != at):
            start = None if start == "outside" else self.one(start)
            return Step(at, start, "link", link, used.credential if used is not None and used != start else "", seq)
        through = self._through(at, seq)
        if used is not None and (through is None or any(x.at == used for x in self._links) or self._from_record(used).by):
            return Step(at, used, "record", link, "", seq)
        return Step(at, through, "support" if through is not None else "", link, used.credential if used is not None else "", seq)

    def _steps(self) -> list[Step]:
        out = [self._into(x.at, x.seq, x.secret, x.n, x.start) for x in self._links]
        have = {s.at for s in out}
        out += [self._into(f, r["first_seq"], self._secret(r["cred"])) for f, r in self._first.items() if f not in have]
        left = [*out]
        while left:
            s = left.pop()
            for g in (s.start, Secret(s.credential) if s.credential else None):
                if g is None or isinstance(g, Foothold) or g in have:
                    continue
                new = self._from_record(g) if isinstance(g, Secret) else Step(g, None, "", 0, "", 0)
                if g == s.start or new.by:              # beside a recorded start, a secret is a step where its own start is known
                    have.add(g)
                    out.append(new)
                    left.append(new)
        return sorted(out, key=lambda s: (s.seq, s.link))

    def way(self, to: Gain) -> list[Step]:
        """The steps that led to `to`, the first one first and the last its own, back to the outside or to a start that nobody knows: of
        each thing its earliest step, one that a link tells before the others. Where no step gave a foothold exactly, the step
        into one that covers it stands for it."""
        out, seen, at = list[Step](), set[Gain](), self.one(to)
        while at is not None and at not in seen:
            seen.add(at)
            into = [s for s in self.every if s.at == at] or [
                s for s in self.every if isinstance(at, Foothold) and isinstance(s.at, Foothold) and covers(s.at, at)]
            out.append(min(into, key=lambda s: s.by != "link", default=Step(at, None, "", 0, "", 0)))
            at = out[-1].start
        return out[::-1]


def steps(st: Mapping, mp: Mapping) -> list[Step]:
    return Ways(st, mp).every


def way(st: Mapping, mp: Mapping, to: Gain) -> list[Step]:
    return Ways(st, mp).way(to)


class Leg(NamedTuple):
    """An access of a way, with what led to it from the access before."""
    at: Foothold
    secret: str             # the reference of the secret it used, "" for none
    effect: str             # the finding whose effect it came from, "" for none
    link: int               # the number of the link that tells it, 0 for none
    start: str              # what a text says of its start where no record joins it to the access before, "" where one does


def legs(way: Iterable[Step]) -> list[Leg]:
    """The accesses of `way`, the first one first."""
    out, secret, effect, start = list[Leg](), "", "", ""
    for s in way:
        start = start or (("from outside" if s.by else NO_START) if s.start is None else "worked out" if s.by in ("credential", "support") else "")
        if isinstance(s.at, Foothold):
            out.append(Leg(s.at, s.credential or secret, effect, s.link, start))
            secret = effect = start = ""
        elif isinstance(s.at, Secret):
            secret = s.at.credential
        else:
            effect = s.at.finding
    return out


def at_words(f: Foothold) -> str:
    """Foothold `f` in a line: the host, the place and the level."""
    return " ".join(filter(None, (cut(f.host, HOST_MAX), place_text(f), WORDS[f.level])))


def news_text(g: Mapping) -> str:
    """An entry of a record's `gained` (`models.Gained`) as a line names it."""
    return at_words(Foothold(g["host"], g.get("service") or "", g["level"])) + (f" as {cut(g['account'], ACCOUNT_MAX)}" if g.get("account") else "")


def leg_words(st: Mapping, x: Leg, *, via: bool) -> str:
    """Access `x` of a way in a line, with the secret it used or else the effect it came from and, with `via`, the technique its link
    names. An effect is told by its finding's category, since a title is a worker's words."""
    f = RW.find(st["findings"], "id", x.effect) or {}
    by = (f", with {cut(shown_cred({'cred': x.secret})[0], SECRET_MAX)}" if x.secret else
          f", from {x.effect} ({N.category(f.get('title'), f.get('scope_item'))})" if x.effect else "")
    told = f": {cut(st['attack_chain'][x.link - 1]['via'], VIA_MAX)}" if via and x.link else ""
    return at_words(x.at) + by + told + (f" ({x.start})" if x.start else "")


def sorted_hosts(st: dict, mp: Mapping, hosts: Collection[str]) -> dict[str, Standing]:
    """Where the run stands with each of `hosts`, rows or hosts by any name, a machine once under the first name given: `held` while a
    foothold on it stands, `lost` where it held one and none stands, `reached` where a port of it is open on the map or its
    reach is positive, else `no way in`."""
    named: dict[str, str] = {}
    at = AC.machines(st, mp, {AC.host_key(TR.host_of(h)) for h in hosts})
    for h in hosts:
        if (m := at.get(AC.host_key(TR.host_of(h)))) is not None:
            named.setdefault(m.key, h)
    had = [(h.at.host, h.lost) for h in (held(st, mp, named.keys()) if named else ())]
    stands, was = {host for host, lost in had if not lost}, {host for host, _ in had}
    mapped = RW.machines(st, mp, named.values())

    def standing(key: str, h: str) -> Standing:
        if key in was:
            return "held" if key in stands else "lost"
        return "reached" if RW.open_ports(mapped[h]) or R.current(st, mp, next(iter(mapped[h]), None), h).positive else "no way in"
    return {h: standing(key, h) for key, h in named.items()}


def place_text(f: Foothold) -> str:
    """Where foothold `f` is, on its host: a service by its label, "" for the machine itself."""
    return cut(AC.service_label(f.service), PLACE_MAX) if f.service else ""


def words(h: Held, most: int) -> str:
    """Foothold `h` without its host: the place, the level with its marks, at most `most` accounts and, of a lost one, why."""
    marks = [", session says" + (f" (a tool showed {WORDS[h.shown]})" if h.shown else "")] if h.claimed else []
    who = ", ".join(cut(a, ACCOUNT_MAX) for a in h.accounts[:most]) + (f" (+{len(h.accounts) - most} more)" if len(h.accounts) > most else "")
    return ("lost: " if h.lost else "") + (f"{place} " if (place := place_text(h.at)) else "") + WORDS[h.at.level] + "".join(
        marks + [", in doubt"] * h.doubt) + (f": {who}" if who else "") + (f" ({h.lost})" if h.lost else "")


def _strength(f: Foothold) -> tuple[bool, int]:
    """The one order of the footholds of a host: the machine before a service of it, then by level."""
    return not f.service, RANK.get(f.level, 0)


def strongest(of: Iterable[Held]) -> list[Held]:
    """`of` as a list of one host's footholds tells them: what stands first, and of both the strongest first."""
    return sorted(of, key=lambda h: (not h.lost, *_strength(h.at)), reverse=True)
