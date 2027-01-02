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

from collections.abc import Collection, Iterable, Mapping
from typing import Any, Final, Literal, NamedTuple, get_args

from . import access as AC
from . import models as M
from . import reach as R
from . import rows as RW
from . import supports as SU
from . import tracks as TR
from .findings import accepted
from .secret_gate import shown_cred
from .text import cut

FOOTHOLDS: Final = "footholds"          # the name of the projection
KEY: Final = ("host", "service", "level", "account", "realm", "finding", "link")       # under the names the record used
COLUMNS: Final = (*KEY, "first_seq", "first_ts", "cred", "row", "start", "by", "last_seq", "count")
RANK: Final[Mapping[M.Level, int]] = {level: n for level, n in AC.STRENGTH.items()}        # the levels an account holds, by strength
LEVEL_OF: Final[Mapping[int, M.Level]] = {n: level for level, n in AC.STRENGTH.items()}
WORDS: Final[Mapping[M.Level, str]] = {"administers": "administers", "runs": "runs commands", "logs-in": "logs in", "reads": "reads data",
                                       "sends": "sends requests"}
HOST_MAX, ACCOUNT_MAX = 60, 40          # characters of a name in a line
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
    claimed: bool                   # a session says it, no tool showed it and no finding it rests on is accepted
    shown: M.Level | None           # of a claimed one: the strongest level a tool showed of its accounts there
    doubt: bool                     # a tool was refused since with each of its accounts
    since: int                      # the position of the first record that gave it
    since_ts: str                   # … and its time
    lost: str                       # why nothing stands of it, "" while it does


class Step(NamedTuple):
    """How one foothold was gained: a step of a way (`way`)."""
    at: Foothold
    start: Foothold | None          # None: from outside where `by` is `link`, else nobody knows from where
    by: Literal["link", "credential", "support", ""]    # who says the start: a recorded link, or code by what it worked out from; "" nobody
    link: int                       # the number of the link that tells it, 0 for none
    seq: int                        # the position of the record


def given(ev: M.LoginSeen) -> list[tuple[str, ...]]:
    """What record `ev` gives, each as its `KEY`. A login that gives no right (`access.rights`) gives no foothold."""
    return [(host, service if place == AC.SERVICE else "", LEVEL_OF[strength], account, realm, ev.finding or "", "")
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


def _label(st: Mapping, r: Row, host: str, names: Collection[str]) -> str:
    """The account of row `r` on machine `host`, which goes by `names`, as a text names it."""
    if not r["account"]:
        return shown_cred({"cred": r["cred"]})[0] if r["cred"] else "account not recorded"
    realm = host if r["realm"] in names else AC.domain_of(st, r["realm"])
    return AC.account_label({"account": r["account"], "realm": realm, "host": host})


def _of_right(r: AC.Right) -> tuple[Foothold, str]:
    return (Foothold(r.host, r.service if r.place == AC.SERVICE else "", LEVEL_OF[r.strength]),
            AC.account_label(r._asdict()) if r.account else shown_cred({"cred": r.creds[0]})[0])


def _why(st: Mapping, r: Row, barred: Collection[str]) -> str:
    """Why what row `r` gave stands no more."""
    if r["finding"] and (RW.find(st["findings"], "id", r["finding"]) or {}).get("review") == "reject":
        return f"{r['finding']} was rejected"
    if r["cred"] in barred:
        return f"credential {shown_cred({'cred': r['cred']})[0]} is denied"
    return "a session says it holds no more"


def held(st: Mapping, mp: Mapping, hosts: Collection[str] | None = None) -> list[Held]:
    """Each foothold of the run, those that stand and those it lost, the oldest first: on every host, or on the machines that `hosts`
    name, by any name or address of them. Two accounts with one level at one place are one foothold that lists both, and an
    account is listed at the strongest level it has there. A lost one is told once nothing that stands covers it."""
    names = None if hosts is None else set[str]().union(*(m.called for m in AC.machines(st, mp, map(AC.host_key, hosts)).values()))
    rights = AC.held(st, mp) if names is None else dict.fromkeys(r for of in AC.held_at(st, mp, hosts or ()).values() for r in of)
    rows = _rows(mp, names)
    at, of = AC.machines(st, mp, {r["host"] for r in rows}), dict[Foothold, dict[str, AC.Right]]()
    called = {n: m.called for n, m in at.items()}
    for r in rights:
        f, who = _of_right(r)
        of.setdefault(f, {})[who] = r
    gave: dict[Foothold, dict[str, list[Row]]] = {}
    for r in rows:
        f = Foothold(host := at[r["host"]].key, r["service"], r["level"])
        gave.setdefault(f, {}).setdefault(_label(st, r, host, called[r["host"]]), []).append(r)
    out = [_standing(st, f, whose, gave.get(f, {})) for f, whose in of.items()]
    return sorted([*out, *_lost(st, mp, of.keys(), gave)], key=lambda h: h.since)


def _standing(st: Mapping, f: Foothold, whose: Mapping[str, AC.Right], gave: Mapping[str, list[Row]]) -> Held:
    """Foothold `f`, which the accounts `whose` hold. `gave`: the records of it, by account."""
    rows = sorted((r for who in whose for r in gave.get(who, ())), key=lambda r: r["first_seq"])
    claimed = all(r.claimed for r in whose.values()) and not any(
        accepted(RW.find(st["findings"], "id", r["finding"]) or {}) for r in rows if r["finding"])
    shown = max(r.shown for r in whose.values())
    return Held(f, (*whose,), claimed, LEVEL_OF.get(shown) if claimed else None, all(r.doubt for r in whose.values()),
                rows[0]["first_seq"] if rows else 0, rows[0]["first_ts"] if rows else "",
                f"{su} is down" if (su := SU.down(st, f.host)) is not None else "")


def _lost(st: Mapping, mp: Mapping, stand: Iterable[Foothold], gave: Mapping[Foothold, Mapping[str, list[Row]]]) -> list[Held]:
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
            out.append(Held(f, (*whose,), False, None, False, rows[0]["first_seq"], rows[0]["first_ts"],
                            _why(st, max(rows, key=lambda r: r["last_seq"]), barred)))
    return out


def way(st: Mapping, mp: Mapping, foothold: Foothold) -> list[Step]:
    """The steps that led to `foothold`, the first one first and the last its own, back to the outside or to a start that nobody
    knows: of each foothold its earliest step."""
    rows = _rows(mp, set[str]().union(*(m.called for m in AC.machines(st, mp, (foothold.host,)).values())))
    first = min((r["first_seq"] for r in rows if (r["service"], r["level"]) == foothold[1:]), default=0)
    return [Step(foothold, None, "", 0, first)] if first else []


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
        return "reached" if RW.open_ports(mapped[h]) or R.current(st, next(iter(mapped[h]), None), h).positive else "no way in"
    return {h: standing(key, h) for key, h in named.items()}


def place_text(f: Foothold) -> str:
    """Where foothold `f` is, on its host: a service by its label, "" for the machine itself."""
    return AC.service_label(f.service) if f.service else ""


def words(h: Held, most: int) -> str:
    """Foothold `h` without its host: the place, the level with its marks, at most `most` accounts and, of a lost one, why."""
    marks = [", session says" + (f" (a tool showed {WORDS[h.shown]})" if h.shown else "")] if h.claimed else []
    who = ", ".join(cut(a, ACCOUNT_MAX) for a in h.accounts[:most]) + (f" (+{len(h.accounts) - most} more)" if len(h.accounts) > most else "")
    return ("lost: " if h.lost else "") + (f"{place} " if (place := place_text(h.at)) else "") + WORDS[h.at.level] + "".join(
        marks + [", in doubt"] * h.doubt) + (f": {who}" if who else "") + (f" ({h.lost})" if h.lost else "")


def strongest(of: Iterable[Held]) -> list[Held]:
    """`of` as a list of one host's footholds tells them: what stands first, and of both the strongest first."""
    return sorted(of, key=lambda h: (h.lost != "", -RANK.get(h.at.level, 0)))
