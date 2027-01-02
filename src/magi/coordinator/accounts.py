"""The accounts of a run: those the operator gives while it goes (`given`), and those a test of access control needs, at
least two of each role on every host with a login, asked of him in one question for the whole run (`ask`).

The question is an `access` gate on `coordinator`, told in docs/architecture/gates.md. A host found later joins it while
it is open. After a yes, a host still short is asked about again once its accounts changed, one was given or one it
names was checked. A no answers for the run: a host found later, or one whose accounts changed, is recorded as asked and
denied in one write, so that "Not tested" says what each held at last.

A pass logs in an account the ledger does not hold, and one out of use once for each approval that names it. The account
is recorded out of use before its login goes out and approved after it: no row logs a single-session account in beside
the check, and a pass that stops between the two leaves it out of use."""
from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Hashable, Iterable, Mapping
from typing import TYPE_CHECKING, Any

from magi.engagement import artifacts as AF
from magi.redaction import redact_secret_text
from magi.state import artifacts as SA
from magi.state import changes as CH
from magi.state import db
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import goals as GL
from magi.state import holds as HD
from magi.state import leases as LS
from magi.state import lifecycle as LC
from magi.state import pipeline_runs as RN
from magi.state import rows as RW
from magi.state import supports as SP
from magi.state import tracks as TR
from magi.state.text import cut

from . import passes as PS
from . import preflight as PF
from . import startup as SU

if TYPE_CHECKING:
    from magi.engagement.models import ProvidedCredential

    from .loop import Coordinator

PATH_CHARS = 120          # of a login's path, which the target wrote
NAMES_CHARS = 1000        # of the accounts a steer names
NO_STANDS = "the operator's no to the accounts asked for stands for every host of the run"


def _provided(c: Coordinator, st: Mapping[str, Any], si: str) -> list[tuple[ProvidedCredential, Mapping[str, Any]]]:
    """The provided password accounts that cover a name of row `si`'s host, each with its ledger row."""
    names = RW.names_with(si, RW.hosts_of(c.store.map, si))
    rows = {x["cred"]: x for x in st["cred_approvals"]}
    return [(pc, rows[pc.ref]) for pc in c.eng.roe.provided_credentials if pc.type == "password" and pc.username
            and pc.ref in rows and any(PF.covers(c, pc, n) for n in names)]


def _tried(c: Coordinator, refs: Collection[str]) -> int:
    """The position of the last record that put one of accounts `refs` out of use for a login check, 0 for none."""
    return next((e["seq"] for e in c.store.log.backward(("account.set",))
                 if e["cred"] in refs and e.get("status") == "pending"), 0) if refs else 0


def _held(c: Coordinator, st: Mapping[str, Any], si: str) -> Counter[str]:
    """How many accounts of each role ("" for none) row `si`'s host can be worked as, one username counted once."""
    roles = {str(pc.username).casefold(): pc.role or "" for pc, row in _provided(c, st, si) if LS.account(st, row)}
    for x in LS.accounts(st, si):
        if x.get("test_account"):
            roles.setdefault((x.get("username") or x["cred"]).casefold(), "")
    return Counter(roles.values())


def _out(c: Coordinator, st: Mapping[str, Any], si: str) -> list[ProvidedCredential]:
    """The provided accounts of row `si`'s host that are out of use until a check logs them in."""
    return [pc for pc, x in _provided(c, st, si) if LS.suspected(st, x)]


def _holds(c: Coordinator, st: Mapping[str, Any], si: str) -> dict[str, Any]:
    """What row `si`'s host holds and its accounts out of use, as the question records it (`models.AccountsHeld`)."""
    held, wanted, out = _held(c, st, si), c.eng.roe.roles, _out(c, st, si)
    groups = [*wanted, *sorted(held.keys() - {"", *wanted}), *([""] if "" in held else [])]
    return {"held": {r: held[r] for r in groups}, "out": [redact_secret_text(x) for x in sorted(pc.label for pc in out)],
            "enough": bool(held) and 1 not in held.values() and all(held[r] > 1 for r in wanted)}


def _as_named(named: Mapping[str, Any], holds: Mapping[str, Any]) -> bool:
    """Whether a host still holds what the question `named` it with."""
    return {**named, **holds} == named


def _given(st: Mapping[str, Any]) -> list[str]:
    """The provided password accounts the ledger holds, in the order they came."""
    return [x["cred"] for x in st["cred_approvals"] if x["found_on"] == LS.PROVIDED_FOUND_ON and x["type"] == "password"]


def _login(c: Coordinator, st: Mapping[str, Any], run: RN.Run) -> str:
    """The first login the table of `run` names."""
    a = SA.find(st, run.table or "")
    table = AF.open_artifact(c.eng_dir, a["hash"], a["kind"], a["name"]) if a is not None else None
    path = next((row["path"] for _, row in table.rows() if row["state"] == RN.LOGIN), None) if table is not None else None
    return f"a login at `{redact_secret_text(path)[:PATH_CHARS]}`" if path else f"a login on {run.subject}"


def _open(st: Mapping[str, Any], si: str) -> bool:
    """Whether row `si` is there and not done, held or not."""
    row = TR.coverage_row(st, si)
    return row is not None and not LC.done(row)


def _due(c: Coordinator, st: Mapping[str, Any], asks: Iterable[tuple[int, dict]], runs: Mapping[str, RN.Run],
         no: bool) -> list[str]:
    """The rows at work with a login (`runs`) that lack accounts and that no answer in `asks` covers. Where the run's
    question was answered no (`no`), those a no names with other accounts than they hold are due too."""
    said, given = [(at, g, GT.accounts_of(g)) for at, g in asks], len(_given(st))
    waits = {si for g in GT.of(st, kind=GT.ACCESS, status="pending") for si in GT.accounts_of(g)}
    out: list[str] = []
    for row in st["coverage"]:
        if (si := row["scope_item"]) not in runs or si in waits or not LC.takes_work(st, row):
            continue
        holds, before = _holds(c, st, si), [(at, g, held[si]) for at, g, held in said if si in held]
        if any(g["status"] == "denied" for _, g, _ in before):
            if no and not _as_named(before[-1][2], holds):
                out.append(si)
            continue
        since = _tried(c, {pc.ref for pc in _out(c, st, si)})
        if not holds["enough"] and not any(
                g["status"] == "approved" and _as_named(named, holds) and g["facts"][GT.GIVEN] == given and at > since
                for at, g, named in before):
            out.append(si)
    return out


def _provides(c: Coordinator) -> Hashable:
    """What engagement.yaml says of the accounts."""
    return (*(pc.model_dump_json() for pc in c.eng.roe.provided_credentials), *c.eng.roe.roles,
            *(e.model_dump_json() for e in c.eng.scope.in_))


_READ = frozenset({"cred_approvals", "accounts", "account.set", RN.SECTION, SA.SECTION, GT.HISTORY, "hosts", "coverage",
                   "goals", "goals_met", "finish", "stop", "engagement"})
ASKED = PS.Declared(_READ | {db.GATES, SP.SECTION}, inputs=_provides)
GIVEN = PS.Declared(_READ, inputs=_provides)               # no part that `ASKED` leaves out (`moved`)


def moved(c: Coordinator) -> bool:
    """Whether something `ask` or `given` reads moved since `ask` last ran. Asking takes the change from neither."""
    return c.steps.run(ASKED, lambda _lent, _moved: True, lambda _: False) is not None


def ask(c: Coordinator) -> None:
    """Ask for the accounts that the open rows with a login lack, while the run starts handlers. The question closes
    unanswered once no host it names is open."""
    def read(lent: PS.Read, _moved: CH.Changes) -> list[dict[str, Any]]:
        st, history = lent.st, lent.store.projected(GT.HISTORY)
        pending = next((g for g in GT.of(st, "coordinator", status="pending") if GT.accounts_of(g)), None)
        held = [si for si in GT.accounts_of(pending or {}) if _open(st, si)]
        starts = HD.refuses(HD.lasting(st), HD.Asker.STAGE) is None
        runs = {r.row: r for r in reversed(RN.logins(st))} if starts else {}
        asks = history.accounts_asks() if runs else []
        no = next((g for _, g in asks if g["status"] == "denied"), None)
        if due := _due(c, st, asks, runs, no is not None):
            opening = GA.accounts_ask({si: {"login": _login(c, st, runs[si]), **_holds(c, st, si)} for si in (*held, *due) if si in runs},
                                      len(_given(st)) if pending is None else pending["facts"][GT.GIVEN])
            return [opening] if no is None else GA.settled(
                opening, "denied", None if history.decided_by_policy(no) else NO_STANDS, ())
        if pending is not None and not held:
            return [{"kind": "gate.close", "scope_item": "coordinator", "next_step": pending["next_step"]}]
        return []
    c.steps.run(ASKED, read, lambda events: not events or c.apply_many(events) is not None)


def reached(c: Coordinator, g: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The steers that a yes to question `g` writes: one to each open host whose accounts are enough, changed since `g`
    named them, or are checked once more now that it is approved. No other host is told anything."""
    st, out = c.store.state, []
    since = {*_given(st)[g["facts"][GT.GIVEN]:]}
    for si, named in GT.accounts_of(g).items():
        provided, holds = [pc for pc, _ in _provided(c, st, si)], _holds(c, st, si)
        names = sorted({f"{pc.label} ({pc.role})" if pc.role else pc.label for pc in provided})
        if names and _open(st, si) and (_out(c, st, si) or holds["enough"] or not _as_named(named, holds)
                                        or not since.isdisjoint(pc.ref for pc in provided)):
            out.append({"kind": "steer", "scope_item": si, "text": (
                "The operator answered the question for accounts. The provided ones of this host: "
                f"{cut(redact_secret_text(', '.join(names)), NAMES_CHARS)}. Test access control between those in use.")})
    return out


def _again(c: Coordinator, st: Mapping[str, Any]) -> set[str]:
    """The accounts out of use named by an ask that was approved after they were last tried."""
    if not any(LS.suspected(st, x) for x in st["cred_approvals"]):
        return set()
    approved = {si: at for at, g in c.store.projected(GT.HISTORY).accounts_asks()
                if g["status"] == "approved" for si in GT.accounts_of(g)}
    return {pc.ref for si, at in approved.items() for pc in _out(c, st, si) if at > _tried(c, {pc.ref})}


async def given(c: Coordinator) -> None:
    """Install and check the provided accounts the ledger does not hold and those an approved ask names. A failed login
    is a journal entry and opens no gate, which would hold every start."""
    def read(lent: PS.Read, _moved: CH.Changes) -> list[tuple[ProvidedCredential, bool]]:
        st = lent.st
        if GL.stop(st) is not None or GL.phase(st) == GL.FINISHING:
            return []
        held, again = {x["cred"] for x in st["cred_approvals"]}, _again(c, st)
        return [(pc, pc.ref in held) for pc in c.eng.roe.provided_credentials if pc.ref not in held or pc.ref in again]
    entries = []
    for pc, held in c.steps.run(GIVEN, read, lambda due: not due) or ():
        try:
            SU.install_provided_creds(c, [pc], "pending" if PF.checked(c, pc) else "approved")
        except ValueError as e:
            c.telemetry.log_once(f"  {e}; the next pass tries again")
            continue
        if held:
            PF.mark(c, pc.ref, "pending")
        entries.append(pc)
    for f in await PF.check_accounts(c, c.exec(), entries) if entries else ():
        PF.note(c, f"preflight: {f.why}")
