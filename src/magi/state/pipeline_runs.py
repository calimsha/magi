"""The runs of the pipelines as the snapshot section `pipeline_runs` holds them, and what is read from them.

A row of the section is the newest run of one pipeline at one key: the coverage row it was recorded for (for a lead's
row its host's), what it was about there ("" for the row itself) and the credential it ran as ("" for none)."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from textwrap import shorten
from typing import Final, NamedTuple

from . import artifacts as SA
from .frozen import rows_by

SECTION: Final = "pipeline_runs"
KEYS: Final = ("row", "pipeline", "subject", "account")     # what names a row of the section
LISTING: Final = "app-inputs"      # the pipeline that lists the inputs of a web port
LOGIN: Final = "login"             # the `state` word of its table for a form with a password field
ANSWERED_PAGE: Final = "the page they had answered with, once more"      # what an `unlooked` host was not asked for
# the reasons a run gives
UNLISTED: Final = "not listed. `pod.extra_allow` admits one now; `magi gateway report --rows` gives the rows"
UNROUTED: Final = "no way but the VPN, which is down or does not lead there"
UNREACHED: Final = {"unlisted": UNLISTED, "shared": UNLISTED, "unrouted": UNROUTED}    # a refusal's kind that cuts a run -> why
CLOSED: Final = "the gateway closed while it ran, its rules older than a minute"
GONE: Final = "the gateway was down or silent for a part of it"
LOST: Final = "the pod's path there went down while it ran: what it did not find says nothing"
LOOKS: Final = "waits for testing: the run only looks (roe.depth: recon)"
DENIED: Final = "the operator denied it, for good"


class Key(NamedTuple):
    """What tells the runs of one coverage row apart."""
    pipeline: str
    subject: str = ""
    account: str = ""


class Run(NamedTuple):
    """The newest run at its key."""
    seed: str
    pipeline: str
    status: str
    job: str | None
    exit: int | None
    seq: int                            # the ledger position of its record
    share: int | None = None            # the requests a second its job holds of the rate limit, None for none
    table: str | None = None            # the hash of the artifact it left
    path: str | None = None             # in the pod: its output directory, then the table it left
    reason: str | None = None           # why it ended or was refused, and what its result says nothing of
    row: str = ""
    subject: str = ""
    account: str = ""
    failed: int = 0                     # the last ends in a row at its key that had no exit 0 or were cut (`cut`)
    unreached: tuple[str, ...] = ()     # the hosts the pod's gateway refused while it ran
    # the runs at its key whose path went down under them, as the supports hold them (`supports.seen`); 0 where its own stood
    lost: int = 0

    @property
    def key(self) -> str:
        """What names it among the runs a support lost."""
        return f"{self.row}|{self.pipeline}|{self.subject}|{self.account}"

    @property
    def ran(self) -> bool:
        """Whether it ran to its end."""
        return self.status == "ended" and self.exit == 0

    @property
    def cut(self) -> bool:
        """Whether it ran to its end while the gateway kept it off some hosts or its path went down, so what it did not
        find says nothing."""
        return self.ran and bool(self.unreached or self.lost)

    @property
    def settles(self) -> bool:
        """Whether it settles what its pipeline owes at its key: it ran, or there was nothing to run it on."""
        return self.ran or self.status == "empty"

    @property
    def closes(self) -> bool:
        """Whether it closes a step that a run's record closes. One the harness gave up (`failed`) or could not start
        (`refused`) closes it with no result."""
        return self.settles or self.status in ("failed", "refused")

    @property
    def said(self) -> str:
        """Its status with its exit code: `started`, `ended 1`, `empty`."""
        return self.status if self.exit is None else f"{self.status} {self.exit}"


def _run(st: Mapping, r: Mapping) -> Run:
    run = Run(r["seed"], r["pipeline"], r["status"], r.get("job"), r.get("exit"), r["seq"], r.get("share"),
              r.get("table"), r.get("path"), r.get("reason"), r["row"], r["subject"], r["account"], r.get("failed", 0),
              tuple(r.get("unreached") or ()))
    lost = {job: key for s in st.get("supports") or () for job, key in (s.get("lost") or {}).items()}
    if run.job not in lost:
        return run
    return run._replace(lost=list(lost.values()).count(run.key), reason="; ".join(filter(None, (LOST, run.reason))))


def _by(st: Mapping, field: str, value: str) -> list[Run]:
    """The runs whose `field` is `value`, oldest first."""
    return sorted((_run(st, r) for r in rows_by(st.get(SECTION) or (), field, value)), key=lambda r: r.seq)


def of(st: Mapping, row: str) -> dict[Key, Run]:
    """The runs of coverage row `row`."""
    return {Key(r.pipeline, r.subject, r.account): r for r in _by(st, "row", row)}


def at(st: Mapping, row: str, subject: str = "", account: str = "") -> dict[str, Run]:
    """By pipeline, the runs of coverage row `row` as `account` that count for one about `subject`: the run about it,
    else the one about the row."""
    runs = of(st, row).items()
    return {k.pipeline: r for about in ("", subject) for k, r in runs if (k.subject, k.account) == (about, account)}


def get(st: Mapping, row: str, pipeline: str, subject: str = "", account: str = "") -> Run | None:
    """The run at one key."""
    named = {"pipeline": pipeline, "subject": subject, "account": account}
    return next((_run(st, r) for r in rows_by(st.get(SECTION) or (), "row", row) if named.items() <= r.items()), None)


def job(st: Mapping, jid: str) -> Run | None:
    """The run that names job `jid`; None too for a job whose run a newer one at its key replaced."""
    return next(iter(_by(st, "job", jid)), None)


def started(st: Mapping) -> list[Run]:
    """The runs started with a job whose end is not recorded, oldest first."""
    return [r for r in _by(st, "status", "started") if r.job]


def met(st: Mapping, since: float) -> list[Run]:
    """The runs with a job that go, and those whose end was recorded after position `since`."""
    return [*started(st), *(r for r in _by(st, "status", "ended") if r.job and r.seq > since)]


def refused(hosts: Iterable[str], why: str = UNLISTED) -> str:
    """The reason of a run the gateway kept off `hosts`."""
    return f"the gateway refused {shorten(', '.join(hosts), 160, placeholder=' and more')}: {why}"


def stands(run: Run | None) -> str:
    """How a pipeline stands by its newest run, None for one that was never run. A run that had no job says why."""
    if run is None:
        return "not run yet"
    if run.job is None and run.reason:
        return run.reason
    if run.status == "started":
        return (f"runs as job {run.job}, its end not recorded yet: the harness's pass records it, and never starts it a "
                "second time")
    if run.status == "ended":
        how = "ended with no exit code" if run.exit is None else f"ended with exit {run.exit}"
        return (how if run.ran else how + ": it did not complete") + (f" ({run.reason})" if run.reason else "")
    return {"empty": "recorded empty: the harness built it no input"}.get(run.status, run.status)


def _table(st: Mapping, run: Run) -> Mapping:
    return next(iter(rows_by(SA.rows(st), "hash", run.table)), {})


def counted(st: Mapping, run: Run) -> str:
    """What the table `run` left holds, in counts."""
    return SA.counted(_table(st, run))


def differing(st: Mapping, run: Run) -> int:
    """How many lines of the table `run` left say that an answer stood out."""
    return (_table(st, run).get("counts") or {}).get("differs", 0)


def logins(st: Mapping) -> list[Run]:
    """The runs whose listing as nobody names a login (`LOGIN`), oldest first."""
    return [r for r in _by(st, "pipeline", LISTING) if r.ran and (_table(st, r).get("counts") or {}).get(LOGIN)]


def tables(st: Mapping, row: str) -> tuple[str, ...]:
    """A line for the table each run of host row `row` left, newest first. A run without exit 0 is not listed."""
    left = sorted((r for r in of(st, row).values() if r.ran and r.table), key=lambda r: -r.seq)
    return tuple(f"{r.pipeline}{f' {r.subject}' if r.subject else ''}{f' as {r.account}' if r.account else ''}: "
                 f"{r.path} (artifact {(r.table or '')[:12]})" for r in left)
