"""The commands that read a ledger, and the one that rebuilds its snapshot from the event log. Every change to an
engagement is a registry command (`magi.commands`)."""
from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import typer

from magi.engagement.loader import EngagementError, facet_places
from magi.fileio import write_atomic
from magi.state import EventStore, Refused
from magi.state import account as ACC
from magi.state import families as FAM
from magi.state import invariants as INV
from magi.state import inventory as IV
from magi.state import rank as RK
from magi.state import recon as RCN
from magi.state import rows as RW
from magi.state import tracks as TR
from magi.state.runs import COST_MARKS, INVOICED, cost_basis
from magi.state.text import on_lines
from magi.state.views import LENSES, viewed
from magi.state.views import debrief as DB
from magi.state.views import plan as PL

from .common import DirOpt, EngOpt, cost_line, eng_dir, ledger_unreadable, refuse, run_metrics
from .main import inventory_app, state_app


@state_app.command("view")
def state_view(lens: str = typer.Argument("brief", help="one of " + ", ".join(LENSES)),
               scope_item: str | None = typer.Option(None, "--scope-item"), dir: Path | None = DirOpt, eng: str | None = EngOpt) -> None:
    """Print a projection of the state."""
    try:
        with EventStore(eng_dir(dir, eng), readonly=True) as s:
            typer.echo(viewed(s, lens, scope_item, places=facet_places(s), now=datetime.now(UTC)))
    except (Refused, EngagementError) as e:
        refuse(e)


@state_app.command("access")
def state_access(dir: Path | None = DirOpt, eng: str | None = EngOpt) -> None:
    """Print where each account got in, with which right, where it was refused and where it was not tried."""
    state_view("access", None, dir, eng)


@state_app.command("facets")
def state_facets(row: str | None = typer.Argument(None, help="a coverage row: its facets alone"),
                 as_json: bool = typer.Option(False, "--json"), dir: Path | None = DirOpt,
                 eng: str | None = EngOpt) -> None:
    """The run's facets by state and origin, with who opened and who ruled each, the rank in force, the standing orders
    and the steers' standing (`views.plan`); with a row, that row's facets alone. Opens the ledger read-only."""
    lines: list[str] = []
    try:
        with EventStore(eng_dir(dir, eng), readonly=True) as s, s.borrowed() as (st, mp):
            if row is not None and TR.coverage_row(st, row) is None:
                raise Refused(f"{row} is not a coverage row")
            if as_json:
                typer.echo(json.dumps(PL.plan(st, mp, row), indent=1, ensure_ascii=False))
                return
            lines = [*DB.facets_lines(st, mp, row), *([] if row else [*DB.orders_lines(st), *DB.steers_lines(st)])]
    except Refused as e:
        refuse(e)
    typer.echo("\n".join(lines) if lines else "no facets recorded")


@state_app.command("content-gaps")
def state_content_gaps(dir: Path | None = DirOpt, eng: str | None = EngOpt) -> None:
    """What the scans saw that the content's files hold no row for, so that it raises no host: the detections of no family
    (`content/families.yaml`) and the families without a place (`content/rank.yaml`). Opens the ledger read-only."""
    with EventStore(eng_dir(dir, eng), readonly=True) as s, s.pinned():
        lines = [*DB.unclassed_lines(FAM.unclassed(s.map)), *DB.unplaced_lines(s.ranking().unplaced)]
    typer.echo(on_lines(lines) or "every detection has a family, and every family a place")


@state_app.command("events")
def state_events(after: int = 0, dir: Path | None = DirOpt, eng: str | None = EngOpt) -> None:
    """Dump the event log as JSON lines."""
    with EventStore(eng_dir(dir, eng), readonly=True) as s:
        events = s.log.events(after)
    for e in events:
        typer.echo(json.dumps(e, ensure_ascii=False))


def export(store: EventStore, out_dir: Path | None = None) -> tuple[Path, Path]:
    """Write `state.json` and `map.json` in `out_dir` (default: the engagement's directory): the snapshot with what the
    ledger keeps in tables of their own put back in it, all read at one head."""
    with store.borrowed() as (st, mp):
        entries = store.inventory.entries()
        st = {**st, "findings": store.instances.attached(st["findings"]), **({IV.SECTION: entries} if entries else {})}
        mp = dict(RW.materialised(mp))
    d = out_dir or store.dir
    sp, mp_ = d / "state.json", d / "map.json"
    for p, doc in ((sp, st), (mp_, mp)):
        write_atomic(p, json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
    return sp, mp_


@state_app.command("export")
def state_export(out: Path | None = typer.Option(None, help="directory for state.json/map.json (default: engagement dir)"),
                 dir: Path | None = DirOpt, eng: str | None = EngOpt) -> None:
    """Render state.json and map.json (the snapshot dicts) from the store."""
    if out is not None and not out.is_dir():
        typer.echo(f"magi: no directory {out}: create it first, or leave --out away to write in the engagement's", err=True)
        raise typer.Exit(2)
    with EventStore(eng_dir(dir, eng), readonly=True) as s:
        sp, mp = export(s, out)
    typer.echo(f"wrote {sp} and {mp}")


@state_app.command("transcripts")
def state_transcripts(worker: str | None = typer.Option(None), limit: int = 50, dir: Path | None = DirOpt, eng: str | None = EngOpt) -> None:
    """List indexed exec-service calls (content stays in the pod)."""
    with EventStore(eng_dir(dir, eng), readonly=True) as s:
        calls = s.runs.calls(worker_id=worker, limit=limit)
    for t in calls:
        typer.echo(f"{t['ts']} {t['worker_id']:10s} {t['tool']:13s} exit={t['exit_code']!s:4s} {t['duration_ms']:6d}ms {t['path']}  {t['summary'][:60]}")


@state_app.command("usage")
def state_usage(by_role: bool = typer.Option(False, "--by-role", help="rows per (binding, role) instead of per binding"),
                as_json: bool = typer.Option(False, "--json"), dir: Path | None = DirOpt, eng: str | None = EngOpt) -> None:
    """Tokens and cost per binding. `cost` is the driver's own figure or the binding's list price (`price:` in
    harness.yaml, marked ~); ≈ marks subscription bindings (what the same work costs by the API's prices)."""
    st = EventStore(eng_dir(dir, eng), readonly=True)
    rows = st.runs.usage_summary() if by_role else st.runs.usage_by_binding()
    if as_json:
        typer.echo(json.dumps(rows, indent=1))
        return
    if not rows:
        typer.echo("no usage recorded")
        return
    cols = (("input", "fresh_input_tokens", 10), ("cache read", "cache_read_tokens", 10), ("cache write", "cache_write_tokens", 11),
            ("output", "output_tokens", 8), ("thought", "thought_tokens", 8))
    head = (f"{'binding':14s} " + (f"{'role':10s} " if by_role else "") + f"{'calls':>5s} {'workers':>7s} "
            + " ".join(f"{h:>{w}s}" for h, _k, w in cols) + f" {'cost':>9s}")
    typer.echo(head)
    tot = dict.fromkeys((k for _h, k, _w in cols), 0)
    tot_cost = 0.0
    for r in rows:
        cost = r.get("cost_usd")
        mark = COST_MARKS[cost_basis(r) or INVOICED]
        cost_s = "-" if cost is None else f"{mark}${cost:.2f}"
        typer.echo(f"{r['binding']:14s} " + (f"{r['role']:10s} " if by_role else "")
                   + f"{r['calls']:5d} {r.get('workers', 0):7d} " + " ".join(f"{r[k] or 0:{w}d}" for _h, k, w in cols)
                   + f" {cost_s:>9s}")
        for k in tot:
            tot[k] += r[k] or 0
        tot_cost += cost or 0.0
    typer.echo(f"{'total':14s} " + (" " * 11 if by_role else "") + f"{'':5s} {'':7s} "
               + " ".join(f"{tot[k]:{w}d}" for _h, k, w in cols) + f" {'$%.2f' % tot_cost:>9s}")
    typer.echo(cost_line(st))


@state_app.command("metrics")
def state_metrics(dir: Path | None = DirOpt, eng: str | None = EngOpt) -> None:
    """Run metrics (spawns per target, hand-backs, sessions, retire/fallback hops, cost, the
    figures per role, the cache misses per binding, the tool calls refused and errored per role and per tool, the time
    with no session running and the gates the operator decided)."""
    typer.echo(json.dumps(run_metrics(eng_dir(dir, eng)), indent=1, default=str))


@state_app.command("invariants")
def state_invariants(as_json: bool = typer.Option(False, "--json"), dir: Path | None = DirOpt,
                     eng: str | None = EngOpt) -> None:
    """The run's invariants (docs/run-properties.md): each with its property's number, its breaches located in the
    ledger and its figures. Opens the ledger read-only; a breach fails nothing."""
    with ledger_unreadable(), EventStore(eng_dir(dir, eng), readonly=True) as s:
        readings = INV.read(INV.recorded(s))
    typer.echo(json.dumps(INV.as_data(readings), indent=1) if as_json else INV.render(readings))


@state_app.command("account")
def state_account(as_json: bool = typer.Option(False, "--json"), dir: Path | None = DirOpt,
                  eng: str | None = EngOpt) -> None:
    """The run account: milestones, model use, sessions, gate decisions, the operator's actions and the overhead the
    ledger shows. Opens the ledger read-only."""
    with ledger_unreadable(), EventStore(eng_dir(dir, eng), readonly=True) as s:
        a = ACC.account(INV.recorded(s))
    typer.echo(json.dumps(a, indent=1) if as_json else ACC.render(a))


@state_app.command("verify")
def state_verify(dir: Path | None = DirOpt, eng: str | None = EngOpt) -> None:
    """Check that the snapshot equals a replay of the event log. Opens the ledger read-only: verifying never
    writes it. A ledger an older MAGI wrote, or one holding an event its replay refuses, is refused."""
    with ledger_unreadable():
        ok = EventStore(eng_dir(dir, eng), readonly=True).verify()
    typer.echo("snapshot == replay" if ok else "MISMATCH: snapshot differs from replay — run `magi state rebuild`")
    raise typer.Exit(0 if ok else 1)


@state_app.command("rebuild")
def state_rebuild(dir: Path | None = DirOpt, eng: str | None = EngOpt) -> None:
    """Rebuild the snapshot tables from the event log."""
    with ledger_unreadable():
        try:
            with EventStore(eng_dir(dir, eng)) as s:
                s.rebuild()
            typer.echo("rebuilt from log")
        except Refused as e:
            refuse(e)


@inventory_app.command("show")
def inventory_show(label: str = typer.Option("", "--label", help="the hosts with this label alone, one of content/labels.yaml"),
                   dir: Path | None = DirOpt, eng: str | None = EngOpt) -> None:
    """The hosts in the order of the list, each with its band, its signals, what its web gave, the looks that have not reached
    it, its labels and what a scout read of it, then what the operator can do with those found on the way, then what became of the hosts of each
    list and range, each counted once, and what the recon left: the steps with no result, the hosts that refused every page, the hosts not surveyed and the runs nobody read. Each on one line, whatever a session wrote in a host's name."""
    with EventStore(eng_dir(dir, eng), readonly=True) as s, s.pinned():
        ranked, targets, seeds, readings = s.ranking(), RW.own_names(s.state), RK.recon(s), s.projected(IV.READINGS).all()
        asks = RK.asks(s)
    known = [x.id for x, _ in RK.labels().labels]
    if label and label not in known:
        typer.echo(f"magi: no label {label}: one of {', '.join(known)}", err=True)
        raise typer.Exit(2)
    lines = []
    for h in ranked.hosts:
        if label and all(x.id != label for x in h.labels):
            continue
        c = ranked.cluster(h.cluster)
        alike = 0 if c is None else len(c.members)
        lines.append(f"{h.place}. {h.host}: {h.told}" + (f" ({h.gave.by})" if h.gave else "")
                     + (f"; not reached by {', '.join(h.missed)}" if h.missed else "")
                     + (f"; {'first' if c.members[0] == h.host else 'one'} of the {alike} hosts of {c.key}"
                        if c is not None and alike > 1 else "")
                     + (f"; labels: {', '.join(x.says for x in h.labels)}" if h.labels else "")
                     + ("; a target" if h.host in targets else "")
                     + (f"; read: {readings[h.host].says}" if h.host in readings else ""))
    lines += asks
    if accounts := RCN.accounts(seeds):
        lines += ["What became of the hosts:", *accounts]
    lines += ["What the recon left:", *left] if (left := RCN.words(seeds)) else ["The recon left nothing."]
    typer.echo("\n".join(" ".join(line.split()) for line in lines))
