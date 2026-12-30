"""Binding health and cool-downs: what a runner's record says of each of its bindings, and whether binding selection
passes over it. docs/architecture/sessions.md (Binding health, Provider cool-downs) tells the states and the times.

The record is one JSON file in the runner's container layer, so a recreated runner starts with none: `{"updated": {ts,
component, version}, "conform": {binding: {ts, ok, fails, why, acked}}, "capabilities": {model: {images, context}},
"cooling": {provider or provider/model: {cause, until, since, note}}}`. Every process that picks a binding reads it, so
a cool-down started in one holds in all.

A write replaces the whole record, and only the one it read: two processes that write at once lose neither change, and a
reader never sees a part. A record whose content cannot be read is replaced by a full conform run of every binding on
its runner alone; any other write fails and leaves it as it is."""
from __future__ import annotations

import hashlib
import json
import secrets
import time
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from magi.clock import parse_stamp, utc_precise
from magi.config import defaults as D
from magi.exec.dockerapi import DOCKER_FAILURES, absent

from .base import RunnerUnavailable
from .runner_access import runner_exec, runner_read, runner_write, running_container

RUNNER_STATE = "/var/lib/magi/runner-state.json"
WHY_CHARS = 300       # characters of what failed that a binding's record keeps
REPEAT_FAILS = 2      # consecutive failed runs after which a binding is skipped as a role's primary too
# the heal probe's facets, tool isolation included; `conform` checks the names when it is imported
HEAL_FACETS = ("open", "end_turn", "builtins_denied")
HEAL_MAX_S = 6 * 3600.0     # the longest a failed binding waits for its next heal probe
_LOCK = RUNNER_STATE + ".lock"            # taken in the runner by every write for its compare-and-swap
_CONFLICT = 75                           # the swap's exit when the record changed since the write read it
_TRIES = 5                               # reads a write makes before it gives up on a record that keeps changing
# run under `flock _LOCK`: the new record ($3) is renamed over the record ($1) if that still has the sha256 the write
# read ($2, `absent` for none), else dropped with _CONFLICT
_SWAP = ('if [ -e "$1" ]; then cur=$(sha256sum "$1" | cut -d" " -f1); else cur=absent; fi; '
         'if [ "$cur" = "$2" ]; then mv -f "$3" "$1"; else rm -f "$3"; exit 75; fi')


class Health(StrEnum):
    """What a binding's last conform run or heal probe says of it. The operator is shown the values as they are."""
    OK = "ok"                    # passed, and the runner was not updated since
    STALE = "stale"              # passed before the runner's last update
    FAILED_ONCE = "failed once"  # one failed run, not acknowledged: skipped except as a role's primary
    FAILED = "failed"            # REPEAT_FAILS consecutive failed runs, or an acknowledged failure: skipped everywhere
    UNREADABLE = "unreadable"    # its runner's record cannot be read: skipped everywhere
    NOT_RUN = "not run"          # no record


HELP: dict[Health, str] = {
    Health.OK: "passed after the runner's last update",
    Health.STALE: "passed before the runner's last update: run it again",
    Health.FAILED: "the coordinator skips this binding until a run passes",
    Health.FAILED_ONCE: ("the coordinator skips it as a fallback; a role's primary is skipped only after a repeat "
                         "failure or `magi runtime conform --ack`"),
    Health.UNREADABLE: ("its runner's conform record cannot be read (`magi runtime check` says why): the coordinator "
                        "skips this binding until it can; a conform run of every binding on the runner replaces it"),
    Health.NOT_RUN: "never conformed in this container",
}


# ---------------------------------------------------------------- the record

class RecordUnreadable(Exception):
    """A runner's record that cannot be read. Its text is the cause, for the operator."""


class RecordUnreachable(RecordUnreadable):
    """The exec that reads the record failed, on a runner under load or restarting, say. This tells nothing of what the
    record holds."""


def _read_raw(container) -> bytes | None:
    """The record's bytes; None when the runner holds no record."""
    try:
        code, out = runner_read(container, ["cat", RUNNER_STATE], user="root")
        if code != 0 and absent(RUNNER_STATE, lambda d: runner_exec(container, ["ls", "-A", d], user="root")):
            return None
    except DOCKER_FAILURES as e:
        raise RecordUnreachable(f"the exec failed ({type(e).__name__}: {str(e)[:120]})") from None
    if code != 0:
        raise RecordUnreadable(f"cat exited {code}: {out.decode(errors='replace').strip()[:120]}")
    return out


def _parse(raw: bytes | None) -> dict:
    """The record in `raw`, {} for none; RecordUnreadable when its readers could not read it."""
    if raw is None:
        return {}
    try:
        state = json.loads(raw)
    except ValueError as e:
        raise RecordUnreadable(f"the record holds no JSON ({e})") from None
    if not isinstance(state, dict):
        raise RecordUnreadable(f"the record holds no JSON object (a {type(state).__name__})")
    if (why := _malformed(state)) is not None:
        raise RecordUnreadable(f"the record is malformed: {why}")
    return state


def runner_state(container) -> dict:
    """The runner's record, {} when it holds none. Raises RecordUnreachable or RecordUnreadable."""
    return _parse(_read_raw(container))


def _malformed(state: dict) -> str | None:
    """What of record `state` its readers cannot read, None when they can. A bad cool-down or capability entry is no
    fault of the record: `Cooling.of` and `capabilities_of` leave it out."""
    conform = state.get("conform", {})
    if not isinstance(conform, dict):
        return "its conform field is no JSON object"
    for binding, rec in conform.items():
        if not (isinstance(rec, dict) and isinstance(rec.get("ts"), str) and isinstance(rec.get("ok"), bool)
                and isinstance(rec.get("fails", 1), int) and isinstance(rec.get("acked", ""), str)):
            return f"its conform record of {binding[:60]} is not {{ts, ok, fails, acked}}"
    updated = state.get("updated", {})
    if not isinstance(updated, dict) or not isinstance(updated.get("ts", ""), str):
        return "its updated field is not {ts, component, version}"
    if not isinstance(state.get("cooling", {}), dict):
        return "its cooling field is no JSON object"
    return None


def _swap(container, state: dict, read: bytes | None) -> bool:
    """Put `state` in place of the record whose bytes the write read (`read`, None for none). False, with nothing
    replaced, when the record changed since."""
    # root's file in root's directory: a session, which runs as the runner's user, cannot write it
    rel = RUNNER_STATE.lstrip("/")
    tmp = f"{rel}.{secrets.token_hex(8)}.new"
    runner_write(container, "/", {tmp: json.dumps(state, sort_keys=True).encode()}, dirs=(rel.rsplit("/", 1)[0],))
    seen = "absent" if read is None else hashlib.sha256(read).hexdigest()
    code, out = runner_exec(container, ["flock", _LOCK, "sh", "-c", _SWAP, "sh", RUNNER_STATE, seen, f"/{tmp}"],
                            user="root")
    if code == _CONFLICT:
        return False
    if code != 0:
        raise OSError(f"the record was not moved into place: exit {code}: {out.strip()[:120]}")
    return True


def _update(container, change: Callable[[dict], bool], *, afresh: bool = False) -> bool:
    """Write the record with `change` made to it in place, and return whether it wrote. `change` returns False for
    nothing to write, and runs again on a new read when another write came between."""
    for _ in range(_TRIES):
        raw = _read_raw(container)      # one that is not answered raises, `afresh` or not: the record may be good
        try:
            state = _parse(raw)
        except RecordUnreadable:
            if not afresh:
                raise
            state = {}
        if not change(state):
            return False
        if _swap(container, state, raw):
            return True
    raise OSError(f"the record changed under each of {_TRIES} writes: another process writes it without pause")


def conform_records(state: dict) -> dict:
    return state.get("conform") or {}


def updated_at(state: dict) -> str:
    """When a component of the runner was last updated in place, "" for never in this container."""
    return str((state.get("updated") or {}).get("ts") or "")


def fails(rec: object) -> int:
    """The consecutive failed conform runs and heal probes in a binding's record; 0 when it passed or has no record."""
    if not isinstance(rec, dict) or not rec or rec.get("ok"):
        return 0
    n = rec.get("fails")                    # a failed record without the count is one failure
    return n if isinstance(n, int) and n > 0 else 1


def _why(rec: object) -> str:
    """What failed, "" when the binding passed or its record does not say."""
    return str(rec.get("why") or "") if fails(rec) and isinstance(rec, dict) else ""


def _ran_at(rec: object) -> str:
    return str(rec.get("ts", "")) if isinstance(rec, dict) else ""


def runner_of(cfg: dict, binding: str) -> str | None:
    """The runner serving `binding`, None when it is no binding or names no runner."""
    bc = (cfg.get("bindings") or {}).get(binding)
    runner = bc.get("runner") if isinstance(bc, dict) else None
    return runner if isinstance(runner, str) and runner else None


def bindings_by_runner(cfg: dict, runners: Collection[str] | None = None) -> dict[str, list[str]]:
    """The bindings of `cfg` under the runner serving them, for the runners in `runners` or, without it, for every
    runner a binding names."""
    out: dict[str, list[str]] = {}
    for b in cfg.get("bindings") or {}:
        if (r := runner_of(cfg, b)) is not None and (runners is None or r in runners):
            out.setdefault(r, []).append(b)
    return out


def provider_of(cfg: dict, binding: str) -> str:
    """The provider serving a binding's model: the `model` up to its first `/`. The bindings of one provider share its
    account, but not always its rate limit (`limited_model`)."""
    model = str(((cfg.get("bindings") or {}).get(binding) or {}).get("model") or binding)
    return model.split("/", 1)[0]


# The variable of a runner's environment that holds each provider's API key. The names are pi's.
PROVIDER_KEYS: dict[str, str] = {"anthropic": "ANTHROPIC_API_KEY", "openai": "OPENAI_API_KEY",
                                 "mistral": "MISTRAL_API_KEY", "opencode-go": "OPENCODE_API_KEY"}


def provider_bindings(cfg: dict, provider: str) -> set[str]:
    return {b for b in (cfg.get("bindings") or {}) if provider_of(cfg, b) == provider}


def declared(cfg: dict, binding: str, key: str) -> Any:
    """`runtime.providers.<provider>.<key>` of the provider of `binding`, or its default."""
    provider = ((cfg.get("runtime") or {}).get("providers") or {}).get(provider_of(cfg, binding))
    return D.pick(provider, D.PROVIDER, key)


def limited_model(cfg: dict, binding: str) -> str:
    """The model whose own allowance a rate limit on `binding` spends, "" when the provider's models share the
    account's."""
    model = _model(cfg, binding) or ""
    return model if "/" in model and declared(cfg, binding, "rate_limit") == "model" else ""


@dataclass(frozen=True)
class Cooling:
    """A pause in the use of a provider's bindings, or of those of one model alone. It ends at `until`, or before when
    the operator clears it."""
    provider: str
    cause: str              # an `ending.CoolCause` value
    until: float            # epoch seconds
    since: str
    note: str = ""          # the error that started it
    model: str = ""         # a binding's whole `model` value; "": the provider cools

    @property
    def key(self) -> str:
        """Its name in a runner's record and to the operator."""
        return self.model or self.provider

    @property
    def what(self) -> str:
        """What cools, for a log line or a notice."""
        return f"model {self.model}" if self.model else f"provider {self.provider}"

    def record(self) -> dict:
        return {"cause": self.cause, "until": utc_precise(self.until), "since": self.since, "note": self.note}

    @classmethod
    def of(cls, key: str, rec: object) -> Cooling | None:
        """A record's entry under `key`, None when it does not parse. A key with a `/` names a model, any other a
        provider."""
        if not isinstance(rec, dict):
            return None
        until = parse_stamp(rec.get("until"))
        if until is None:
            return None
        provider, slash, _id = key.partition("/")
        return cls(provider, str(rec.get("cause") or ""), until.timestamp(), str(rec.get("since") or ""), str(rec.get("note") or ""),
                   key if slash else "")


def cooled_bindings(cfg: dict, cooling: Cooling) -> set[str]:
    names = provider_bindings(cfg, cooling.provider)
    return {b for b in names if _model(cfg, b) == cooling.model} if cooling.model else names


def cooling_named(key: str, name: str) -> bool:
    """Whether the operator's `name` means the cool-down keyed `key`. A provider's name means those of its models
    too."""
    return name in (key, key.partition("/")[0])


@dataclass(frozen=True)
class ProbeResult:
    """A heal probe's outcome."""
    binding: str
    ok: bool


def heal_after(fails: int, base: float) -> float:
    """The seconds a binding waits for its heal probe after `fails` failed runs in a row: `base`, doubled per failed run
    after the first, at most HEAL_MAX_S."""
    return min(base * 2.0 ** min(max(fails - 1, 0), 32), HEAL_MAX_S)


def heal_due(failed_at: str, fails: int, now: float, base: float) -> bool:
    """Whether a binding whose last failed run is stamped `failed_at` waited long enough for its heal probe."""
    at = parse_stamp(failed_at)
    return at is not None and now - at.timestamp() >= heal_after(fails, base)


# ---------------------------------------------------------------- writes

def mark_updated(container, component: str, version: str | None) -> None:
    """Record an in-place update, after which every binding on the runner is due a conform run."""
    def change(state: dict) -> bool:
        state["updated"] = {"ts": utc_precise(), "component": component, "version": version}
        return True
    _update(container, change)


def capabilities_of(rec: object) -> dict[str, bool | int] | None:
    """The valid ones of a model's recorded capabilities, `images` and `context` (in tokens); None when neither is."""
    if not isinstance(rec, dict):
        return None
    out: dict[str, bool | int] = {}
    if isinstance(rec.get("images"), bool):
        out["images"] = rec["images"]
    ctx = rec.get("context")
    if isinstance(ctx, int) and not isinstance(ctx, bool) and ctx > 0:
        out["context"] = ctx
    return out or None


def _model(cfg: dict, binding: str) -> str | None:
    return ((cfg.get("bindings") or {}).get(binding) or {}).get("model")


def record_conform(client, cfg: dict, results: Sequence) -> list[str]:
    """Record the results of a full conform run, or a heal probe's `ProbeResult`, in each binding's runner. Returns a
    line for each runner whose record could not be written."""
    errors: list[str] = []
    held = bindings_by_runner(cfg)
    for runner, (c, rows) in _by_runner(client, cfg, results, errors).items():
        def change(state: dict, rows: Sequence = rows) -> bool:
            runs = state.setdefault("conform", {})
            ts = utc_precise()
            for r in rows:
                # a heal probe names no cause: the one of the last failed full run stays
                why = getattr(r, "why", "") or _why(runs.get(r.binding))
                runs[r.binding] = ({"ts": ts, "ok": True} if r.ok
                                   else {"ts": ts, "ok": False, "fails": fails(runs.get(r.binding)) + 1,
                                         **({"why": why[:WHY_CHARS]} if why else {})})
                if (caps := capabilities_of(getattr(r, "capabilities", None))) and (model := _model(cfg, r.binding)):
                    kept = state.get("capabilities")
                    state["capabilities"] = {**(kept if isinstance(kept, dict) else {}), model: caps}
            return True
        try:
            _update(c, change, afresh=_whole_run(rows, held.get(runner, [])))
        except RecordUnreachable as e:
            errors.append(f"{runner}: conform record not written: the runner did not answer its read ({e})")
        except RecordUnreadable as e:
            errors.append(f"{runner}: conform record unreadable, not written ({e}): a conform run of every binding on "
                          "the runner replaces it")
        except Exception as e:  # noqa: BLE001
            errors.append(f"{runner}: conform record not written: {str(e)[:120]}")
    return errors


def _whole_run(rows: Sequence, bindings: Collection[str]) -> bool:
    """Whether `rows` are full-run results that cover every binding in `bindings`."""
    return not any(isinstance(r, ProbeResult) for r in rows) and set(bindings) <= {r.binding for r in rows}


def ack_conform(client, cfg: dict, bindings: list[str]) -> tuple[list[str], list[str]]:
    """Mark each binding's recorded failure as real, so that it is skipped as a role's primary too. The next result
    recorded drops the mark. Returns (the bindings marked, a line for each binding or runner that could not be)."""
    acked: list[str] = []
    problems: list[str] = []
    for runner, (c, names) in _by_runner(client, cfg, bindings, problems).items():
        found: list[str] = []

        def change(state: dict, names: list[str] = names, found: list[str] = found) -> bool:
            runs = conform_records(state)
            found[:] = [b for b in names if fails(runs.get(b))]
            for b in found:
                runs[b]["acked"] = utc_precise()
            return bool(found)
        try:
            _update(c, change)
            problems += [f"{b}: no failed full conform recorded — nothing to acknowledge" for b in names if b not in found]
            acked += found
        except Exception as e:  # noqa: BLE001
            problems.append(f"{runner}: conform record not written: {str(e)[:120]}")
    return acked, problems


def record_cooling(client, cfg: dict, coolings: Iterable[Cooling]) -> list[str]:
    """Record cool-downs on every runner that serves a binding they cover. A recorded one that ends later stays.
    Returns a line for each runner whose record could not be written."""
    items = list(coolings)
    errors: list[str] = []
    covered = {c.key: cooled_bindings(cfg, c) for c in items}
    names = sorted({b for bindings in covered.values() for b in bindings})
    for runner, (c, held) in _by_runner(client, cfg, names, errors, "cool-down not recorded").items():
        def change(state: dict, held: list[str] = held) -> bool:
            now = time.time()
            kept = {k: Cooling.of(k, r) for k, r in (state.get("cooling") or {}).items()}
            rows = {k: cool.record() for k, cool in kept.items() if cool is not None and cool.until > now}
            for cool in items:
                old = kept.get(cool.key)
                if covered[cool.key].intersection(held) and (old is None or old.until < cool.until):
                    rows[cool.key] = cool.record()
            state["cooling"] = rows
            return True
        try:
            _update(c, change)
        except Exception as e:  # noqa: BLE001
            errors.append(f"{runner}: cool-down not recorded: {str(e)[:120]}")
    return errors


def clear_cooling(client, cfg: dict, names: Sequence[str]) -> tuple[list[str], list[str]]:
    """End the cool-downs that `names` mean (`cooling_named`) on every runner. Returns (the keys of those that were in
    force, a line for each runner whose record could not be read or written)."""
    cleared: set[str] = set()
    problems: list[str] = []
    now = time.time()
    for name, rcfg in ((cfg.get("runtime") or {}).get("runners") or {}).items():
        ended: set[str] = set()

        def change(state: dict, ended: set[str] = ended) -> bool:
            rows = state.get("cooling") or {}
            gone = [k for k in rows if any(cooling_named(k, n) for n in names)]
            ended.clear()
            ended.update(k for k in gone if (entry := Cooling.of(k, rows[k])) is not None and entry.until > now)
            state["cooling"] = {k: r for k, r in rows.items() if k not in gone}
            return bool(gone)
        try:
            _update(running_container(client, rcfg["container"]), change)
            cleared |= ended
        except Exception as e:  # noqa: BLE001
            problems.append(f"{name}: cool-down not cleared: {str(e)[:120]}")
    return sorted(cleared), problems


def _by_runner(client, cfg: dict, rows: Sequence, errors: list[str],
               what: str = "conform record not written") -> dict[str, tuple]:
    """`rows` (conform results or binding names) by their binding's runner, with its container. A runner out of reach
    gets a line in `errors`, and so does a name, but not a result, whose binding has no configured runner."""
    runners = (cfg.get("runtime") or {}).get("runners", {})
    grouped: dict[str, list] = {}
    for r in rows:
        name = r if isinstance(r, str) else r.binding
        runner = runner_of(cfg, name)
        if runner is not None and runner in runners:
            grouped.setdefault(runner, []).append(r)
        elif isinstance(r, str):
            errors.append(f"{name}: not a binding with a configured runner")
    out: dict[str, tuple] = {}
    for runner, items in grouped.items():
        try:
            out[runner] = (running_container(client, runners[runner]["container"]), items)
        except Exception as e:  # noqa: BLE001
            errors.append(f"{runner}: {what}: {str(e)[:120]}")
    return out


# ---------------------------------------------------------------- the per-binding projection

def _health_of(rec: object, updated: str) -> Health | None:
    """One binding's health from its record and the time of its runner's last update; None without a record."""
    if not isinstance(rec, dict) or not rec:
        return None
    if n := fails(rec):
        return Health.FAILED if n >= REPEAT_FAILS or rec.get("acked") else Health.FAILED_ONCE
    return Health.STALE if updated and _ran_at(rec) < updated else Health.OK


class Records(dict[str, Health]):
    """Every binding's `Health`, one without a record left out, and what else the runners' records hold for binding
    selection."""

    def __init__(self, health: Mapping[str, Health] | None = None, *, failed: Mapping[str, tuple[str, int]] | None = None,
                 cooling: Mapping[str, Cooling] | None = None, read: bool = False,
                 capabilities: Mapping[str, Mapping[str, bool | int]] | None = None,
                 unreadable: Mapping[str, str] | None = None, unreached: Collection[str] = (),
                 why: Mapping[str, str] | None = None):
        super().__init__(health or {})
        # failed binding -> (the stamp of its last failed run, the consecutive failed runs)
        self.failed: dict[str, tuple[str, int]] = dict(failed or {})
        self.why: dict[str, str] = dict(why or {})      # failed binding -> what failed, "" when its record does not say
        # by binding, one whose model data is unknown left out
        self.capabilities: dict[str, Mapping[str, bool | int]] = dict(capabilities or {})
        # by `Cooling.key`, those that ran out included; None: no record was read, which says nothing of cool-downs
        self.cooling: dict[str, Cooling] | None = dict(cooling or {}) if read else None
        self.unreadable: dict[str, str] = dict(unreadable or {})        # runner -> why its record could not be read
        self.unreached: frozenset[str] = frozenset(unreached)           # those of them that did not answer the read

    def active(self, now: float) -> list[Cooling]:
        """The cool-downs in force at `now` (epoch seconds), sorted by key."""
        return sorted((c for c in (self.cooling or {}).values() if c.until > now), key=lambda c: c.key)


def read_runners(client, cfg: dict) -> Records:
    """Every running runner's record, read once. A runner that does not run, or that docker cannot look up, adds
    nothing."""
    runners = (cfg.get("runtime") or {}).get("runners") or {}
    out: dict[str, Health] = {}
    failed: dict[str, tuple[str, int]] = {}
    whys: dict[str, str] = {}
    caps: dict[str, Mapping[str, bool | int]] = {}
    cooling: dict[str, Cooling] = {}
    unreadable: dict[str, str] = {}
    unreached: set[str] = set()
    read = False
    if client is None:
        return Records()
    held = bindings_by_runner(cfg, runners)
    for name, rcfg in runners.items():
        bindings = held.get(name, [])
        if not bindings or not (rcfg or {}).get("container"):
            continue
        try:
            c = running_container(client, rcfg["container"])
        except RunnerUnavailable:
            continue
        try:
            state = runner_state(c)
        except RecordUnreadable as e:
            unreadable[name] = str(e)
            if isinstance(e, RecordUnreachable):
                unreached.add(name)
            out.update(dict.fromkeys(bindings, Health.UNREADABLE))
            continue
        read = True
        runs, updated = conform_records(state), updated_at(state)
        models = state.get("capabilities")
        models = models if isinstance(models, dict) else {}
        for b in bindings:
            if (h := _health_of(runs.get(b), updated)) is not None:
                out[b] = h
            if n := fails(runs.get(b)):
                failed[b] = (_ran_at(runs.get(b)), n)
                whys[b] = _why(runs.get(b))
            if (cap := capabilities_of(models.get(_model(cfg, b)))) is not None:
                caps[b] = cap
        for key, rec in (state.get("cooling") or {}).items():
            if (cool := Cooling.of(key, rec)) is not None and (key not in cooling or cooling[key].until < cool.until):
                cooling[key] = cool
    return Records(out, failed=failed, why=whys, cooling=cooling, read=read, capabilities=caps, unreadable=unreadable,
                   unreached=unreached)


def read_for_selection(client, cfg: dict) -> Records:
    """`read_runners` for binding selection. It raises when a running runner did not answer, which says nothing of its
    bindings: the caller keeps the records it read last."""
    records = read_runners(client, cfg)
    if records.unreached:
        raise RecordUnreachable("; ".join(f"{r}: {records.unreadable[r]}" for r in sorted(records.unreached)))
    return records


def health_of(results: Mapping[str, str], binding: str) -> str:
    """`binding`'s health in what `read_runners` returned, `not run` when it has none."""
    return results.get(binding, Health.NOT_RUN)


def is_unchecked(health: str | None) -> bool:
    """Whether a binding is due a conform run: it has no record, or none since its runner's last update."""
    return health in (None, Health.NOT_RUN, Health.STALE)


def unfit(results: Mapping[str, str]) -> dict[str, str]:
    """The bindings that failed or whose record cannot be read, with their health."""
    return {b: h for b, h in results.items() if h in (Health.FAILED, Health.FAILED_ONCE, Health.UNREADABLE)}


def skipped(health: str | None, *, primary: bool) -> bool:
    """Whether binding selection passes over a binding of this health, as the role's `primary` or as another."""
    return health in (Health.FAILED, Health.UNREADABLE) or (health == Health.FAILED_ONCE and not primary)


# ---------------------------------------------------------------- the runner aggregate

def runner_status(state: dict, bindings: list[str]) -> str | None:
    """One line over all of a runner's `bindings`, None without any. It counts neither repeated failures nor
    acknowledgements: `skipped` alone says what is passed over."""
    if not bindings:
        return None
    runs = conform_records(state)
    updated = updated_at(state)
    # a binding that never ran counts here too
    if updated and any(_ran_at(runs.get(b)) < updated for b in bindings):
        return "not run since update"
    if any(b not in runs for b in bindings):
        return "not run"
    bad = [b for b in bindings if not runs[b].get("ok")]
    return f"failed: {', '.join(bad)}" if bad else "ok"


def runner_conform(client, cfg: dict, name: str, rcfg: dict) -> str | None:
    """`runner_status` of runner `name`, or why its record cannot be read; None when the runner does not run or docker
    cannot look it up."""
    try:
        c = running_container(client, rcfg["container"])
    except RunnerUnavailable:
        return None
    try:
        return runner_status(runner_state(c), bindings_by_runner(cfg).get(name, []))
    except RecordUnreadable as e:
        return f"unreadable: {e}"
