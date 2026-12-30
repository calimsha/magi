"""Which bindings a pick may use at this moment: what cools, what is full, which runners are down, what the conformance
checks found and what each model can do. `Capacity.pick` is the one binding pick that reads all of it.
docs/architecture/sessions.md tells the cool-downs, the full providers and the binding health.

- A cool-down of a provider or a model is kept in the runners' records, which other processes read and write. One this
  process starts is in force here at once and saved at the next `flush`. One that another process started, or that the
  operator cleared, counts here once the records are read again.
- The cool-down of a runner that is down is this process's alone.
- A binding that failed its conformance checks comes back by a passing run or a heal probe. A probe is made only for a
  binding that a pick wanted."""
from __future__ import annotations

import asyncio
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from collections.abc import Set as AbstractSet

from magi.clock import utc_precise, utc_stamp
from magi.runtime import health
from magi.runtime.ending import CoolCause, Ending, provider_cause
from magi.runtime.provider_errors import retry_after

from . import policy as P

CONFORM_REFRESH_S = 120.0     # the runners' records (conform results, cool-downs) are re-read at most this often
# seconds a cool-down lasts, by its cause; a rate limit whose error names a wait lasts that long instead
COOLDOWN_S = {CoolCause.BILLING: 21600.0, CoolCause.RATE_LIMIT: 600.0, CoolCause.OUTAGE: 120.0}
RUNNER_COOLDOWN_S = 60.0      # how long the bindings of a runner that is down are passed over
CONFORM_HEAL_S = 1800.0       # how long a binding that failed once waits for its heal probe (`health.heal_after`)


class Capacity:
    def __init__(self, cfg: dict, log, read_conform: Callable[[], Mapping[str, str]] | None = None,
                 save_cooling: Callable[[Sequence[health.Cooling]], list[str]] | None = None):
        self.cfg = cfg
        self._log = log
        self.inflight: dict[str, int] = {}                 # binding -> sessions running on it
        self.cooling: dict[str, health.Cooling] = {}       # by `Cooling.key`; ends by wall clock, which processes share
        self.runner_cooldown: dict[str, float] = {}        # binding -> monotonic time until which its runner counts as down
        self._down: dict[str, dict] = {}                   # runner -> how it failed, until a session starts on it
        self.conform: Mapping[str, str] = {}               # binding -> its `health.Health` (absent: no full conform recorded)
        self.capabilities: Mapping[str, Mapping[str, object]] = {}   # binding -> its model's data as its runner reported it
        self._failed: Mapping[str, tuple[str, int]] = {}   # failed binding -> (its last failed run's stamp, consecutive failed runs)
        self._read_conform = read_conform
        self._save_cooling = save_cooling
        self._conform_at: float | None = None
        self._conform_seen: list[str] = []                 # the conform notices last logged
        self._unsaved: set[str] = set()                    # keys of the cool-downs this process started or extended, not yet saved
        self._save_problems: set[str] = set()              # save failures already logged
        self._forced_picks: set[tuple[str, str]] = set()   # (role, binding) logged as picked while no candidate was free
        self._lacking_seen: set[tuple[str, str]] = set()   # (role, binding) logged as passed over for a capability it lacks
        self._wanted: set[str] = set()                     # probe-due bindings a pick needed: their heal probe runs next
        self.probing: set[str] = set()                     # the bindings whose heal probe runs or is not saved yet
        self._probes_ended = 0                             # heal probes ended: a re-read spanning one is not taken

    def refresh_cfg(self, cfg: dict) -> None:
        self.cfg = cfg

    async def refresh_conform(self) -> None:
        """Read the runners' records again, off the event loop and at most every CONFORM_REFRESH_S. Never beside a heal
        probe: a record read before its outcome is saved would undo it."""
        if self._read_conform is None or self.probing:
            return
        if self._conform_at is not None and time.monotonic() - self._conform_at < CONFORM_REFRESH_S:
            return
        self._conform_at, ended = time.monotonic(), self._probes_ended
        try:
            record = await asyncio.to_thread(self._read_conform)
        except Exception as e:  # noqa: BLE001 - a read that fails (a runner that did not answer) keeps the last records
            self._log(f"  conform records not read, the last read stands: {e}")
            return
        if not self.probing and ended == self._probes_ended:
            self._take_conform(record)

    def load_conform(self) -> None:
        """Read the runners' records at once, for the picks of a run's start."""
        if self._read_conform is None:
            return
        self._conform_at = time.monotonic()
        try:
            record = self._read_conform()
        except Exception as e:  # noqa: BLE001 - a read that fails (a runner that did not answer) keeps the last records
            self._log(f"  conform records not read, the last read stands: {e}")
            return
        self._take_conform(record)

    def _take_conform(self, record: Mapping[str, str]) -> None:
        """Go by `record` from here on, and log its notices when they changed."""
        self.conform = record
        if isinstance(record, health.Records):
            self._failed = record.failed
            self.capabilities = record.capabilities
            if record.cooling is not None:
                self._adopt_cooling(record.cooling)
        notices = self.conform_notices()
        if notices == self._conform_seen:
            return
        self._conform_seen = notices
        for n in notices:
            self._log(f"  {n}")

    def unfit(self) -> Mapping[str, str]:
        """The bindings that failed or whose record cannot be read, with their health. `policy.conform_skips` says which
        picks skip them."""
        return health.unfit(self.conform)

    def unchecked(self) -> list[str]:
        """The bindings of the roles' chains without a conform run since their runner's last update. They are used."""
        return sorted(b for b in P.role_bindings(self.cfg) if health.is_unchecked(self.conform.get(b)))

    def unrecorded(self) -> list[str]:
        """The bindings of the roles' chains without any conform record."""
        return sorted(b for b in P.role_bindings(self.cfg)
                      if health.health_of(self.conform, b) == health.Health.NOT_RUN)

    def conform_notices(self) -> list[str]:
        """The heartbeat's conform warnings: where each unfit binding is skipped and where it is still used, then the
        unchecked ones. None before the first read."""
        if self._conform_at is None:
            return []
        roles = {r: rc or {} for r, rc in (self.cfg.get("roles") or {}).items()}     # a null role names nothing
        causes = self.conform.unreadable if isinstance(self.conform, health.Records) else {}
        out: list[str] = []
        for b, how in sorted(self.unfit().items()):
            if how != health.Health.FAILED_ONCE:
                cause = causes.get(health.runner_of(self.cfg, b) or "") if how == health.Health.UNREADABLE else None
                out.append(f"conform {how}: {b} (skipped{f': {cause}' if cause else ''})")
                continue
            primary = sorted(r for r, rc in roles.items() if rc.get("binding") == b)
            other = sorted(r for r, rc in roles.items() if b in (rc.get("fallback") or []) or b in P.escalation(self.cfg, r))
            used = f"used as the primary of {', '.join(primary)} until a repeat failure or `magi runtime conform --ack`"
            out.append(f"conform failed once: {b} ("
                       + "; ".join(([f"skipped as a fallback or escalation of {', '.join(other)}"] if other else [])
                                   + ([used] if primary else [])) + ")")
        unchecked = self.unchecked()
        return out + ([f"conform not run: {', '.join(unchecked)} (used anyway)"] if unchecked else [])

    # ---------------------------------------------------------------- cooling

    def cooling_bindings(self) -> set[str]:
        """Every binding that a provider's or a model's cool-down in force covers."""
        now = time.time()
        return {b for c in self.cooling.values() if c.until > now for b in health.cooled_bindings(self.cfg, c)}

    def avoid(self) -> set[str]:
        """The bindings a pick passes over while another one is free: those that cool, and those whose runner is
        down."""
        mono = time.monotonic()
        return self.cooling_bindings() | {b for b, until in self.runner_cooldown.items() if until > mono}

    def unavailable(self) -> set[str]:
        """The bindings of `avoid` whose runner is down."""
        now = time.monotonic()
        return {b for b, until in self.runner_cooldown.items() if until > now}

    def expire(self) -> None:
        """Drop the cool-downs that ran out, and log each."""
        now = time.time()
        for key, c in list(self.cooling.items()):
            if c.until <= now:
                del self.cooling[key]
                self._unsaved.discard(key)
                self._forced_picks.clear()
                self._log(f"  {c.what} cooled down ({c.cause}) — {self._covered(c)} available again")
        mono = time.monotonic()
        for b, until in list(self.runner_cooldown.items()):
            if until <= mono:
                del self.runner_cooldown[b]
                self._log(f"  binding {b}: runner cooldown over — retrying it")

    def _covered(self, cooling: health.Cooling) -> str:
        """The bindings a cool-down covers, as a log line names them."""
        return ", ".join(sorted(health.cooled_bindings(self.cfg, cooling)))

    def cooling_seconds(self, cause: CoolCause, error: str | None) -> float:
        """How many seconds a cool-down for `cause` lasts."""
        if cause is CoolCause.RATE_LIMIT and (asked := retry_after(error or "")) is not None:
            return asked
        return COOLDOWN_S[cause]

    def provider_failed(self, binding: str, status: Ending | str, error: str | None) -> health.Cooling | None:
        """Start the cool-down that a failed session on `binding` calls for, or lengthen the one in force, never shorten
        it. Returns the one in force, None when the failure is not the provider's."""
        cause = provider_cause(status, error)
        if cause is None:
            return None
        now = time.time()
        secs = self.cooling_seconds(cause, error)
        new = health.Cooling(health.provider_of(self.cfg, binding), cause.value, now + secs, utc_precise(now),
                             " ".join((error or "").split())[:200],
                             health.limited_model(self.cfg, binding) if cause is CoolCause.RATE_LIMIT else "")
        old = self.cooling.get(new.key)
        live = old is not None and old.until > now
        if old is not None and live and old.until >= new.until:
            return old
        self.cooling[new.key] = new
        self._unsaved.add(new.key)
        self._forced_picks.clear()
        if not live or old is None or old.cause != new.cause or new.until - old.until >= 60:
            self._log(f"  {new.what} cooling {secs:.0f}s ({cause}" + (f": {new.note[:120]}" if new.note else "")
                      + f") — {self._covered(new)} passed over until " + utc_stamp(new.until))
        return new

    def _adopt_cooling(self, recorded: Mapping[str, health.Cooling]) -> None:
        """Take the cool-downs of the runners' records for this process's, and keep the ones it has not saved yet."""
        now = time.time()
        merged = {key: c for key, c in recorded.items() if c.until > now}
        for key in self._unsaved:
            mine = self.cooling.get(key)
            if mine is not None and (key not in merged or merged[key].until < mine.until):
                merged[key] = mine
        for key, c in sorted(self.cooling.items()):
            if key not in merged and c.until > now:
                self._log(f"  {c.what} cool-down cleared — {self._covered(c)} available again")
        for key, c in sorted(merged.items()):
            if key not in self.cooling or self.cooling[key].until <= now:
                self._log(f"  {c.what} cooling ({c.cause}, recorded in its runner) until {utc_stamp(c.until)}")
        if merged.keys() != self.cooling.keys():
            self._forced_picks.clear()
        self.cooling = merged

    async def flush(self) -> None:
        """Save the cool-downs this process started or lengthened in the runners' records, off the event loop. After a
        failure the next flush tries them again."""
        if not self._unsaved or self._save_cooling is None:
            return
        keys = sorted(key for key in self._unsaved if key in self.cooling)
        self._unsaved.clear()
        try:
            problems = await asyncio.to_thread(self._save_cooling, [self.cooling[key] for key in keys])
        except Exception as e:  # noqa: BLE001 - a failed save keeps the cool-down here and is retried
            problems = [str(e)[:200]]
        if problems:
            self._unsaved.update(key for key in keys if key in self.cooling)
        for line in problems:
            if line not in self._save_problems:
                self._save_problems.add(line)
                self._log(f"  cool-down not saved in the runner record: {line}")

    def cooling_notices(self) -> list[str]:
        """The heartbeat's line for each cool-down in force, with the command that ends it."""
        now = time.time()
        return [f"{c.what} cooling ({c.cause}) until {utc_stamp(c.until)}: {self._covered(c)} passed over — "
                f"`magi runtime cooldowns --clear {c.key}` ends it"
                for c in sorted(self.cooling.values(), key=lambda c: c.key) if c.until > now]

    def runner_failed(self, binding: str, error: str) -> None:
        """Pass over every binding on the runner of `binding` for `RUNNER_COOLDOWN_S`. The runner counts as down from
        its first failure until a session starts on it, however often that time runs out."""
        runner = health.runner_of(self.cfg, binding)
        names = {binding, *(health.bindings_by_runner(self.cfg)[runner] if runner else ())}
        until = time.monotonic() + RUNNER_COOLDOWN_S
        for n in names:
            self.runner_cooldown[n] = until
        down = self._down.setdefault(runner or binding, {"since": utc_stamp(),
                                                         "since_mono": time.monotonic(), "bindings": set()})
        down["bindings"] |= names
        down["error"] = error[:200]
        self._log(f"  runner unavailable ({runner or binding}): {error[:200]} — {', '.join(sorted(names))} cooling for "
                  f"{RUNNER_COOLDOWN_S:.0f}s")

    def runner_up(self, binding: str) -> None:
        """A session started on `binding`: its runner is no longer down."""
        runner = health.runner_of(self.cfg, binding) or binding
        if self._down.pop(runner, None) is not None:
            self._log(f"  runner {runner} is back (a session started on {binding})")

    def runners_down(self) -> list[dict]:
        """The runners that failed and have not started a session since, for the heartbeat."""
        return [{"runner": r, "bindings": sorted(d["bindings"]), "since": d["since"],
                 "down_s": int(time.monotonic() - d["since_mono"]), "error": d.get("error", "")}
                for r, d in sorted(self._down.items())]

    def stalled_runners(self, limit: float) -> list[dict]:
        """The runners down for `limit` seconds or more; none while a session is in flight on a runner that is up."""
        if not self._down:
            return []
        down_bindings = set().union(*(d["bindings"] for d in self._down.values()))
        if any(b not in down_bindings for b in self.inflight):
            return []
        return [r for r in self.runners_down() if r["down_s"] >= limit]

    def snapshot(self) -> dict:
        """The heartbeat's capacity keys."""
        return {"cooled": self.avoid(), "inflight": self.inflight, "runners_down": self.runners_down()}

    # ---------------------------------------------------------------- healing

    def probe_due(self) -> set[str]:
        """The failed bindings whose heal probe is due and not running."""
        if not self._failed:
            return set()
        now = time.time()
        return {b for b, (at, n) in self._failed.items()
                if b not in self.probing and health.heal_due(at, n, now, CONFORM_HEAL_S)}

    def _want(self, role: str, bc: P.BindingChoice | None, *, tried: AbstractSet[str], stuck: bool,
              cls: str | None) -> None:
        """Note the probe-due bindings that `role`'s pick considered up to its choice `bc`: all of its chain when it
        found none, or none that was free."""
        due = self.probe_due()
        if not due:
            return
        for name in P.pick_order(self.cfg, role, stuck=stuck, cls=cls):
            if name in due and name not in tried:
                self._wanted.add(name)
            if bc is not None and name == bc.name and not (bc.cooling or bc.full):
                break

    def heal_wanted(self) -> list[str]:
        """The bindings to probe now, which count as probing until `probe_ended`: those due that a pick wanted. One that
        cools stays wanted."""
        due = self.probe_due()
        self._wanted &= due
        hot = self.cooling_bindings()
        out = sorted(b for b in self._wanted if b not in hot)
        self._wanted -= set(out)
        self.probing.update(out)
        return out

    def probe_ended(self, binding: str) -> None:
        """The heal probe of `binding` ended without an outcome, or its outcome is saved."""
        self.probing.discard(binding)
        self._probes_ended += 1

    def healed(self, binding: str, ok: bool) -> str:
        """Take the outcome of a heal probe, and return it for the log. The caller saves it, then calls
        `probe_ended`."""
        if ok:
            self.conform = {**self.conform, binding: health.Health.OK}
            self._failed = {b: v for b, v in self._failed.items() if b != binding}
            return "passed — back in binding selection"
        n = self._failed.get(binding, ("", 0))[1] + 1
        self.conform = {**self.conform, binding: health.Health.FAILED}
        self._failed = {**self._failed, binding: (utc_precise(), n)}
        wait = health.heal_after(n, CONFORM_HEAL_S)
        return f"failed — skipped, next probe due in {wait / 60:.0f} min"

    # ---------------------------------------------------------------- picks and slots

    def pick(self, role: str, *, tried: AbstractSet[str] = frozenset(), exclude_families: AbstractSet[str] = frozenset(),
             stuck: bool = False, cls: str | None = None, on: str | None = None) -> P.BindingChoice | None:
        """`policy.pick_binding` with what this process knows of the bindings. Where every usable one is full or cools,
        one is taken all the same: either is a delay. `on` holds the conversation the work goes on in, so it never counts
        as full. The bindings it wanted whose heal probe is due are probed next."""
        bc = P.pick_binding(self.cfg, role, exclude_families=exclude_families, tried=tried, stuck=stuck,
                            cooled=self.avoid(), full=self.full() - {on}, unfit=self.unfit(), cls=cls,
                            caps=self.capabilities)
        self._want(role, bc, tried=tried, stuck=stuck, cls=cls)
        for name in P.pick_order(self.cfg, role, stuck=stuck, cls=cls):
            if (role, name) not in self._lacking_seen and (lacks := P.lacking(self.cfg, role, name, self.capabilities)):
                self._lacking_seen.add((role, name))
                self._log(f"  {role}: {name} passed over — it lacks {', '.join(lacks)} (roles.{role}.needs)")
        if bc is not None and (bc.cooling or bc.full) and (role, bc.name) not in self._forced_picks:
            self._forced_picks.add((role, bc.name))
            state, first = ("cooling down", "cooled") if bc.cooling else ("full or cooling down", "full")
            self._log(f"  {role}: every usable binding of its chain is {state} — {bc.name} is used anyway "
                      f"(first {first} wins)")
        return bc

    def full(self) -> set[str]:
        """The bindings that run the most sessions the operator allows (`runtime.providers.<provider>.max_sessions`),
        counted over all that spend one allowance: a model's own (`health.limited_model`), else the provider's."""
        def allowance(b: str) -> str:
            return health.limited_model(self.cfg, b) or health.provider_of(self.cfg, b)
        running = Counter[str]()
        for b, n in self.inflight.items():
            running[allowance(b)] += n
        return {b for b in self.cfg["bindings"]
                if (most := health.declared(self.cfg, b, "max_sessions")) is not None and running[allowance(b)] >= most}

    def reserve(self, binding: str) -> None:
        """Count a session on `binding`."""
        self.inflight[binding] = self.inflight.get(binding, 0) + 1

    def release(self, binding: str) -> None:
        n = self.inflight.get(binding, 1) - 1
        if n <= 0:
            self.inflight.pop(binding, None)
        else:
            self.inflight[binding] = n
