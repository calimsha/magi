"""The registry core: `Command`, the `Ctx` a front-end builds for each invocation, and `execute`, which runs a command.

Every registry command runs through `execute`. The command's pydantic model validates the arguments, the command has to
be available in the current state, and the confirmation is checked here, whatever the front-end showed. A success and a
refusal each leave one audit line through `Ctx.audit`. The web, the console and the CLI only turn their input into a raw
mapping and show the answer."""
from __future__ import annotations

import sqlite3
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field, replace
from functools import cached_property
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, NamedTuple

from docker.errors import DockerException
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError
from pydantic.fields import FieldInfo

from magi.commands.lifecycle import LifecycleError
from magi.config import control as CT
from magi.engagement.layout import (
    LiveRun,
    MagiProcess,
    RunRead,
    eng_ref,
    heartbeat_workers,
    holds_ledger,
    read_heartbeat,
)
from magi.engagement.loader import EngagementError
from magi.state import EventStore, Refused
from magi.state import facets as FC
from magi.state.text import option_word

from .runs import RunManager

if TYPE_CHECKING:
    from magi.coordinator.installs import ToolInstaller
    from magi.runtime.maintenance import ConformJobs, Stack

ConfirmLevel = Literal["none", "confirm", "typed"]
Source = Literal["web", "console", "cli"]
YES = frozenset({"1", "y", "yes", "true", "on"})
NO = frozenset({"", "0", "n", "no", "false", "off"})
META = ("confirm",)                            # front-end keys that are never command arguments
MAX_UPLOAD = 1_000_000                          # bytes of a file argument that sets no `cap` of its own


class CommandError(Exception):
    """A refused command. `status` is its HTTP code: 409 for what the state or the ledger refuses, 428 for a missing
    confirmation."""

    def __init__(self, msg: str, status: int = 409):
        super().__init__(msg)
        self.status = status


class Args(BaseModel):
    """Base of every command's args model: unknown keys are ignored (forms carry presentation fields)."""
    model_config = ConfigDict(extra="ignore")


@dataclass(frozen=True)
class Upload:
    """A file argument's content: what the web form uploaded, the file the CLI read from the operator's path, or the
    file the console names in the engagement's directory for that argument (`Ctx.stored_file`)."""
    name: str
    data: bytes

    @classmethod
    def of(cls, name: str, data: bytes, cap: int) -> Upload:
        """The upload under its base name, without a directory part. It is refused over `cap` bytes."""
        if len(data) > cap:
            raise CommandError(f"{name}: file too large ({cap // 1_000_000} MB max)", 400)
        base = Path(name.replace("\\", "/")).name.replace(" ", "_")
        if not base or base.startswith("."):
            raise CommandError(f"{name!r}: not a file name", 400)
        return cls(base, data)

    @classmethod
    def read(cls, path: Path, cap: int) -> Upload:
        try:
            if path.stat().st_size > cap:
                raise CommandError(f"{path.name}: file too large ({cap // 1_000_000} MB max)", 400)
            return cls(path.name, path.read_bytes())
        except OSError as e:
            raise CommandError(f"{path}: {e.strerror or e}", 400) from None


CT.KINDS[Upload] = "file"


def Pos(default: Any = ..., *, help: str = "", rest: bool = False, metavar: str = "", secret: bool = False,
        files: str = "", cap: int = MAX_UPLOAD, label: str = "", of: str = "", free: bool = False, by: str = "", **kw: Any) -> Any:
    """A positional argument; `Param` explains the options. The value of a `secret` one reaches no audit line. `rest` is
    for the last positional. `of` lists things separated by spaces, first the one a page offers the command at."""
    return Field(default, description=help, json_schema_extra={
        "pos": True, "long": rest, "metavar": metavar, "secret": secret, "files": files, "cap": cap, "label": label, "of": of,
        "free": free, "by": by}, **kw)


def Opt(default: Any = None, *, help: str = "", secret: bool = False, files: str = "", cap: int = MAX_UPLOAD,
        label: str = "", of: str = "", free: bool = False, by: str = "", columns: str = "", **kw: Any) -> Any:
    """An option, with the same settings as `Pos`. With `columns`, each value of a list is a JSON object of these
    keys."""
    return Field(default, description=help, json_schema_extra={
        "pos": False, "secret": secret, "files": files, "cap": cap, "label": label, "of": of, "free": free, "by": by,
        "columns": columns}, **kw)


# annotates a list argument whose items a typed line joins with commas in one word
COMMAS = BeforeValidator(lambda v: [y for x in ([v] if isinstance(v, str) else v) for y in map(str.strip, x.split(",")) if y])


@dataclass(frozen=True, kw_only=True)
class Param(CT.Control):
    """An argument of a command: its control, and how a typed line, a card and the CLI give it."""
    positional: bool
    default: Any
    metavar: str = ""
    files: str = ""                             # file: the engagement subdirectory a console value names a file in
    cap: int = MAX_UPLOAD                       # file: the bytes it takes at most
    by: str = ""                                # what alone gives it: `card`, `line` (a typed one); `form`: a form needs it
    commas: bool = False                        # list: a typed line gives it as one word (COMMAS)

    @property
    def flag(self) -> str:
        return "--" + self.name.replace("_", "-")

    @property
    def rest(self) -> bool:
        """It takes the remainder of a console line."""
        return self.long

    def as_json(self) -> dict[str, Any]:
        out = {k: v for k, v in super().as_json().items() if k not in ("metavar", "files", "cap", "commas")}
        return out | {"required": self.required or self.by == "form"}


def _param(name: str, f: FieldInfo) -> Param:
    extra: dict[str, Any] = f.json_schema_extra if isinstance(f.json_schema_extra, dict) else {}
    read = CT.parts(name, f)
    if columns := str(extra.get("columns") or "").split():
        read["item"] = CT.Control(kind="record", fields=tuple(CT.Control(name=c, label=c.capitalize()) for c in columns))
    return Param(**read, positional=bool(extra.get("pos")), default=None if f.is_required() else f.default,
                 metavar=extra.get("metavar") or "", files=extra.get("files") or "", cap=extra.get("cap", MAX_UPLOAD),
                 by=extra.get("by") or "", commas=COMMAS in f.metadata)


class Redirect(NamedTuple):
    """Where a front-end goes after a command: the engagement `(directory, slug)` on `tab`, else the root `page`."""
    page: str = "/"
    engagement: tuple[str, str] | None = None
    tab: str | None = None


@dataclass
class Ctx:
    """What one invocation acts on and with. `close` releases the ledger and what the front-end made for it."""
    root: Path
    eng_dir: Path | None                        # None for a root command
    source: Source
    runs: RunManager                            # where this front-end starts and stops coordinator runs
    cfg: Callable[[], dict]
    docker: Callable[[], Any]
    # why harness.yaml does not load. magi-web's `cfg` is then the last good config, or {}; the CLI's ends the command
    cfg_error: Callable[[], str | None] = lambda: None
    pods_for: Callable[[Path], Any] | None = None   # the pod backend (`PodOps`) of an engagement directory
    wrapper_remove: Callable[[Path], None] | None = None
    installer: Callable[[], ToolInstaller] | None = None   # relays an approved install; None: the coordinator does
    stack: Stack | None = None                  # what a host command acts on; None: this front-end does not reach it
    conform: ConformJobs | None = None          # None as for `stack`
    audit: Callable[[str, str, bool], None] | None = None     # (action, detail, ok)
    actor: str = "operator"
    proposal: str | None = None                 # the card an approval runs (`{thread}:{message}:{proposal}`)
    # an approved card's: the `handler.spawn` position of the session it was checked against, to which the request is
    # bound
    spawn: int | None = None
    # a gate card's: the opening it was made for, the only one it decides. None: the one pending when the gate is picked
    opening: int | None = None
    # a gate card's: the id of the ledger it was made from; in another ledger it decides nothing. None: the card names
    # none
    ledger: str | None = None
    redirect: Redirect | None = None
    subject: str | None = None                  # the engagement a root command acted on, named in its audit line
    incomplete: bool = False                    # it ran and left a part undone: shown as a failure, audited as ok
    readonly: bool = False                      # the ledger opens read-only: for availability, never for a run
    pod_status: dict[str, Any] | None = None    # the pod's status when the front-end knows it, else read once from `pods`
    on_close: Callable[[], None] | None = None  # releases what the front-end made for this invocation
    lent: bool = False                          # `_store` is the caller's, who closes it
    _store: EventStore | None = field(default=None, repr=False)
    _run: RunRead | None = field(default=None, repr=False)  # the run as the page read it, for `hb` and `live_run`
    _hb: dict[str, Any] | None = field(default=None, repr=False)
    _state: dict[str, Any] | None = field(default=None, repr=False)
    _procs: list[MagiProcess] | None = field(default=None, repr=False)
    _pods: Any = field(default=None, repr=False)

    @property
    def d(self) -> Path:
        if self.eng_dir is None:
            raise CommandError("this command needs an engagement", 400)
        return self.eng_dir

    @property
    def t(self) -> str:
        return self.d.parent.name

    @property
    def s(self) -> str:
        return self.d.name

    @property
    def ref(self) -> str:
        return f"{self.t}/{self.s}" if self.eng_dir is not None else "-"

    @property
    def store(self) -> EventStore:
        if self._store is None:
            if not holds_ledger(self.d):
                raise CommandError(f"no engagement ledger in {self.d}", 404)
            self._store = EventStore(self.d, readonly=self.readonly)
        return self._store

    @property
    def state(self) -> dict[str, Any]:
        """The ledger's state. A read-only Ctx keeps its first read, so that a page's availability shows one version;
        any other reads it afresh, since a command reads it again after what it recorded."""
        if not self.readonly:
            return self.store.state
        if self._state is None:
            self._state = self.store.state
        return self._state

    @property
    def hb(self) -> dict[str, Any]:
        if self._hb is None:
            self._hb = read_heartbeat(self.d) if self._run is None else self._run.heartbeat
        return self._hb

    @property
    def procs(self) -> list[MagiProcess]:
        """The magi processes that run this engagement where this front-end runs coordinators."""
        if self._procs is None:
            ref = eng_ref(self.d)
            self._procs = [p for p in self.runs.processes() if p.eng == ref]
        return self._procs

    @cached_property
    def live_run(self) -> LiveRun | None:
        """The run live on this engagement (`RunManager.live`), None when none is."""
        return self.runs.live(self.d, self.hb) if self._run is None else self._run.live

    @property
    def alive(self) -> bool:
        return self.live_run is not None

    @cached_property
    def live_work(self) -> list[str]:
        """The live runs that hold the stack, read once for all the host commands of a listing."""
        return self.stack.guard().lines() if self.stack is not None else []

    @property
    def workers(self) -> list[str]:
        """The running scope items and worker keys as the heartbeat last listed them ([] without a live run)."""
        return heartbeat_workers(self.hb) if self.alive else []

    @cached_property
    def facets(self) -> dict[str, list[tuple[dict, str]]]:
        """Each coverage row's facets with their states, read once for all the rulings of a listing."""
        with self.store.borrowed() as (st, mp):
            leads = FC.leads_by_row(st)
            return {si: FC.states(st, si, mp, leads=leads) for r in st["coverage"] for si in (r["scope_item"],)}

    @property
    def pods(self) -> Any:
        """This engagement's pod backend. None for a root command or a front-end without one."""
        if self._pods is None and self.eng_dir is not None and self.pods_for is not None:
            self._pods = self.pods_for(self.eng_dir)
        return self._pods

    @property
    def pod(self) -> dict[str, Any]:
        pod = self.pod_status
        if pod is None:
            pod = self.pod_status = self.pods.status() if self.pods is not None else {"status": "unknown"}
        return pod

    def stored_file(self, sub: str, name: str, cap: int) -> Upload:
        """The file a console line names: only one in this engagement's `sub` directory, once links are followed."""
        if self.eng_dir is None or not sub:
            raise CommandError(f"{name}: a file argument is uploaded through the web form or named as a path on the CLI", 400)
        base = (self.d / sub).resolve()
        p = (base / name.strip()).resolve()
        if not p.is_relative_to(base) or not p.is_file():
            raise CommandError(f"{name}: no such file in {sub}/ of {self.ref} (upload it through the web form or name a "
                               "path on the CLI)", 400)
        return Upload.read(p, cap)

    def note(self, action: str, detail: str, ok: bool) -> None:
        if self.audit is not None:
            self.audit(action, detail, ok)

    def close(self) -> None:
        if self._store is not None:
            if not self.lent:
                self._store.close()
            self._store = None
        if self.on_close is not None:
            self.on_close()


def _always(_ctx: Ctx) -> tuple[bool, str]:
    return True, ""


@dataclass(frozen=True)
class Candidate:
    """A value an argument may name, as a form offers it."""
    value: str
    label: str      # its name in words
    hint: str = ""  # more of it
    why: str = ""   # why the command does not take it now, '' when it does


Given = Mapping[str, Any]                       # the arguments given so far, by name
READERS: dict[str, Callable[[Ctx, Given], Iterable[Candidate]]] = {}     # a thing arguments name → its candidates
NONE: dict[str, str] = {}                       # a thing → what a form says while it has no candidate


def reads[F: Callable[[Ctx, Given], Iterable[Candidate]]](thing: str, none: str = "") -> Callable[[F], F]:
    """Declare the one reader of the candidates of `thing`. `none` is what a form says while there is no candidate."""
    def declared(reader: F) -> F:
        READERS[thing], NONE[thing] = reader, none
        return reader
    return declared


def drawn(c: CT.Control) -> dict[str, Any]:
    """Control `c` as a form draws it, with what it says while there is no candidate (`none`)."""
    return {**c.as_json(), "none": next((NONE[thing] for thing in c.of if NONE[thing]), "")}


def candidates(things: Iterable[str], ctx: Ctx, given: Given) -> list[Candidate]:
    """The candidates of `things`, each value once."""
    found: dict[str, Candidate] = {}
    for thing in things:
        for c in READERS[thing](ctx, given):
            found.setdefault(c.value, c)
    return list(found.values())


@dataclass(frozen=True)
class Targets:
    """Which values of its argument `arg` a command takes, answered from state alone."""
    reasons: Mapping[str, str]                  # each value it may name now → why it does not take it, '' when it does
    none: str                                   # why the command is unavailable when it takes none of them
    other: Callable[[str], str] | None = None   # why it does not take a value outside `reasons`; None: it says nothing
    arg: str = "target"

    @classmethod
    def every(cls, values: Iterable[str], none: str, *, arg: str = "target") -> Targets:
        """Targets that take each of `values` and say nothing of another value."""
        return cls(dict.fromkeys(values, ""), none, arg=arg)

    def taken(self) -> list[str]:
        return [v for v, why in self.reasons.items() if not why]

    def why(self, value: str) -> str:
        """Why the command does not take `value` now ('' when it does, or when it says nothing of it)."""
        if value in self.reasons:
            return self.reasons[value]
        return self.other(value) if self.other is not None else ""

    def shown(self, value: str) -> str:
        """`why` as a page says it: `none` for a value it says nothing of."""
        return self.why(value) or ("" if value in self.reasons or self.other is not None else self.none)


@dataclass(frozen=True)
class Command:
    """An operator action. Its availability (`requires`, `targets`) is answered from state alone, before any argument is
    known. A form shows `label`, `summary`, `after` and `undo` to a reader who does not know the code."""
    name: str                                   # as the console and the CLI type it: `scope rule`
    summary: str
    args: type[Args]
    run: Callable[[Ctx, Any], str]              # returns the answer for the operator, raises on refusal
    requires: Callable[[Ctx], tuple[bool, str]] = _always       # (whether it is available, the reason)
    targets: Callable[[Ctx], Targets] | None = None     # the values of one argument; available while it takes one
    # the same for an argument whose values depend on those given before it: the facets of the row a ruling names
    takes: Mapping[str, Callable[[Ctx, Given], Targets]] = field(default_factory=dict)
    offers: tuple[str, ...] = ()                # arguments without targets whose candidates `choices` lists too
    label: str = field(kw_only=True)            # a verb and its object
    after: str = field(default="at once", kw_only=True)         # when it takes effect
    undo: str | None = field(default=None, kw_only=True)        # the command that takes it back; '': it changes nothing
    spells: str = field(default="", kw_only=True)       # the line it is another spelling of: typed, never offered
    confirm: ConfirmLevel = "none"
    confirm_for: Callable[[Any], ConfirmLevel] | None = None    # raises `confirm` for particular arguments
    # the text a typed confirmation must equal; the arguments are None where a page shows the form before they are known
    typed: Callable[[Ctx, Any], str] | None = None
    root: bool = False                         # acts on the engagements root, not one engagement
    host: bool = False                         # a root command that acts on the stack: no card may propose it
    ledger: bool = True                        # the CLI requires the engagement's magi.db

    def answer(self, ctx: Ctx) -> tuple[bool, str, Targets | None]:
        """Whether it is available, the reason, and the targets read for that, which `choices` and `why_not` take."""
        ok, why = self.requires(ctx)
        if not ok or self.targets is None:
            return ok, why, None
        t = self.targets(ctx)
        return (True, why, t) if t.taken() else (False, t.none, t)

    def available(self, ctx: Ctx) -> tuple[bool, str]:
        ok, why, _ = self.answer(ctx)
        return ok, why

    def choices(self, ctx: Ctx, read: Targets | None = None) -> dict[str, list[str]]:
        """The values the UI may offer for each argument of `offers` and `targets`. `read`: the targets `answer`
        read."""
        out = {name: [c.value for c in self.candidates(ctx, name) if not c.why] for name in self.offers}
        if self.targets is not None:
            t = read if read is not None else self.targets(ctx)
            out[t.arg] = t.taken()
        return out

    def candidates(self, ctx: Ctx, name: str, given: Given | None = None) -> list[Candidate]:
        """The values argument `name` may name beside the arguments `given`, each with why the command does not take
        it."""
        given = given or {}
        [p] = [p for p in self.params if p.name == name]
        found = candidates(p.of, ctx, given)
        t = self.takes[name](ctx, given) if name in self.takes else self.targets(ctx) if self.targets is not None else None
        if t is None or t.arg != name:
            return found
        return [replace(c, why=c.why or t.shown(c.value)) for c in found]

    def why_not(self, ctx: Ctx, value: str, read: Targets | None = None) -> str:
        """Why it does not take `value` as a target now, '' when it does or says nothing of it. `read`: as in
        `choices`."""
        if self.targets is None:
            return ""
        return (read if read is not None else self.targets(ctx)).why(value)

    @property
    def slug(self) -> str:
        return self.name.replace(" ", "-")

    @property
    def params(self) -> list[Param]:
        return [_param(n, f) for n, f in self.args.model_fields.items()]

    @property
    def at(self) -> dict[str, str]:
        """Where a page offers it: the most specific thing its arguments name, with the argument that names it. {} for a
        command on the whole engagement and for a spelling."""
        named = [p for p in self.params if p.of and not self.spells]
        return {p.of[0]: p.name for p in [p for p in named if p.name in self.takes]
                or [p for p in named[:1] if p.required or self.targets is not None]}

    @property
    def undone(self) -> str | None:
        """The label of the command `undo` names, else `undo` itself."""
        return get(self.undo).label if self.undo else self.undo

    def level(self, args: Any) -> ConfirmLevel:
        lv = self.confirm_for(args) if self.confirm_for else self.confirm
        order: tuple[ConfirmLevel, ...] = ("none", "confirm", "typed")
        return order[max(order.index(lv), order.index(self.confirm))]

    @property
    def max_level(self) -> ConfirmLevel:
        """The highest level any arguments can need."""
        return "typed" if self.typed else ("confirm" if self.confirm == "confirm" or self.confirm_for else "none")

    @property
    def asks(self) -> tuple[ConfirmLevel, ...]:
        """The confirmations some arguments can need. `/archive` has both: a typed one with `--purge-evidence`."""
        plain = self.confirm == "confirm" or (self.confirm_for is not None and not self.typed)
        return (*(("confirm",) if plain else ()), *(("typed",) if self.typed else ()))

    def usage(self) -> str:
        parts = [f"/{self.name}"]
        for p in sorted(self.params, key=lambda p: p.rest):         # as `line` writes them
            label = p.metavar or ("|".join(p.choices) if p.choices else p.name.replace("_", " "))
            if p.positional:
                label += " …" if p.kind == "list" and not p.commas else ""
                parts.append(f"<{label}>" if p.required else f"[{label}]")
            elif p.kind == "bool":
                parts.append(f"[--no-{p.flag[2:]}]" if p.default else f"[{p.flag}]")
            else:
                parts.append(f"[{p.flag}=N]" if p.kind in ("int", "float") else f"[{p.flag}=FILE]" if p.kind == "file"
                             else f"[{p.flag}=…,…]" if p.commas else f"[{p.flag}=… …]" if p.kind == "list" else f"[{p.flag}=…]")
        return " ".join(parts)

    def parse(self, raw: Mapping[str, Any]) -> Args:
        """The validated arguments of raw front-end values. An optional one given empty gets its default and counts as
        given (`model_fields_set`). A text for a list argument holds one item a line."""
        vals: dict[str, Any] = {}
        for p in self.params:
            if p.name not in raw or raw[p.name] is None:
                continue
            v = raw[p.name]
            if p.kind == "list":
                v = [x.strip() for x in (v.splitlines() if isinstance(v, str) else map(str, v)) if x.strip()]
            elif isinstance(v, str):
                v = v.strip()
                if p.kind == "bool":
                    if v.lower() not in YES | NO:
                        raise CommandError(f"{p.name}: expected yes/no, got {v!r} — usage: {self.usage()}", 400)
                    v = v.lower() in YES
            if v in ("", []):
                if not p.required:
                    vals[p.name] = p.default
                elif p.kind == "str":
                    vals[p.name] = v
                continue
            if p.kind == "file":
                if not isinstance(v, Upload):
                    raise CommandError(f"{p.name}: a file is expected — usage: {self.usage()}", 400)
                v = Upload.of(v.name, v.data, p.cap)
            vals[p.name] = v
        try:
            return self.args.model_validate(vals)
        except ValidationError as e:
            err = e.errors()[0]
            where = ".".join(str(x) for x in err.get("loc") or ()) or "args"
            raise CommandError(f"{where}: {err.get('msg')} — usage: {self.usage()}", 400) from None

    def line(self, args: Args) -> str:
        """The console line of these arguments, which the audit records for every front-end: a secret one never by its
        value, a file by its name, and free text last, since it takes the rest of the line."""
        out = [f"/{self.name}"]
        for p in sorted(self.params, key=lambda p: p.rest):
            v = getattr(args, p.name)
            shown = "[redacted]" if p.secret else v.name if isinstance(v, Upload) else str(v)
            if p.kind == "list" and isinstance(v, list):
                out += [x if p.positional else f"{p.flag}={option_word(str(x))}" for x in ([",".join(v)] if p.commas and v else v)]
            elif p.positional:
                if v not in (None, ""):
                    out.append(shown)
            elif p.kind == "bool":
                if bool(v) != bool(p.default):
                    out.append(p.flag if v else f"--no-{p.flag[2:]}")
            elif v not in (None, "") and v != p.default:
                out.append(f"{p.flag}={option_word(shown)}")
        return " ".join(out)


REGISTRY: dict[str, Command] = {}


def register(cmd: Command) -> Command:
    if cmd.slug in REGISTRY:
        raise ValueError(f"command {cmd.name!r} registered twice")
    REGISTRY[cmd.slug] = cmd
    return cmd


def get(name: str) -> Command:
    """A command by name (`scope rule`) or slug (`scope-rule`)."""
    cmd = REGISTRY.get(name.strip().replace(" ", "-").lower())
    if cmd is None:
        raise CommandError(f"unknown command /{name} — /help lists them", 404)
    return cmd


def offered_at(*things: str) -> tuple[str, ...]:
    """The slugs of the commands a page offers at one of `things`."""
    return tuple(slug for slug, cmd in REGISTRY.items() if cmd.at.keys() & set(things))


def _check_confirm(ctx: Ctx, cmd: Command, args: Args, confirm: str | None) -> None:
    level = cmd.level(args)
    given = (confirm or "").strip()
    if level == "confirm" and given.lower() not in YES:
        raise CommandError(f"{cmd.line(args)} needs confirmation (web: confirm the dialog; console/CLI: add --yes)", 428)
    if level == "typed":
        want = cmd.typed(ctx, args) if cmd.typed else ""
        if not want or given != want:
            raise CommandError(f"{cmd.line(args)} needs the typed confirmation {want!r} (console/CLI: --confirm={want})", 428)


def execute(ctx: Ctx, name: str, raw: Mapping[str, Any], *, confirm: str | None = None) -> str:
    """Run a command and return its answer. CommandError when it is refused, which is audited too unless no command has
    that name. The audit line of a command run from a card names the card."""
    cmd = get(name)
    line = f"/{cmd.name}"
    source = f"{ctx.source} proposal {ctx.proposal}" if ctx.proposal else ctx.source
    try:
        raw = {k: v for k, v in raw.items() if k not in META}
        for p in cmd.params:
            if p.kind == "file" and isinstance(v := raw.get(p.name), str) and v.strip():
                raw[p.name] = ctx.stored_file(p.files, v, p.cap)
        args = cmd.parse(raw)
        line = cmd.line(args)
        try:
            ok, why = cmd.available(ctx)
            if not ok:
                raise CommandError(f"/{cmd.name} is unavailable: {why}", 409)
            _check_confirm(ctx, cmd, args, confirm)
            msg = cmd.run(ctx, args)
        except CommandError:
            raise
        except (Refused, EngagementError, LifecycleError, ValueError, RuntimeError, OSError) as e:
            raise CommandError(str(e).splitlines()[0][:400] if str(e) else type(e).__name__, getattr(e, "status", 409)) from e
        except DockerException as e:                    # Docker (or the run container) unreachable: infrastructure, not a bug
            raise CommandError(f"Docker unavailable: {(str(e).splitlines() or [type(e).__name__])[0][:300]}") from e
    except CommandError as e:
        ctx.note(f"cmd.{cmd.slug}", f"{ctx.ref} [{source}] {line}: refused: {e}", False)
        raise
    ctx.note(f"cmd.{cmd.slug}", f"{ctx.subject or ctx.ref} [{source}] {line}: {msg}", True)
    return msg


@dataclass(frozen=True)
class Outcome:
    """What a command came to: its answer, or its refusal."""
    message: str
    status: int = 200                   # a refusal's is its CommandError's
    incomplete: bool = False            # it ran and left a part undone
    redirect: Redirect | None = None

    @classmethod
    def refused(cls, e: CommandError) -> Outcome:
        return cls(str(e), e.status)

    @property
    def ok(self) -> bool:
        return self.status == 200

    @property
    def well(self) -> bool:
        """It did all it was asked."""
        return self.ok and not self.incomplete


def run_command(ctx: Ctx, name: str, raw: Mapping[str, Any], confirm: str | None = None) -> Outcome:
    """`execute` for a front-end. It releases `ctx` in the same thread."""
    try:
        msg = execute(ctx, name, raw, confirm=confirm)
    except CommandError as e:
        return Outcome.refused(e)
    finally:
        ctx.close()
    return Outcome(msg, incomplete=ctx.incomplete, redirect=ctx.redirect)


def available_actions(ctx: Ctx, target: str | None = None, slugs: Collection[str] | None = None) -> list[dict[str, Any]]:
    """Every command, or those of `slugs`, with its availability and what a form needs. `target` is what a page is
    about: `why_not` says why the command does not take it. A ledger that does not read makes a command unavailable."""
    out: list[dict[str, Any]] = []
    for cmd in REGISTRY.values():
        if slugs is not None and cmd.slug not in slugs:
            continue
        try:
            ok, why, read = cmd.answer(ctx)
            choices = cmd.choices(ctx, read) if ok else {}
            why_not = read.shown(target) if target is not None and read is not None else ""
            if target is not None and read is not None and not why_not and target not in choices.get(read.arg, [target]):
                choices[read.arg].append(target)
        except (CommandError, Refused, EngagementError, OSError, RuntimeError, sqlite3.Error) as e:
            ok, why, choices, why_not = False, str(e), {}, ""
        out.append({"name": cmd.name, "slug": cmd.slug, "label": cmd.label, "summary": cmd.summary, "after": cmd.after,
                    "undo": cmd.undone, "on": cmd.at, "usage": cmd.usage(),
                    "available": ok, "reason": why, "confirm": cmd.confirm, "max_confirm": cmd.max_level,
                    "typed": cmd.typed(ctx, None) if cmd.typed and not cmd.root and ctx.eng_dir is not None else None,
                    "root": cmd.root, "host": cmd.host, "args": [drawn(p) for p in cmd.params], "choices": choices,
                    "why_not": why_not})
    return out
