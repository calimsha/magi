"""The live settings of one engagement: which value of each is in force and where it comes from, and how one is changed.

engagement.yaml stands over the target owner's file and the kind of work's, and those over harness.yaml and the built-in
defaults. No setting takes a default from both an owner and a kind of work. The two profiles are those of the pair the
ledger records, never of an edited file's. A change goes through one locked write of engagement.yaml, whose transaction
records a `setting.set` for each value in force that changed. The ledger records settings and never authors them
(docs/architecture/ledger.md, "Settings, knobs and closed sets").

`SPECS` lists every setting. A described field of a section's model (`_SECTIONS`) and a budget knob become settings by
themselves, and `_specs` names the others."""
from __future__ import annotations

import copy
import json
import textwrap
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ValidationError
from pydantic.fields import FieldInfo

from magi import yamlio
from magi.config import exegol, schema
from magi.config.control import Control, parts
from magi.config.defaults import BUDGETS, value_at
from magi.config.schema import no_binding
from magi.pods.hostsafe import refusals
from magi.state import EventStore
from magi.state import inventory as IV
from magi.state.fold.control import snapshot_cell
from magi.state.models import SettingOrigin
from magi.state.modes import (
    MODES,
    DeadEndClaims,
    Mode,
    Pair,
    UnknownHosts,
    unknown_hosts_default,
)

from .layout import ENGAGEMENT_FILE
from .loader import (
    EngagementError,
    edit_engagement,
    engagement_from,
    engagement_problems,
    fmt_errors,
    load_owner,
    load_work,
    read_doc,
    recorded_pair,
    with_pair,
)
from .models import (
    Admission,
    Budgets,
    Deliverable,
    Engagement,
    Names,
    Pod,
    PromoteAfter,
    Roe,
    RoeScan,
    RoeSources,
    is_per_finding,
    names_default,
    per_finding_only,
)
from .profile import (
    OwnerProfile,
    WorkProfile,
    admission_default,
    admission_problem,
    depth_problem,
    paths_problem,
    scan_default,
)

Origin = SettingOrigin


class SettingError(ValueError):
    """A refused setting change."""


# the groups the Settings page and the file's header show the settings in, in order
GROUPS: dict[str, str] = {"mode": "Mode", "scope": "Scope", "roe": "Rules of engagement", "deliverable": "Deliverables",
                          "models": "Models", "budgets": "Budgets", "pod": "Pod & VPN"}


@dataclass(frozen=True, kw_only=True)
class Spec(Control):
    """One setting, with the control it is given by."""
    key: str
    group: str                      # of GROUPS
    unset: str                      # what stands while the file leaves it out, in words
    per_finding: bool = False       # it shapes per-finding reports (`_takes`)

    @property
    def path(self) -> tuple[str, ...]:
        return tuple(self.key.split("."))


def _spec(key: str, tp: Any, help: str, **control: Any) -> Spec:
    """The setting `key` of a value of type `tp`; `control` is what a model's field would say in `json_schema_extra`."""
    return _of_field(key, FieldInfo(annotation=tp, default=None, description=help, json_schema_extra=control))


def _of_field(key: str, f: FieldInfo, unset: str = "") -> Spec:
    said = f.json_schema_extra if isinstance(f.json_schema_extra, dict) else {}
    own = f.get_default(call_default_factory=True)
    return Spec(**parts(key.rsplit(".", 1)[-1], f), key=key, group=str(said.get("group") or key.partition(".")[0]), per_finding=is_per_finding(f),
                unset=str(said.get("unset") or unset or ("none" if own in (None, []) else json.dumps(own).strip('"'))))


# the models whose described fields are settings, `<section>.<field>`
_SECTIONS: dict[str, type[BaseModel]] = {"roe": Roe, "pod": Pod, "deliverable": Deliverable, "roe.scan": RoeScan,
                                        "roe.sources": RoeSources}


def _role_keys(role: str) -> tuple[str, str]:
    return f"roles.{role}.binding", f"roles.{role}.fallback"


def _specs() -> dict[str, Spec]:
    out = [_spec("mode", Mode, "what becomes of a step the target owner's policy leaves to you; in every mode bulk deletes, a command that "
                               "destroys, stops or floods at a client's or a program's target, default logins, a scout's check, ceilings, "
                               "questions and, unless tools are installed unasked, tool requests wait, but for an attempt ceiling, which ctf "
                               "approves while the spend is under a cost ceiling",
                 unset="the target owner's"),
           _spec("scope.unknown_hosts", UnknownHosts, "what a worker's call to a host neither in nor out of the scope gets",
                 label="Hosts the scope does not name", unset="the mode's, else the target owner's"),
           _spec("scope.login_only", list[str], "hosts the workers reach to log in and never test (an identity "
                                                "provider): an address, a hostname or *.suffix, never a target", label="Login-only hosts"),
           _spec("scope.names", Names, "whether the harness may tell the scope's names to the web archives, Microsoft, the passive sources, the "
                                       "searches and public resolvers; internal: those scans are left out and the pod's own resolver is asked",
                 label="Names of the scope", unset="internal where scope.in holds a private network or address, else public"),
           _spec("tracks", bool, "a repository is cut into audit surfaces after its scout, each worked by a handler of "
                                 "its own; off: one handler works it whole (applies to repositories not yet past "
                                 "their scout)", label="Cut a repository into audit surfaces", group="roe", unset="the kind of work's"),
           _spec("dead_end_claims", DeadEndClaims, "which dead ends are one session's word until a fresh session confirms them",
                 label="Dead ends to confirm", group="roe", unset="the kind of work's"),
           _spec("promote_after", PromoteAfter, "when the planner may ask to promote hosts of the inventory; your own promotion never waits",
                 label="Promotion by the planner", group="roe", unset="seed"),
           _spec("admission", Admission, "applies to the ranges not split into targets yet", label="What makes a host a target", group="roe",
                 unset="the kind of work's, else inventory where it can stand and scope.in holds a range, else map")]
    for r in schema.roles("chain"):
        bkey, fkey = _role_keys(r)
        said: dict[str, Any] = {"of": "binding", "group": "models", "unset": "harness.yaml's"}
        out += [_spec(bkey, str, "the binding the role runs on", label=schema.RUNS_ON, **said),
                _spec(fkey, list[str], "the bindings the role falls back to, in order", ordered=True, label=schema.FALLBACKS, **said)]
    out += [_of_field(f"budgets.{k}", f, f"harness.yaml's, else {BUDGETS[k].default:g}" if k in BUDGETS else "")
            for k, f in Budgets.model_fields.items()]
    for section, model in _SECTIONS.items():
        out += [_of_field(f"{section}.{name}", f, "the target owner's" if model is RoeScan else "")
                for name, f in model.model_fields.items() if f.description]
    return {s.key: s for s in out}


def _takes(sp: Spec, work: WorkProfile) -> bool:
    """Whether an engagement of kind `work` takes the setting `sp`: a per-finding one needs per-finding reports."""
    return not sp.per_finding or work.per_finding is not None


SPECS: dict[str, Spec] = _specs()
SETTING_KEYS: tuple[str, ...] = tuple(SPECS)


def _shape(c: Control) -> str:
    """What control `c` takes, in a few words."""
    if c.choices or c.kind == "bool":
        said = " | ".join(c.choices or ("true", "false"))
    elif c.fields:
        said = "{" + ", ".join(f.name for f in c.fields) + "}"
    elif c.item:
        said = _shape(c.item)
    else:
        bounds = [f"{word} {n:g}" for word, n in (("above", c.above), ("from", c.min), ("to", c.max)) if n is not None]
        said = " ".join([*bounds, c.unit]).strip() or "text"
    return f"list of {said}" if c.kind == "list" else said


def settings_comment() -> str:
    """Every setting as a comment of engagement.yaml, by group. Settings of which the same is said stand together."""
    lines = []
    for group, title in GROUPS.items():
        said: dict[str, list[str]] = {}
        for sp in SPECS.values():
            if sp.group == group:
                only = "; per-finding reports only" if sp.per_finding else ""
                said.setdefault(f" ({_shape(sp)}; default {sp.unset}{only}): {sp.help}", []).append(sp.key)
        lines += [f"# {title}", *(textwrap.fill(", ".join(keys) + text, 120, initial_indent="#   ", subsequent_indent="#       ",
                                                break_on_hyphens=False, break_long_words=False) for text, keys in said.items())]
    return "\n".join(lines) + "\n"


def spec(key: str) -> Spec:
    try:
        return SPECS[key]
    except KeyError:
        families = sorted({k.rsplit(".", 1)[0] + ".*" if "." in k else k for k in SPECS})
        raise SettingError(f"{key}: unknown setting (known: {', '.join(families)})") from None


@dataclass(frozen=True)
class Setting:
    key: str
    value: Any                  # the value in force (JSON)
    origin: Origin              # `engagement`: set in engagement.yaml; any other: where the default in force comes from
    default: Any                # what a reset leaves in force
    default_origin: Origin


@dataclass(frozen=True)
class Effective:
    """Every setting of one engagement as in force, and the models it was resolved from."""
    settings: dict[str, Setting]
    eng: Engagement             # engagement.yaml, mode resolved, with the pair the ledger records
    work: WorkProfile
    owner: OwnerProfile
    cfg: dict                   # harness.yaml with this engagement's role overrides
    problems: tuple[str, ...]   # what keeps the engagement from running (`loader.engagement_problems`)
    ignored: tuple[str, ...]    # overrides that cannot apply, each naming a binding harness.yaml lacks

    def unrunnable(self) -> list[str]:
        """What keeps a run from starting on this engagement: first a role every run needs with no binding, then
        `problems`. What only a live pod can tell is not among it."""
        why = no_binding(self.cfg, schema.roles("required"))
        return [*([why] if why else []), *self.problems]

    def refusal(self) -> str | None:
        """`unrunnable` on one line; None when the engagement can run."""
        return "; ".join(found) if (found := self.unrunnable()) else None

    def get(self, key: str) -> Setting:
        """`key` in force. SettingError for a key its kind of work does not take."""
        spec(key)
        if key not in self.settings:
            raise SettingError(per_finding_only(key, self.eng.work))
        return self.settings[key]

    def value(self, key: str) -> Any:
        return self.get(key).value

    @property
    def mode(self) -> str:
        return self.settings["mode"].value

    @property
    def max_cost_usd(self) -> float:
        return float(self.settings["budgets.max_cost_usd"].value)

    @property
    def cost_unit_usd(self) -> float:
        return float(self.settings["budgets.cost_unit_usd"].value)

    def choices(self, key: str) -> tuple[str, ...]:
        """The values a key accepts on this engagement; empty when they are not a known few."""
        return tuple(self.owner.modes_allowed) if key == "mode" else spec(key).choices

    def drift(self, st: dict, recorded: Mapping[str, Any]) -> list[str]:
        """The keys whose value in force is not the one the ledger holds. `st` is its snapshot, `recorded` its
        `recorded_settings`."""
        return [k for k, s in self.settings.items() if _drifted(s, st, recorded)]


# ---------------------------------------------------------------- resolution

def _put(doc: dict, path: tuple[str, ...], value: Any) -> None:
    for k in path[:-1]:
        nxt = doc.get(k)
        if not isinstance(nxt, dict):
            nxt = doc[k] = {}
        doc = nxt
    doc[path[-1]] = value


def _drop(doc: dict, path: tuple[str, ...]) -> None:
    """Remove the key at `path` and every parent it leaves empty."""
    parents = [doc]
    for k in path[:-1]:
        nxt = parents[-1].get(k)
        if not isinstance(nxt, dict):
            return
        parents.append(nxt)
    parents[-1].pop(path[-1], None)
    for i in range(len(path) - 1, 0, -1):
        if parents[i] == {}:
            parents[i - 1].pop(path[i - 1], None)


# what the store takes a setting it decides by to be while the ledger records none
_UNRECORDED: Mapping[str, Any] = {IV.ADMISSION: IV.BY_MAP, "roe.depth": "testing"}


def _drifted(s: Setting, st: dict, recorded: Mapping[str, Any]) -> bool:
    """Whether the value in force is not the ledger's: that of the snapshot, else of the key's last `setting.set`. A key
    never recorded counts as recorded at `_UNRECORDED`'s value, else at its default."""
    if (cell := snapshot_cell(s.key)) is not None:
        section, name = cell
        return s.value != st[section].get(name)
    return s.value != recorded.get(s.key, _UNRECORDED.get(s.key, s.default))


def _as_file(eng: Engagement) -> dict:
    """engagement.yaml as validated: JSON values under their file names, unset fields left out."""
    return eng.model_dump(mode="json", by_alias=True, exclude_none=True)


@dataclass(frozen=True)
class _Layers:
    """The settings of one engagement.yaml being resolved."""
    doc: dict                       # as parsed: which keys the file sets
    file: dict                      # as validated (`_as_file`): their values
    out: dict[str, Setting]         # those resolved so far

    def put(self, key: str, default: Any, dorigin: Origin, ignored: bool = False) -> None:
        """Resolve `key`: the file's value, or its default when the file sets none or that one is `ignored`."""
        path = SPECS[key].path
        if not ignored and value_at(self.doc, path) is not None:
            self.out[key] = Setting(key, value_at(self.file, path), "engagement", default, dorigin)
        else:
            self.out[key] = Setting(key, default, dorigin, default, dorigin)


def _put_binding(at: _Layers, role: str, hr: dict, bindings: dict) -> list[str]:
    """`roles.<role>.binding`, over harness.yaml's role `hr`. An override that names no binding of `bindings` is ignored
    and returned as a problem."""
    bkey = _role_keys(role)[0]
    own = value_at(at.doc, ("roles", role, "binding"))
    stale = own is not None and own not in bindings
    at.put(bkey, hr.get("binding"), "harness", ignored=stale)
    return [f"{bkey}: unknown binding {own} — the harness.yaml binding runs"] if stale else []


def _put_fallback(at: _Layers, role: str, hr: dict, bindings: dict) -> list[str]:
    """`roles.<role>.fallback`, over harness.yaml's role `hr`, less the binding in force. The names that are no binding
    of `bindings` are left out and returned as a problem."""
    bkey, fkey = _role_keys(role)
    default = list(hr.get("fallback") or [])
    chain = value_at(at.doc, ("roles", role, "fallback"))
    unknown = [b for b in chain if b not in bindings] if chain is not None else []
    kept = default if chain is None else [b for b in chain if b in bindings]
    at.out[fkey] = Setting(fkey, [b for b in kept if b != at.out[bkey].value],
                           "engagement" if chain is not None else "harness", default, "harness")
    return [f"{fkey}: unknown binding(s) {', '.join(unknown)} — left out of the chain"] if unknown else []


def _put_roles(at: _Layers, cfg: dict) -> list[str]:
    """Every role's binding and fallback chain. Returns the overrides that name bindings harness.yaml lacks."""
    hroles, bindings = cfg.get("roles") or {}, cfg.get("bindings") or {}
    problems: list[str] = []
    for r in schema.roles("chain"):
        hr = hroles.get(r) or {}
        problems += _put_binding(at, r, hr, bindings)
        problems += _put_fallback(at, r, hr, bindings)
    return problems


def _put_budgets(at: _Layers, hbudgets: dict) -> None:
    for k, kn in BUDGETS.items():
        base = hbudgets.get(k)
        at.put(f"budgets.{k}", kn.kind(base if base is not None else kn.default), "harness")
    at.put("budgets.cost_unit_usd", at.out["budgets.max_cost_usd"].value, "harness")    # one unit is the ceiling


def _put_sections(at: _Layers, eng: Engagement, work: WorkProfile, owner: OwnerProfile, cfg: dict) -> None:
    """Every field of a section that the work takes, then again those whose default a profile gives."""
    defaults = {section: model().model_dump(mode="json") for section, model in _SECTIONS.items()}
    defaults["pod"]["image"] = exegol.default_image()        # the host's, from its environment
    for sp in SPECS.values():
        section, _, name = sp.key.rpartition(".")
        if section in defaults and _takes(sp, work):
            at.put(sp.key, defaults[section][name], "harness")
    at.put("roe.depth", work.depth_for(eng.owner), "work" if eng.owner in work.depth else "harness")
    at.put("roe.proof_floor", work.proof_floor, "work")
    at.put("roe.installs", owner.installs, "owner")
    scan = scan_default(eng, owner)
    for name in RoeScan.model_fields:
        at.put(f"roe.scan.{name}", getattr(scan, name), "owner" if name in owner.scan.model_fields_set else "harness")


def _resolve(doc: dict, eng: Engagement, work: WorkProfile, owner: OwnerProfile, cfg: dict) -> tuple[dict[str, Setting], list[str]]:
    """Every setting in force, and the overrides that name a binding harness.yaml (`cfg`) lacks."""
    at = _Layers(doc, _as_file(eng), {})
    at.put("mode", owner.default_mode, "owner")
    mode = at.out["mode"].value
    at.put("scope.unknown_hosts", unknown_hosts_default(mode, owner.unknown_hosts),
           "mode" if MODES[mode].self_scoping else "owner")
    at.put("scope.login_only", [], "harness")
    names = names_default(eng.scope.nets)
    at.put("scope.names", names, "harness" if names == names_default(()) else "scope")
    at.put("tracks", work.tracks, "work")
    admission = admission_default(eng, work, owner)
    at.put("admission", admission, "work" if admission == work.admission else "scope")
    at.put("dead_end_claims", work.dead_end_claims, "work")
    at.put("promote_after", "seed", "harness")
    problems = _put_roles(at, cfg)
    _put_budgets(at, cfg.get("budgets") or {})
    _put_sections(at, eng, work, owner, cfg)
    return at.out, problems


def _with_roles(cfg: dict, settings: dict[str, Setting]) -> dict:
    """harness.yaml `cfg` with the role bindings and fallback chains this engagement sets, a deep copy when it sets
    any."""
    keys = {r: _role_keys(r) for r in schema.roles("chain")}
    own = [r for r, (bkey, fkey) in keys.items() if "engagement" in (settings[bkey].origin, settings[fkey].origin)]
    if not own:
        return cfg
    out = copy.deepcopy(cfg)
    for r in own:
        bkey, fkey = keys[r]
        roles = out.setdefault("roles", {})
        role = roles[r] = roles.get(r) or {}            # a null role is a role with nothing set
        role["binding"] = settings[bkey].value
        role["fallback"] = list(settings[fkey].value)
        role.pop("by_class", None)                      # the engagement's chain is the role's for every stage class
    return out


def _resolved(doc: dict, cfg: dict, pair: Pair | None, where: str = ENGAGEMENT_FILE) -> Effective:
    """`effective_of` without what it adds: `cfg` is harness.yaml as it is, and `problems` is empty. EngagementError,
    naming `where`, when `doc` does not validate."""
    eng = engagement_from(doc, where, pair)
    work, owner = load_work(eng.work), load_owner(eng.owner)
    settings, ignored = _resolve(doc, eng, work, owner, cfg)
    return Effective(settings, eng, work, owner, cfg, (), tuple(ignored))


def effective_of(d: str | Path, doc: dict, cfg: dict, pair: Pair | None, secrets: Collection[str] = ()) -> Effective:
    """The settings in force of the engagement at `d`, its engagement.yaml parsed to `doc` and its ledger recording
    `pair`. `secrets` are secret files about to be written with `doc`, so not missing."""
    eff = _resolved(doc, cfg, pair, str(Path(d) / ENGAGEMENT_FILE))
    return replace(eff, cfg=_with_roles(eff.cfg, eff.settings),
                   problems=tuple(engagement_problems(d, eff.eng, eff.work, eff.owner, secrets)))


def get_effective(eng_dir: str | Path, cfg: dict) -> Effective:
    """The settings in force of the engagement at `eng_dir` under harness config `cfg`. EngagementError when its
    engagement.yaml does not parse or validate."""
    return effective_of(eng_dir, read_doc(eng_dir), cfg, recorded_pair(eng_dir))


def effective_in(store: EventStore, cfg: dict) -> Effective:
    """`get_effective` for a caller that holds the ledger open."""
    return effective_of(store.dir, read_doc(store.dir), cfg, store.pair)


# ---------------------------------------------------------------- what a session decides by

# the settings the calls of a running session decide by, a prefix where it ends in a dot
LIVE: tuple[str, ...] = ("mode", "scope.", "roe.", "pod.extra_allow")


def live_key(key: str) -> bool:
    return any(key == k or (k.endswith(".") and key.startswith(k)) for k in LIVE)

Readers = Literal["every", "rows", "judges", "documents", "reporter"]       # whose sessions a setting or a standing order holds for
# the settings that not every session reads; `documents`: the reporter's and those that review a document of the deliverable set
READERS: Mapping[str, Readers] = {"roe.rating": "judges", "roe.delivery": "documents", "roe.contacts": "documents",
                                  "roe.ineligible": "documents", "deliverable.min_severity": "reporter"}
Held = Literal["code", "words"]         # what keeps a run to a rule of the brief: code, or the sessions that read it alone


def held_by(key: str) -> Held | None:
    """What holds a run to setting `key`; None for one that only tells."""
    return "words" if key in ("roe.allowed", "roe.prohibited") else None if key in READERS or key == "roe.about" else "code"


def reads(key: str, role: str, *, document: bool) -> bool:
    """Whether a `role` session reads setting `key`; `document`: it reviews a document of the deliverable set."""
    who = READERS.get(key, "every")
    return who == "every" or role == "reporter" or (who == "judges" and role == "reviewer") or (who == "documents" and document)


# the settings a pod's gateway follows, in the rules it is given (`exec.gateway.rules`)
GATEWAY = frozenset({"pod.gateway", "pod.gateway_tls", "pod.gateway_unopened", "pod.vpn", "pod.vpn_auth"})

# the settings of the pod that `magi pod up` gives a pod that stands
UP = frozenset({"pod.memory"})

Taken = Literal["pod", "up", "gateway", "run", "waits"]


def taken(key: str, applied: bool, *, gateway: bool = False) -> Taken:
    """What takes up the recorded value of setting `key`: the next pod, the next `magi pod up`, the gateway when one follows
    the settings (`gateway`), or the run, which `applied` it or, for "waits", has yet to."""
    if key.startswith("pod.") and not live_key(key):
        return "up" if key in UP else "gateway" if gateway and key in GATEWAY else "pod"
    return "run" if applied else "waits"


def recorded_engagement(eng: Engagement, st: Mapping[str, Any], recorded: Mapping[str, Any], *, scope: bool,
                        settings: bool) -> Engagement:
    """`eng` with the scope entries (`scope`) and the LIVE settings (`settings`) the ledger records at one head, in its
    snapshot `st` and its `recorded_settings`. EngagementError when the result does not validate."""
    doc = _as_file(eng)
    if scope:
        after = {(e.kind, e.value): e.after for e in eng.scope.in_ if e.after}      # the ledger records no `after`
        for section in ("in", "out"):
            doc.setdefault("scope", {})[section] = [
                {k: r[k] for k in ("kind", "value", "name", "commit", "note", "code", "first") if r.get(k)}
                | ({"after": after[at]} if section == "in" and (at := (r["kind"], r["value"])) in after else {})
                for r in st.get("scope") or () if r["section"] == section]
    if settings:
        for key in (k for k in SPECS if live_key(k)):
            cell = snapshot_cell(key)
            if cell is not None:
                value = st[cell[0]].get(cell[1])
            elif key in recorded:
                value = recorded[key]
            else:
                continue
            if value is None:
                _drop(doc, SPECS[key].path)
            else:
                _put(doc, SPECS[key].path, value)
    return engagement_from(doc)


# ---------------------------------------------------------------- recording

# where the default of each origin is set: the source of a `setting.set` that no change of a setting caused
_SOURCE: dict[str, str] = {"engagement": "engagement.yaml", "work": "work file",
                           "owner": "owner file", "mode": "mode", "scope": "scope", "harness": "harness.yaml"}


def _drift_source(s: Setting) -> str:
    return _SOURCE[s.origin]


def setting_events(before: dict, after: dict, st: dict, recorded: Mapping[str, Any], *, cfg: dict,
                   pair: Pair | None, source: str, sentences: Mapping[str, Mapping[str, list[Any]]] | None = None) -> list[dict]:
    """The `setting.set` events of a write that turns `before` into `after`: of each key it changes, from `source` and with
    its `sentences` of the brief, and of each whose value in force the ledger lacks, from its layer. An `after` that does
    not validate gives none."""
    try:
        now = _resolved(after, cfg, pair).settings
    except EngagementError:
        return []
    try:
        prev: dict[str, Setting] | None = _resolved(before, cfg, pair).settings
    except EngagementError:
        prev = None
    out = []
    for key, s in now.items():
        moved = prev is None or (prev[key].value, prev[key].origin) != (s.value, s.origin)
        if snapshot_cell(key) is not None:
            if not _drifted(s, st, recorded):
                continue
            via = source if moved else _drift_source(s)
        elif moved and (prev is not None or s.origin == "engagement"):
            via = source
        elif _drifted(s, st, recorded):
            via = _drift_source(s)
        else:
            continue
        said = (sentences or {}).get(key) if via == source else None
        out.append({"kind": "setting.set", "key": key, "value": s.value, "origin": s.origin, "source": via[:40],
                    **({"sentences": said} if said else {})})
    return out


# ---------------------------------------------------------------- changes

_TRUE, _FALSE = {"true", "yes", "on", "1"}, {"false", "no", "off", "0"}


def _window(key: str, text: str) -> dict:
    start, sep, end = text.partition("/")
    if not sep:
        raise SettingError(f"{key}: {text!r} is not START/END (ISO times; leave a side empty for an open end)")
    return {k: v.strip() for k, v in (("start", start), ("end", end)) if v.strip()}


def _flow(key: str, text: str, want: type) -> Any:
    try:
        v = yamlio.load(text)
    except yaml.YAMLError as e:
        raise SettingError(f"{key}: {str(e).splitlines()[0]}") from None
    if not isinstance(v, want):
        raise SettingError(f"{key}: {text!r} is not a {'list' if want is list else 'mapping'}")
    return v


def _number(key: str, kind: type[int | float], text: str) -> int | float:
    try:
        return kind(text)
    except ValueError:
        raise SettingError(f"{key}: {text!r} is not a {'whole ' if kind is int else ''}number") from None


def _bool(key: str, text: str) -> bool:
    if text.lower() in _TRUE | _FALSE:
        return text.lower() in _TRUE
    raise SettingError(f"{key}: {text!r} is not true or false")


def _parsed(key: str, c: Control, text: str) -> Any:
    """The value of control `c` that `text` writes. A list and a record are one-line YAML, which JSON is too; a list may
    also be items joined by commas, and a span of time START/END."""
    match c.kind:
        case "bool":
            return _bool(key, text)
        case "int" | "float":
            return _number(key, int if c.kind == "int" else float, text)
        case "list":
            if text.startswith("["):
                return _flow(key, text, list)
            return [_parsed(key, c.item or Control(), x.strip()) for x in text.split(",") if x.strip()]
        case "record":
            spans = all(f.kind == "time" for f in c.fields) and not text.startswith("{")
            return _window(key, text) if spans else _flow(key, text, dict)
        case _:
            return text


def parse_value(key: str, raw: Any) -> Any:
    """A typed value for `key`: a string is parsed by the key's control, and any other value passes as it is."""
    sp = spec(key)
    if not isinstance(raw, str):
        return raw
    t = raw.strip()
    if not t and sp.kind != "list":
        raise SettingError(f"{key}: empty value (reset the key to return to its default)")
    return _parsed(key, sp, t)


def _refusal(key: str, value: Any, eng: Engagement, work: WorkProfile, owner: OwnerProfile, bindings: dict,
             host: dict[str, str]) -> str | None:
    """Why `key` set to `value` does not fit by itself. `bindings` are harness.yaml's, and `host` says which pod
    settings would reach the host (`hostsafe.refusals`)."""
    if not _takes(SPECS[key], work):
        return per_finding_only(key, eng.work)
    if key == "mode" and value not in (allowed := owner.modes_allowed):
        return f"mode: {value} is not allowed on the target owner {eng.owner} (allowed: {', '.join(allowed)})"
    if key.startswith("roles."):
        unknown = [b for b in ([value] if isinstance(value, str) else value) if b not in bindings]
        return f"{key}: unknown binding {', '.join(unknown)} (harness.yaml bindings: {', '.join(bindings)})" if unknown else None
    return f"{key}: {host[key]}" if key in host else None


# what a change of a key, set or reset, may break between the settings then in force
_BETWEEN: dict[str, tuple[Callable[[Engagement, WorkProfile, OwnerProfile], str | None], ...]] = {
    "mode": (admission_problem, depth_problem), "admission": (admission_problem, depth_problem),
    "roe.depth": (depth_problem,), "roe.forbidden_paths": (paths_problem,), "pod.gateway": (paths_problem,)}


def _validated(doc: dict, keys: Collection[str], cfg: dict, eng_dir: str | Path, pair: Pair | None) -> Engagement:
    """`doc` as a model with the ledger's `pair`. SettingError when it does not validate, or when a changed key of
    `keys` does not fit by itself (`_refusal`) or with the others (`_BETWEEN`)."""
    try:
        eng = with_pair(Engagement.model_validate(doc), doc, pair)
    except ValidationError as e:
        raise SettingError(fmt_errors(e)) from None
    bindings = cfg.get("bindings") or {}
    host = refusals(eng.pod, eng_dir)
    work, owner = load_work(eng.work), load_owner(eng.owner)
    values = ((key, value_at(doc, SPECS[key].path)) for key in keys)
    whys = (*(_refusal(key, value, eng, work, owner, bindings, host) for key, value in values if value is not None),
            *(why(eng, work, owner) for key in keys for why in _BETWEEN.get(key, ())))
    if refused := next(filter(None, whys), None):
        raise SettingError(refused)
    return eng


def changed(doc: dict, values: Mapping[str, Any], reset: Iterable[str] = (), *, cfg: dict, eng_dir: str | Path,
            pair: Pair | None) -> dict:
    """A copy of `doc` with `values` set, each kept as validated, and the keys of `reset` dropped. SettingError or
    EngagementError where it cannot stand so."""
    doc, dropped = copy.deepcopy(doc), [*reset]
    for k in dropped:
        _drop(doc, SPECS[k].path)
    for k, v in values.items():
        _put(doc, SPECS[k].path, v)
    file = _as_file(_validated(doc, [*values, *dropped], cfg, eng_dir, pair))
    for k in values:
        _put(doc, SPECS[k].path, value_at(file, SPECS[k].path))
    return doc


def change_settings(eng_dir: str | Path, store: EventStore, values: Mapping[str, Any] | None = None,
                    reset: Iterable[str] = (), *, cfg: dict, actor: str = "operator", source: str = "web") -> list[str]:
    """Set `values` and reset the keys of `reset` in one locked write of engagement.yaml, all or none, and return the
    ledger deltas. A refusal is a SettingError, an EngagementError or a Refused."""
    values = dict(values or {})
    dropped = [spec(k).key for k in reset]
    parsed = {spec(k).key: parse_value(k, v) for k, v in values.items()}
    for k, v in parsed.items():
        if v is None:
            raise SettingError(f"{k}: no value (reset the key to return to its default)")
    with edit_engagement(eng_dir, store, cfg=cfg, source="operator", actor=actor, via=source) as ed:
        ed.doc = changed(ed.doc, parsed, dropped, cfg=cfg, eng_dir=eng_dir, pair=ed.pair)
    return ed.deltas


def reset_setting(eng_dir: str | Path, store: EventStore, key: str, *, cfg: dict, actor: str = "operator",
                  source: str = "web") -> str:
    """Remove `key` from engagement.yaml, so that its default applies. Returns the ledger deltas, or that nothing
    changed."""
    deltas = change_settings(eng_dir, store, reset=[key], actor=actor, source=source, cfg=cfg)
    return "\n".join(deltas) or f"{key}: already the default"
