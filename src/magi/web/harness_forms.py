"""The forms of the harness Settings, generated from the schema of harness.yaml (`magi.config.schema.HarnessConfig`).

A mapping of the schema is a `Node` at its key path, a `dict[str, Model]` key of it a `Coll` of entry nodes with a form
for a new one, and any other key a `Field`. A field's control is its type's, and what it may name comes from the readers
of the registry's candidates over the file as it is. An input is named by its dotted key path, which in a new-entry form
starts inside the entry.

Every top-level key is on one section's form, except `version`: it has one valid value and is edited as Raw YAML only.
"""
from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, get_args, get_origin

from pydantic import BaseModel
from pydantic.fields import FieldInfo

from magi.commands.core import Candidate, Ctx, Given, reads
from magi.config import defaults as CD
from magi.config import schema
from magi.config.control import Control, parts, title
from magi.config.defaults import KeyPath
from magi.config.edit import Edit
from magi.config.schema import HarnessConfig
from magi.runtime.health import Health, bindings_by_runner

from . import themes as TH
from .settings_view import candidates, differing, row

# section key → (title, the top-level keys it holds); every top-level key belongs to exactly one section or is RAW_ONLY
SECTIONS: dict[str, tuple[str, tuple[str, ...]]] = {
    "roles": ("Roles", ("roles",)),
    "bindings": ("Bindings", ("bindings",)),
    "runners": ("Runners", ("runtime",)),
    "coordinator": ("Coordinator", ("coordinator",)),
    "budgets": ("Budgets", ("budgets",)),
    "pods": ("Pods", ("pods",)),
    "exec": ("Exec & Web", ("exec", "web")),
}
RAW_ONLY = ("version",)                                 # top-level keys with no form: a schema marker, edited as Raw YAML
APPEARANCE = "appearance"
RAW = "raw"
GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Models", ("roles", "bindings")),
    ("Execution", ("runners", "coordinator", "budgets", "pods")),
    ("System", ("exec", APPEARANCE, RAW)),
)
TITLES = {**{k: t for k, (t, _keys) in SECTIONS.items()}, APPEARANCE: "Appearance", RAW: "Raw YAML"}

ENTRY_LABEL = {"bindings": "binding", "runners": "runner", "providers": "provider", "default_objectives": "first stage",
               "egress_profiles": "egress profile", "by_class": "models for a class of stage"}


@reads("theme")
def _themes(_ctx: Ctx, _given: Given) -> list[Candidate]:
    return [Candidate(s["id"], s["label"]) for s in TH.SPEC["schemes"]]


@dataclass
class Field:
    path: KeyPath
    name: str                                   # the input name: the dotted key path (in a new-entry form: inside the entry)
    control: Control
    candidates: list[Candidate]
    value: Any = None                           # what the file holds; None: the key is unset and `default` applies
    default: Any = None
    note: str = ""                              # the key's comment in harness.yaml
    warn: str = ""                              # a problem with the value in force (a binding whose conform failed)

    @property
    def model(self) -> dict[str, Any]:
        """The field as a client draws it."""
        is_set = self.value is not None
        return {**row(self.name, self.control, self.candidates, self.value if is_set else self.default, self.default,
                      is_set=is_set, origin="default"), "note": self.note, "warn": self.warn}


@dataclass
class Node:
    path: KeyPath
    title: str                                  # an entry's name, else the key's in words
    help: str
    fields: list[Field]
    children: list[Node]
    colls: list[Coll]
    entry: bool = False                         # an entry of a collection (deletable)
    users: list[str] = field(default_factory=list)      # what names it: a binding's roles, a runner's bindings
    conform: str | None = None                  # a binding's last full conform result, when known

    def walk(self) -> Iterator[Field]:
        """Every field of this mapping and below (collection entries included, new-entry forms not)."""
        yield from self.fields
        for n in (*self.children, *(e for coll in self.colls for e in coll.entries)):
            yield from n.walk()

    def colls_below(self) -> Iterator[Coll]:
        yield from self.colls
        for n in (*self.children, *(e for coll in self.colls for e in coll.entries)):
            yield from n.colls_below()

    @property
    def model(self) -> dict[str, Any]:
        return {"path": list(self.path), "title": self.title, "help": self.help, "entry": self.entry, "users": self.users, "conform": self.conform,
                "fields": [f.model for f in self.fields], "children": [c.model for c in self.children],
                "colls": [c.model for c in self.colls]}


@dataclass
class Coll:
    path: KeyPath
    title: str
    name: Field                                 # the new entry's name
    entries: list[Node]
    new: Node                                   # the new-entry form (fields named inside the entry)

    @property
    def model(self) -> dict[str, Any]:
        return {"path": list(self.path), "title": self.title, "label": ENTRY_LABEL[self.path[-1]], "help": self.name.control.help,
                "name": self.name.model, "entries": [e.model for e in self.entries], "new": self.new.model}


@dataclass
class Page:
    section: str
    root: Node
    fields: dict[str, Field]                    # every input of the section's form, by name
    colls: dict[KeyPath, Coll]                  # every collection of the section (its new-entry form)


# ---------------------------------------------------------------- the page of the current file

def _entry_model(tp: Any) -> type[BaseModel] | None:
    """The value model of a `dict[str, Model]`, `| None` left out."""
    tp = next((a for a in get_args(tp) if get_origin(a) is dict), tp)
    return _model(get_args(tp)[1]) if get_origin(tp) is dict else None


def _model(tp: Any) -> type[BaseModel] | None:
    return next((a for a in (tp, *get_args(tp)) if isinstance(a, type) and issubclass(a, BaseModel)), None)


def _defaults(cfg: dict) -> dict[KeyPath, Any]:
    """What applies while each optional key is unset; `*` matches any entry name. The default of the planner's session
    depends on the rest of the file, and that of a class of stage is the role's own chain."""
    rest = {**cfg, "coordinator": {**(cfg.get("coordinator") or {}), "planner_session": None}}
    chains = {("roles", role, "by_class", "*", key): r.get(key) for role, r in (cfg.get("roles") or {}).items() if isinstance(r, dict)
              for key in schema.ClassChain.model_fields}
    return {**CD.table(), **chains, ("coordinator", "planner_session"): schema.planner_session(rest)}


def _default(defaults: Mapping[KeyPath, Any], path: KeyPath) -> Any:
    return next((v for pat, v in defaults.items()
                 if len(pat) == len(path) and all(p in ("*", x) for p, x in zip(pat, path, strict=True))), None)


def _note(node: Any, key: str) -> str:
    """The comment at the end of `key`'s line in a ruamel mapping, "" for none. One on a line of its own is the next
    key's."""
    try:
        tokens = node.ca.items.get(key) or []
    except AttributeError:
        return ""
    for tok in tokens:
        if tok is None:
            continue
        for t in tok if isinstance(tok, list) else [tok]:
            text = (getattr(t, "value", "") or "").lstrip(" \t")
            line = text.splitlines()[0].lstrip("#").strip() if text.startswith("#") else ""
            if line:
                return line
    return ""


@dataclass
class _Ctx:
    cfg: dict
    defaults: dict[KeyPath, Any]
    conform: dict[str, str]
    users: dict[KeyPath, list[str]]


def _field(path: KeyPath, name: str, info: FieldInfo, data: Mapping[str, Any], ynode: Any, ctx: _Ctx) -> Field:
    """The field at `path`; `data` is its mapping, whose values narrow what the field may name."""
    c = Control(**parts(path[-1], info))
    value = data.get(path[-1])
    if c.kind == "list" and isinstance(value, str):             # one name where a chain of them may stand
        value = [value]
    if c.kind == "choice" and value is False:                   # YAML reads an unquoted `off` as false
        value = "off"
    found = [replace(x, hint=f"{x.hint}; its last full model test failed") if "binding" in c.of and ctx.conform.get(x.value) == Health.FAILED
             else x for x in candidates(c, ctx.cfg, data)]
    default = _default(ctx.defaults, path)
    f = Field(path, name, c, found, value, [] if default is None and c.kind == "list" else default, _note(ynode, path[-1]))
    held = [str(b) for b in (value if isinstance(value, list) else [value]) if "binding" in c.of and ctx.conform.get(str(b)) == Health.FAILED]
    if held:
        f.warn = (f"{', '.join(held)}: the last full model test failed, so the coordinator skips "
                  f"{'it' if len(held) == 1 else 'them'} until one passes")
    return f


def _node(model: type[BaseModel], path: KeyPath, data: Any, ynode: Any, ctx: _Ctx, *, only: tuple[str, ...] | None = None,
          rel: int = 0, words: str = "", help: str = "") -> Node:
    """The mapping at `path`. With `rel` it is a new-entry form: field names start at `path[rel:]`, and nested
    collections are left out until the entry exists."""
    data = data if isinstance(data, dict) else {}
    out = Node(path, words, help, [], [], [], users=ctx.users.get(path, []),
               conform=ctx.conform.get(path[-1]) if path[:-1] == ("bindings",) else None)
    for key, info in model.model_fields.items():
        if only is not None and key not in only:
            continue
        at, value = (*path, key), data.get(key)
        below = ynode.get(key) if hasattr(ynode, "get") else None
        if (entry := _entry_model(info.annotation)) is not None:
            if not rel:
                out.colls.append(_coll(entry, at, info, value, below, ctx))
        elif (sub := _model(info.annotation)) is not None:
            out.children.append(_node(sub, at, value, below, ctx, rel=rel, words=title(key, info), help=info.description or ""))
        else:
            out.fields.append(_field(at, ".".join(at[rel:]), info, data, ynode, ctx))
    return out


def _coll(entry: type[BaseModel], path: KeyPath, info: FieldInfo, data: Any, ynode: Any, ctx: _Ctx) -> Coll:
    """The collection at `path`. The name of a new entry is picked where names are a known few or a reader lists
    them."""
    c = replace(Control(**parts("name", info)), required=True)
    held = {str(name): value for name, value in (data if isinstance(data, dict) else {}).items()}
    c = replace(c, label="Name", kind="choice" if c.choices else "str", item=None, choices=tuple(x for x in c.choices if x not in held))
    name = Field(path, "name", c, [x for x in candidates(c, ctx.cfg, {}) if x.value not in held])
    entries = [replace(_node(entry, (*path, n), value, ynode.get(n) if hasattr(ynode, "get") else None, ctx, words=n), entry=True)
               for n, value in held.items()]
    return Coll(path, title(path[-1], info), name, entries, _node(entry, (*path, "<new>"), None, None, ctx, rel=len(path) + 1))


def used_by(cfg: dict) -> dict[str, list[str]]:
    """binding → the roles naming it, with how (`handler`, `planner fallback`, `screen stuck`)."""
    out: dict[str, list[str]] = {}
    for role, r in (cfg.get("roles") or {}).items():
        if not isinstance(r, dict):
            continue
        esc = r.get("stuck_escalation")
        for b, how in [(r.get("binding"), ""), *((x, " fallback") for x in r.get("fallback") or []),
                       *((x, " stuck") for x in ([esc] if isinstance(esc, str) else esc or [])),
                       *((x, f" {cls}") for cls, own in (r.get("by_class") or {}).items() if isinstance(own, dict)
                         for x in [own.get("binding"), *(own.get("fallback") or [])])]:
            if isinstance(b, str) and b:
                out.setdefault(b, []).append(role + how)
    return out


def page(section: str, cfg: dict, doc: Any, conform: dict[str, str] | None = None) -> Page:
    """The form of one section for the file as it is: `cfg` its plain dict, `doc` the ruamel document with the comments,
    `conform` each binding's last full conform result, when known."""
    users = {**{("bindings", b): names for b, names in used_by(cfg).items()},
             **{("runtime", "runners", r): names for r, names in bindings_by_runner(cfg).items()}}
    root = _node(HarnessConfig, (), cfg, doc, _Ctx(cfg, _defaults(cfg), conform or {}, users), only=SECTIONS[section][1])
    return Page(section, root, {f.name: f for f in root.walk()}, {c.path: c for c in root.colls_below()})


def differs(cfg: dict, doc: Any) -> list[dict[str, Any]]:
    """What the whole file sets away from its defaults, its collections' entries aside: they have none."""
    def rows(n: Node) -> Iterator[dict[str, Any]]:
        yield from (f.model for f in n.fields)
        for c in n.children:
            yield from rows(c)
    return [r for section in SECTIONS for r in differing(section, rows(page(section, cfg, doc).root))]


# ---------------------------------------------------------------- saved values

def typed(section: str, fields: Mapping[KeyPath, Field], values: Sequence[Edit]) -> tuple[list[Edit], dict[str, str]]:
    """The edits a form of `fields` takes, in the form's order, and by input name why it refuses the others: the key is
    no field of the form, or the value is outside the known few, such as the bindings."""
    order = {path: i for i, path in enumerate(fields)}
    out: list[Edit] = []
    bad: dict[str, str] = {}
    for e in sorted(values, key=lambda e: order.get(e.path, -1)):
        if (f := fields.get(e.path)) is None:
            bad[".".join(e.path)] = f"not a field of {section}"
        elif isinstance(e.value, str) and e.value and (few := _known(f)) and e.value not in few:
            bad[f.name] = f"expected one of {', '.join(few)}, got {e.value!r}"
        else:
            out.append(e)
    return out, bad


def _known(f: Field) -> list[str]:
    """The values field `f` takes, where they are a known few; none where it takes others."""
    c = f.control
    return [] if c.free or c.then or c.kind not in ("choice", "str") else [*c.choices, *(x.value for x in f.candidates)]
