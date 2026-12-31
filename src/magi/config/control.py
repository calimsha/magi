"""How a typed value is given on a form: the one reading of a type into a `Control`, for a command's argument, an
engagement's setting and a key of harness.yaml. A model's field says what its type does not: its `description` is the
help, and its `json_schema_extra` holds any of `label`, `of`, `choices`, `free`, `ordered`, `long`, `secret` and `then`,
which `Control` explains."""
from __future__ import annotations

import types
import typing
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, replace
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel
from pydantic.fields import FieldInfo

Kind = Literal["bool", "int", "float", "str", "choice", "time", "file", "list", "map", "record"]
KINDS: dict[Any, Kind] = {bool: "bool", int: "int", float: "float", datetime: "time"}      # any other type is a text
# what a number counts, by the last word of its name
UNITS: Mapping[str, str] = {"seconds": "seconds", "usd": "US dollars", "rps": "requests per second", "tokens": "tokens",
                            "pps": "packets per second", "qps": "queries per second", "calls": "calls", "minutes": "minutes"}


@dataclass(frozen=True, kw_only=True)
class Control:
    name: str = ""
    label: str = ""
    help: str = ""
    kind: Kind = "str"
    required: bool = False
    choices: tuple[str, ...] = ()               # the known few: of a list its items', of a map its keys'
    of: tuple[str, ...] = ()                    # the things it names, each with its reader (`commands.core.READERS`)
    free: bool = False                          # it takes a value their candidates do not hold too
    then: str = ""                              # a text of two parts, the first picked, the second typed behind this mark
    ordered: bool = False                       # a list whose order counts
    long: bool = False                          # a text of several lines
    secret: bool = False
    min: float | None = None                    # of a number its value, of a text its characters, of a list its items
    max: float | None = None
    above: float | None = None                  # a number's bound that is no value of it
    unit: str = ""
    item: Control | None = None                 # each value of a list or a map
    fields: tuple[Control, ...] = ()            # of a record

    def as_json(self) -> dict[str, Any]:
        return asdict(self)


def _typed(tp: Any, meta: Iterable[Any] = ()) -> dict[str, Any]:
    """What type `tp` says of its control, `| None` left out; `meta` is the bounds its field carries."""
    if typing.get_origin(tp) is Annotated:
        tp, *own = typing.get_args(tp)
        return _typed(tp, [*meta, *(m for x in own for m in (x.metadata if isinstance(x, FieldInfo) else [x]))])
    origin, args = typing.get_origin(tp), typing.get_args(tp)
    if origin in (typing.Union, types.UnionType):
        read = [_typed(a, meta) for a in args if a is not types.NoneType]
        if all(r["kind"] == "choice" for r in read):
            return {"kind": "choice", "choices": tuple(c for r in read for c in r["choices"])}
        return next((r for r in read if r["kind"] == "list"), read[0])      # one name or a list of them: a list

    def bound(*names: str) -> float | None:
        return next((v for m in meta for n in names if (v := getattr(m, n, None)) is not None), None)
    out: dict[str, Any] = {"kind": KINDS.get(tp, "str"), "min": bound("ge", "min_length"), "max": bound("le", "max_length"),
                           "above": bound("gt")}
    if origin is Literal:
        out |= {"kind": "choice", "choices": tuple(map(str, args))}
    elif origin in (list, dict):
        item = Control(**_typed(args[-1]))
        out |= {"kind": "list" if origin is list else "map", "item": item, "choices": item.choices if origin is list else ()}
    elif isinstance(tp, type) and issubclass(tp, BaseModel):
        out |= {"kind": "record", "fields": tuple(Control(**parts(n, f)) for n, f in tp.model_fields.items())}
    return out


def _extra(f: FieldInfo) -> Mapping[str, Any]:
    return f.json_schema_extra if isinstance(f.json_schema_extra, dict) else {}


def title(name: str, f: FieldInfo) -> str:
    """The name in words of model field `f`. A `label` leaves out the unit, which the control shows beside the value."""
    return str(_extra(f).get("label") or name.replace("_", " ").capitalize())


def parts(name: str, f: FieldInfo) -> dict[str, Any]:
    """The arguments of the `Control` of model field `f` named `name`."""
    extra = _extra(f)
    out = {"name": name, "label": title(name, f), "help": f.description or "",
           "required": f.is_required(), "of": tuple(str(extra.get("of") or "").split()), "then": extra.get("then") or "",
           **_typed(f.annotation, f.metadata),
           **{k: bool(extra.get(k)) for k in ("free", "ordered", "long", "secret")}}
    if few := tuple(typing.cast("Iterable[str]", extra.get("choices") or ())):
        out |= {"choices": few, "kind": "choice" if out["kind"] == "str" else out["kind"]}
    unit, item = UNITS.get(name.rsplit("_", 1)[-1], ""), out.get("item")
    if out["kind"] in ("int", "float"):
        out["unit"] = unit
    elif item is not None and item.kind in ("int", "float"):
        out["item"] = replace(item, unit=unit)
    return out
