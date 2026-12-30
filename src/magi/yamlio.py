"""YAML reads that answer exactly what `yaml.safe_load` answers, errors included, parsed by libyaml where that is safe.

libyaml reads a few inputs that the Python parser refuses, and refuses a few that it reads. Text that holds a character
of `_PY_ONLY`, and any text libyaml refuses, therefore goes to the Python parser, whose verdict stands."""
from __future__ import annotations

from typing import Any

import yaml

_CLoader = getattr(yaml, "CSafeLoader", None)
# where the parsers differ: a tab as a separator, `?` in a flow scalar, a byte-order mark after the start
_PY_ONLY = ("\t", "?", "\ufeff")


class _Unique:
    """A safe loader's mappings, refusing a scalar key that one already holds. Keys compare by the values they construct
    to, as in a dict, so `1` and `1.0` are one key."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:  # type: ignore[override]
        seen: set[Any] = set()
        for key, _ in node.value:
            if isinstance(key, yaml.ScalarNode) and key.tag != "tag:yaml.org,2002:merge":     # `<<` holds other keys
                value = self.construct_object(key, deep=True)  # type: ignore[attr-defined]
                if value in seen:
                    raise yaml.constructor.ConstructorError(
                        "while constructing a mapping", node.start_mark, f"found a duplicate key {value!r}",
                        key.start_mark)
                seen.add(value)
        return super().construct_mapping(node, deep)  # type: ignore[misc]


class _UniqueSafeLoader(_Unique, yaml.SafeLoader):
    pass


_CUniqueLoader = type("_CUniqueSafeLoader", (_Unique, _CLoader), {}) if _CLoader is not None else None


def _read(text: str, c_loader: Any, py_loader: Any) -> Any:
    if c_loader is not None and not any(c in text for c in _PY_ONLY):
        try:
            return yaml.load(text, Loader=c_loader)
        except (yaml.YAMLError, UnicodeError):
            pass
    return yaml.load(text, Loader=py_loader)


def load(text: str) -> Any:
    return _read(text, _CLoader, yaml.SafeLoader)


def load_unique(text: str) -> Any:
    """`load`, with a `yaml.YAMLError` for a mapping that holds a key twice, of which `load` silently keeps the last."""
    return _read(text, _CUniqueLoader, _UniqueSafeLoader)
