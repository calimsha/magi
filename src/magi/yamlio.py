"""YAML reads that answer exactly what `yaml.safe_load` answers, errors included, parsed by libyaml where that is safe.

libyaml reads a few inputs that the Python parser refuses, and refuses a few that it reads. Text that holds a character
of `_PY_ONLY`, and any text libyaml refuses, therefore goes to the Python parser, whose verdict stands."""
from __future__ import annotations

from collections.abc import Callable, Sequence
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


def _read(text: str, c_loader: Any, py_loader: Any, by: Callable[..., Any] = yaml.load) -> Any:
    if c_loader is not None and not any(c in text for c in _PY_ONLY):
        try:
            return by(text, Loader=c_loader)
        except (yaml.YAMLError, UnicodeError):
            pass
    return by(text, Loader=py_loader)


def load(text: str) -> Any:
    return _read(text, _CLoader, yaml.SafeLoader)


def compose(text: str) -> yaml.Node | None:
    """The nodes of the one document of `text`, each with where it stands; None for an empty one."""
    return _read(text, _CLoader, yaml.SafeLoader, yaml.compose)


def load_unique(text: str) -> Any:
    """`load`, with a `yaml.YAMLError` for a mapping that holds a key twice, of which `load` silently keeps the last."""
    return _read(text, _CUniqueLoader, _UniqueSafeLoader)


def undescribed(text: str, keys: Sequence[str]) -> str:
    """YAML file `text` without the block of its top-level key `keys[0]`. The whole of it where it lacks one of `keys`, holds
    a top-level key twice or a node of the block elsewhere too (an anchor), or is no single document."""
    try:
        root = compose(text)
    except (yaml.YAMLError, UnicodeError, RecursionError):
        return text
    if not isinstance(root, yaml.MappingNode):
        return text
    named = {k.value: (k, v) for k, v in root.value if isinstance(k, yaml.ScalarNode)}
    if len(named) < len(root.value) or not named.keys() >= {*keys} or not isinstance(named[keys[0]][1], yaml.MappingNode):
        return text
    key, block = named.pop(keys[0])
    if not _nodes(block).isdisjoint(_nodes(*(v for _k, v in named.values()))):
        return text
    start = key.start_mark.index
    cut = text[start:block.end_mark.index].splitlines(keepends=True)
    while not cut[-1].strip() or cut[-1].startswith("#"):        # what stands between the block and the next key
        cut.pop()
    return text[:start] + text[start + len("".join(cut)):]


def _nodes(*tops: yaml.Node) -> set[int]:
    """The ids of the nodes under `tops`, those included: an alias is the node its anchor names."""
    seen, todo = set[int](), list(tops)
    while todo:
        if id(node := todo.pop()) not in seen:
            seen.add(id(node))
            if isinstance(node, yaml.MappingNode):
                todo += [n for pair in node.value for n in pair]
            elif isinstance(node, yaml.SequenceNode):
                todo += node.value
    return seen
