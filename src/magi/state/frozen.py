"""The snapshot the store lends is immutable at runtime: a reader that writes into what it borrowed fails with
`TypeError` where it writes, instead of changing what every other reader and the next admission see. Its
containers are dict and list subclasses, so `isinstance`, iteration, `json.dumps` and `==` work as for plain
ones; a copy of one (`thaw`, `copy.copy`, `copy.deepcopy`, `pickle`) is plain and may be changed.

Only `freeze` makes one, through the base type: the container's own `__init__` refuses, since re-running a
plain list's empties it. A call of the base type's method on one (`dict.__setitem__(lent, ...)`) is not
stopped: that is a deliberate write past the type, not a reader's slip."""
from __future__ import annotations

import pickle
from collections.abc import Collection, Iterable, Iterator, Sequence
from typing import Any, NoReturn

__all__ = ["FrozenDict", "FrozenList", "freeze", "rows_by", "thaw"]


def _refuse(self: Any, *args: Any, **kwargs: Any) -> NoReturn:
    raise TypeError(f"lent snapshot is read-only: a {type(self).__name__} cannot be changed; "
                    "copy what you change (`thaw`, `copy.deepcopy`, `dict(...)`, `[...]`)")


class FrozenDict(dict):
    """A dict that cannot be changed. Pickles, copies and deep-copies as a plain dict."""
    __slots__ = ()
    __init__ = __setitem__ = __delitem__ = __ior__ = clear = pop = popitem = setdefault = update = _refuse

    def __reduce__(self) -> tuple[Any, ...]:
        return dict, (dict(self),)

    def __reduce_ex__(self, protocol: Any) -> tuple[Any, ...]:
        return self.__reduce__()


class FrozenList(list):
    """A list that cannot be changed. Pickles, copies and deep-copies as a plain list."""
    __slots__ = ("_by",)                    # the indexes `rows_by` built: key -> value -> its rows
    _by: dict[str, dict[Any, list[dict]]]
    __init__ = __setitem__ = __delitem__ = __iadd__ = __imul__ = _refuse
    append = clear = extend = insert = pop = remove = reverse = sort = _refuse

    def __reduce__(self) -> tuple[Any, ...]:
        return list, (list(self),)

    def __reduce_ex__(self, protocol: Any) -> tuple[Any, ...]:
        return self.__reduce__()


def rows_by(rows: Iterable[dict], key: str, value: object) -> Sequence[dict]:
    """The rows of `rows` whose `key` is `value`, in order: a lookup in a lent section, a walk of any other rows."""
    if type(rows) is not FrozenList:
        return [r for r in rows if r.get(key) == value]
    try:
        by = rows._by
    except AttributeError:
        by = rows._by = {}
    if (index := by.get(key)) is None:
        index = {}
        for r in rows:
            index.setdefault(r.get(key), []).append(r)
        by[key] = index                     # whole before another thread finds it
    return index.get(value, ())


def _made(kind: type, base: Any, items: Any) -> Any:
    """A new `kind` (FrozenDict or FrozenList) filled with `items` through its base type, once: the one way one is made."""
    made = base.__new__(kind)
    base.__init__(made, items)
    return made


_ATOMS = frozenset({str, int, float, bool, type(None)})


def freeze(value: Any) -> Any:
    """A copy of `value` with every dict and list frozen; one frozen already is taken as it is, not walked.
    Any other container or iterator, at any depth, is a `TypeError`: a reader could write through it."""
    kind = type(value)
    if kind in _ATOMS or kind is FrozenDict or kind is FrozenList:
        return value
    if kind is dict:
        return _made(FrozenDict, dict, {k: freeze(v) for k, v in value.items()})
    if kind is list:
        return _made(FrozenList, list, [freeze(v) for v in value])
    if isinstance(value, (Collection, Iterator)) and not isinstance(value, (str, bytes)):
        raise TypeError(f"freeze takes plain dicts and lists: a {kind.__name__} is a container it cannot freeze; "
                        "make it a list or a dict where it is built")
    return value


def _plain(value: Any) -> Any:
    return pickle.loads(pickle.dumps(value, pickle.HIGHEST_PROTOCOL))


def thaw(value: Any) -> Any:
    """A deep copy of `value` made of plain dicts and lists, which its holder may change: the version of a lent
    snapshot, or of a part of it, that a reader writes into."""
    return _plain(value)
