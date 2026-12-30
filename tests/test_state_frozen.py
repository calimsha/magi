"""The snapshot the store lends is frozen: its containers are `FrozenDict`s and `FrozenList`s whose every mutating
method raises, so no reader can change what every other reader and the next admission see; a copy of one by
`copy`, `pickle` or `thaw` is plain and mutable."""
import array
import collections
import copy
import json
import pickle
import types

import pytest
from fixtures.ledger_seed import attempt, mk, seed, spawn

from magi.state import rows as RW
from magi.state.frozen import FrozenDict, FrozenList, freeze, rows_by, thaw

DOC = {"a": [{"b": 1, "c": [1, 2]}, {"b": 2}], "d": {"e": ["x"]}}

DICT_WRITES = {
    "setitem": lambda d: d.__setitem__("k", 1), "delitem": lambda d: d.__delitem__("a"), "ior": lambda d: d.__ior__({"k": 1}),
    "clear": lambda d: d.clear(), "pop": lambda d: d.pop("a"), "popitem": lambda d: d.popitem(),
    "setdefault": lambda d: d.setdefault("k", 1), "update": lambda d: d.update(k=1), "reinit": lambda d: d.__init__({"k": 1}),
}
LIST_WRITES = {
    "setitem": lambda x: x.__setitem__(0, 1), "delitem": lambda x: x.__delitem__(0), "iadd": lambda x: x.__iadd__([1]),
    "imul": lambda x: x.__imul__(2), "append": lambda x: x.append(1), "clear": lambda x: x.clear(),
    "extend": lambda x: x.extend([1]), "insert": lambda x: x.insert(0, 1), "pop": lambda x: x.pop(),
    "remove": lambda x: x.remove(1), "reverse": lambda x: x.reverse(), "sort": lambda x: x.sort(),
    "reinit": lambda x: x.__init__([]),
}


@pytest.mark.parametrize("value, write", [*(pytest.param({"a": 1}, w, id=f"dict-{n}") for n, w in DICT_WRITES.items()),
                                          *(pytest.param([1, 2, 3], w, id=f"list-{n}") for n, w in LIST_WRITES.items())])
def test_every_write_to_a_frozen_value_raises_and_changes_nothing(value, write):
    frozen = freeze(value)
    with pytest.raises(TypeError, match="read-only"):
        write(frozen)
    assert frozen == value


def test_a_frozen_container_is_made_by_freeze_alone():
    for make in (lambda: FrozenDict({"a": 1}), lambda: FrozenDict(), lambda: FrozenList([1]), lambda: FrozenList()):
        with pytest.raises(TypeError, match="read-only"):
            make()


def test_freeze_is_deep_and_returns_what_is_frozen_already_as_it_is():
    frozen = freeze(DOC)
    assert isinstance(frozen, FrozenDict) and isinstance(frozen["a"], FrozenList)
    assert isinstance(frozen["a"][0], FrozenDict) and isinstance(frozen["a"][0]["c"], FrozenList)
    assert frozen == DOC and DOC["a"][0] is not frozen["a"][0]
    assert type(DOC["a"]) is list                        # the value given is not changed
    assert freeze(frozen) is frozen and freeze(frozen["a"]) is frozen["a"]
    mixed = freeze({"kept": frozen["a"], "new": [1]})   # a frozen child is shared, not rebuilt
    assert mixed["kept"] is frozen["a"] and isinstance(mixed["new"], FrozenList)


def test_a_copy_of_a_frozen_container_is_plain_and_equal():
    frozen = freeze(DOC)
    for made in (copy.copy(frozen), copy.deepcopy(frozen), pickle.loads(pickle.dumps(frozen)), thaw(frozen),
                 dict(frozen), frozen.copy()):
        assert type(made) is dict and made == DOC
    deep = copy.deepcopy(frozen)
    assert type(deep["a"]) is list and type(deep["a"][0]) is dict and type(deep["d"]["e"]) is list
    assert type(thaw(frozen)["a"][0]["c"]) is list
    deep["a"][0]["b"] = 99                                # a private copy is the reader's to change
    assert frozen["a"][0]["b"] == 1
    assert type(frozen["a"][:1]) is list and type(frozen["a"] + [1]) is list and type(sorted(frozen["a"][0]["c"])) is list


def test_a_frozen_container_reads_as_a_plain_one():
    frozen = freeze(DOC)
    assert json.loads(json.dumps(frozen, sort_keys=True)) == DOC
    assert {**frozen, "z": 1} == {**DOC, "z": 1} and [*frozen["a"]] == DOC["a"]
    assert isinstance(frozen, dict) and isinstance(frozen["a"], list)
    assert len(frozen["a"]) == 2 and "d" in frozen and list(frozen) == ["a", "d"]


def test_a_model_is_built_from_the_rows_of_a_lent_snapshot(tmp_path):
    from magi.state.models import Attempt
    s = mk(tmp_path)
    seed(s, "h1")
    row = s.state["coverage"][0]
    assert isinstance(row, FrozenDict)
    assert Attempt.model_validate({"scope_item": row["scope_item"], "facet": "ssh", "outcome": "failed",
                                   "kind": "attempt"}).scope_item == "h1"


def test_what_a_store_lends_is_frozen_all_the_way_down(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1")
    spawn(s, "h1")
    attempt(s, "h1", "ssh", "failed", actor=None)
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.1", "ports": ["22/tcp:ssh"], "facts": ["os=linux|b"]},
            actor="coordinator")
    st, _mp = s.snapshot()

    def walk(x, at):
        if isinstance(x, dict):
            assert type(x) is FrozenDict, at
            for k, v in x.items():
                walk(v, f"{at}.{k}")
        elif isinstance(x, list):
            assert type(x) is FrozenList, at
            for i, v in enumerate(x):
                walk(v, f"{at}[{i}]")
    walk(st, "state")
    walk(RW.hosts(s.map), "hosts")
    with pytest.raises(TypeError, match="read-only"):
        st["coverage"][0]["attempts"] = 9
    with pytest.raises(TypeError, match="read-only"):
        st["handlers"].append({})
    with pytest.raises(TypeError, match="read-only"):
        st["control"]["spawns_used"] = 5
    with pytest.raises(TypeError, match="read-only"):
        st["gates"]["open"].append({})
    with pytest.raises(TypeError, match="read-only"):
        st["last_seq"] = 1
    assert s.state["control"]["spawns_used"] == 1 and s.state["last_seq"] == st["last_seq"]


class _Rows(list):
    pass


class _Row(dict):
    pass


OTHER_CONTAINERS = {
    "tuple": (1, 2), "set": {1}, "frozenset": frozenset({1}), "bytearray": bytearray(b"x"), "list subclass": _Rows([1]),
    "dict subclass": _Row(a=1), "OrderedDict": collections.OrderedDict(a=1), "defaultdict": collections.defaultdict(list),
    "deque": collections.deque([1]), "mappingproxy": types.MappingProxyType({"a": 1}), "range": range(2),
    "dict keys": {"a": 1}.keys(), "dict values": {"a": [1]}.values(), "dict items": {"a": [1]}.items(),
    "list iterator": iter([[1]]), "dict iterator": iter({"a": 1}), "generator": (x for x in [[1]]),
    "memoryview": memoryview(bytearray(b"x")), "array": array.array("b", [1]),
}


@pytest.mark.parametrize("other", OTHER_CONTAINERS.values(), ids=OTHER_CONTAINERS)
def test_freeze_refuses_a_container_that_is_no_plain_dict_or_list_at_any_depth(other):
    """Frozen all the way down holds by construction: nothing `freeze` returns holds a container a reader could write
    into, or that a walk of dicts and lists would not see."""
    for value in (other, {"row": other}, [other], {"rows": [{"deep": [other]}]}):
        with pytest.raises(TypeError, match="plain dicts"):
            freeze(value)


def test_a_dict_view_leaves_no_way_into_the_dict_it_was_made_from():
    """A view or an iterator held in what `freeze` returns would hand a reader the plain containers of a dict
    the freeze never copied."""
    row = {"ports": ["22/tcp"]}
    for way_in in (row.values(), row.items(), row.keys(), iter(row.values())):
        try:
            frozen = freeze({"view": way_in})
        except TypeError:
            continue
        for held in frozen["view"]:
            for part in held if isinstance(held, tuple) else (held,):
                if isinstance(part, list):
                    with pytest.raises(TypeError, match="read-only"):
                        part.append("80/tcp")
    assert row == {"ports": ["22/tcp"]}


def test_freeze_takes_the_values_of_a_json_document_as_they_are():
    doc = {"s": "x", "i": 1, "f": 1.5, "b": True, "n": None, "rows": [{"k": []}]}
    frozen = freeze(doc)
    assert frozen == doc and json.loads(json.dumps(frozen)) == doc
    assert all(frozen[k] is doc[k] for k in ("s", "i", "f", "b", "n"))


def test_a_frozen_section_is_searched_by_a_key_as_a_walk_of_it_reads():
    """The first row of a value and all of them, in order, a row that lacks the key among them; its copy is plain."""
    rows = [{"id": "a", "row": "h1"}, {"id": "b", "row": "h2"}, {"id": "a", "row": "h2"}, {"row": "h1"}]
    section = freeze(rows)
    for key in ("id", "row", "none"):
        for value in ("a", "b", "h1", "h2", "x", None):
            assert list(rows_by(section, key, value)) == rows_by(rows, key, value)
            assert RW.find(section, key, value) == RW.find(rows, key, value)
    assert type(copy.copy(section)) is list and thaw(section) == rows
