"""Round-trip editing of the live harness.yaml, from the web and the CLI. An edit takes effect without a restart, since
the coordinator reads the file again when its mtime changes.

Every write is validated first: an edit whose result would not validate raises HarnessConfigError and leaves the file
untouched. The lines an edit does not change keep their text as the file had it, and an edited entry keeps its layout and
its comments. ruamel alone does not do that, which is what `_splice` and `_retoken` are for. The default configuration is
never written (`magi.config.paths`)."""
from __future__ import annotations

import copy
import io
import re
from collections.abc import Sequence
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any, NamedTuple

import yaml as _pyyaml
from ruamel.yaml import YAML
from ruamel.yaml.scalarstring import DoubleQuotedScalarString

from magi import yamlio
from magi.config.defaults import KeyPath
from magi.config.paths import ensure_harness, harness_source
from magi.config.schema import HarnessConfigError, problems

Change = tuple[KeyPath, dict[str, Any], Sequence[str]]   # a mapping's key path, the values its keys take, the keys it loses


class Edit(NamedTuple):
    """One key's change: the key at `path` takes `value`, or is removed (`unset`, or a `value` of None or "")."""
    path: KeyPath
    value: Any = None
    unset: bool = False


def _yaml() -> YAML:
    y = YAML()
    y.preserve_quotes = True
    y.width = 200
    return y


def parse(text: str) -> Any:
    return _yaml().load(text)


def plain(doc: Any) -> dict:
    """`doc` as the runtime reads it once written: a plain dict."""
    buf = io.StringIO()
    _yaml().dump(doc, buf)
    return yamlio.load(buf.getvalue()) or {}


def _scalar(v: Any) -> Any:
    """A value as ruamel should write it so the runtime's PyYAML reads the same value back: a string YAML 1.1 would
    retype (`off`, `yes`, `2.1`) is double-quoted."""
    if isinstance(v, list):
        return [_scalar(x) for x in v]
    if isinstance(v, dict):
        return {k: _scalar(x) for k, x in v.items()}
    if isinstance(v, str):
        try:
            same = isinstance(yamlio.load(v), str)
        except _pyyaml.YAMLError:
            same = False
        return v if same else DoubleQuotedScalarString(v)
    return v


def _mapping(doc: Any, path: KeyPath, *, create: bool, replace: bool = False) -> Any:
    """The mapping at `path` in `doc`. `create` makes a missing one, `replace` one in place of a value that is no
    mapping; without them ValueError names the path."""
    node = doc
    for i, key in enumerate(path):
        where = ".".join(path[:i + 1])
        if not hasattr(node, "get"):
            raise ValueError(f"{'.'.join(path[:i]) or '(top level)'}: not a mapping")
        if node.get(key) is None or (replace and not hasattr(node[key], "get")):
            if not create:
                raise ValueError(f"{where}: no such entry")
            node[key] = {}
        node = node[key]
    if not hasattr(node, "get"):
        raise ValueError(f"{'.'.join(path)}: not a mapping")
    return node


def apply(doc: Any, changes: Sequence[Change], *, create: bool, replace: bool = False) -> None:
    """Make `changes` to `doc`, a ruamel document or a plain dict, in place. A None or "" value removes its key; `create`
    and `replace` are `_mapping`'s."""
    for path, values, unset in changes:
        node = _mapping(doc, path, create=create, replace=replace)
        for k, v in values.items():
            if v is None or v == "":
                node.pop(k, None)
            else:
                node[k] = _scalar(v)
        for k in unset:
            node.pop(k, None)


def preview(cfg: dict, changes: Sequence[Change]) -> list[str]:
    """The schema problems harness.yaml would have with `changes` made to `cfg`, its plain dict now. Nothing is written,
    and `cfg` is left as it is."""
    trial = copy.deepcopy(cfg)
    apply(trial, changes, create=True, replace=True)
    return problems(trial)


def _dump(doc: Any) -> str:
    buf = io.StringIO()
    _yaml().dump(doc, buf)
    return buf.getvalue()


def _splice(base: str, before: str, after: str) -> str:
    """`after`, the edited document as ruamel writes it, with the text of `base`, the file as it is, wherever the edit
    changed nothing. `before`, the unedited document as ruamel writes it, tells ruamel's own rewrapping from the edit."""
    a, b, c = (t.splitlines(keepends=True) for t in (base, before, after))
    # `before` in units, each with the file's text for it: a line ruamel wrote as the file has it is a unit of its own,
    # and a run it wrote differently is a unit per entry (a line that starts with the same key in both)
    starts: dict[int, tuple[int, str]] = {}               # before line → (end of its unit, the file's text)
    extra: dict[int, str] = {}                           # before line → file lines ruamel wrote nothing for
    for tag, i1, i2, j1, j2 in SequenceMatcher(None, b, a, autojunk=False).get_opcodes():
        if tag == "equal":
            starts.update({i: (i + 1, a[j1 + i - i1]) for i in range(i1, i2)})
        elif i1 == i2:
            extra[i1] = "".join(a[j1:j2])
        else:
            cuts = [(i1, j1)]
            for i in range(i1 + 1, i2):
                key, colon, _ = b[i].partition(":")
                j = next((j for j in range(cuts[-1][1] + 1, j2) if a[j].startswith(key + colon)), None) if colon else None
                if j is not None:
                    cuts.append((i, j))
            for (bi, aj), (bn, an) in zip(cuts, [*cuts[1:], (i2, j2)], strict=True):
                starts[bi] = (bn, "".join(a[aj:an]))
    out: list[str] = []
    for tag, i1, i2, j1, j2 in SequenceMatcher(None, b, c, autojunk=False).get_opcodes():
        if tag != "equal":
            out.append(_edited(b, c, starts, extra, i1, i2, j1, j2) if tag == "replace" else "".join(c[j1:j2]))
            continue
        i = i1
        while i < i2:
            out.append(extra.get(i, ""))
            end, text = starts.get(i, (i + 1, b[i]))
            if end <= i2 and i in starts:
                out.append(text)
                i = end
            else:
                out.append(b[i])
                i += 1
        if i2 == len(b):
            out.append(extra.get(i2, ""))
    return "".join(out)


def _edited(b: list[str], c: list[str], starts: dict[int, tuple[int, str]], extra: dict[int, str],
            i1: int, i2: int, j1: int, j2: int) -> str:
    """The text for `before` lines i1:i2, which the edit rewrote as `after` lines j1:j2: the file's own with the edit
    applied when the lines are whole entries and `_retoken` can map them, else ruamel's."""
    units, i = [], i1
    while i < i2:
        end, text = starts.get(i, (0, ""))
        if not i < end <= i2 or (i > i1 and i in extra):
            return "".join(c[j1:j2])
        units.append(text)
        i = end
    kept = _retoken("".join(units), "".join(b[i1:i2]), "".join(c[j1:j2]))
    return extra.get(i1, "") + kept if kept is not None else "".join(c[j1:j2])


# YAML tokens as far as layout goes: a comment (`#` opening the line or after whitespace), a quoted scalar (which may
# span lines), any other run of non-space characters
_TOKEN = re.compile(r"(?P<comment>(?:^|(?<=\s))#[^\n]*)|\"(?:[^\"\\]|\\.)*\"|'(?:[^']|'')*'|\S+", re.MULTILINE)


def _retoken(file_text: str, before: str, after: str) -> str | None:
    """`file_text` with the edit that turns `before` into `after` applied token by token, its own spacing and comments
    kept. None when `before` is not the same tokens laid out by ruamel, or an edited run holds a comment."""
    f, b, a = ([m for m in _TOKEN.finditer(t) if not m.group("comment")] for t in (file_text, before, after))
    notes = [m.start() for m in _TOKEN.finditer(after) if m.group("comment")]
    if not f or [m.group() for m in f] != [m.group() for m in b]:
        return None
    out, pos = [], 0
    ops = SequenceMatcher(None, [m.group() for m in b], [m.group() for m in a], autojunk=False).get_opcodes()
    for tag, i1, i2, j1, j2 in ops:
        if tag == "equal":
            continue
        if tag == "replace":       # the file's tokens give way to ruamel's, with ruamel's spacing between them
            start, end, lo, hi = f[i1].start(), f[i2 - 1].end(), a[j1].start(), a[j2 - 1].end()
        elif tag == "delete":      # the file's tokens go with the whitespace before them (after them, at the start)
            start, end = f[i1 - 1].end() if i1 else f[0].start(), f[i2 - 1].end()
            if not i1 and i2 < len(f):
                end = f[i2].start()
            lo = hi = 0
        elif i1:                   # insert after file token i1 - 1, with the whitespace ruamel put before them
            start = end = f[i1 - 1].end()
            lo, hi = a[j1 - 1].end(), a[j2 - 1].end()
        else:                      # insert ahead of the first file token, with the whitespace ruamel put after them
            start = end = f[0].start()
            lo, hi = a[j1].start(), a[j2].start()
        if any(lo <= n < hi for n in notes):
            return None
        out += [file_text[pos:start], after[lo:hi]]
        pos = end
    out.append(file_text[pos:])
    return "".join(out)


class HarnessEditor:
    """Edit operations on the live harness.yaml at `path`. Each mutator validates the result as a whole and writes it
    once, or raises and leaves the file untouched."""

    def __init__(self, path: Path, loaded: tuple[str, Any] | None = None):
        """`loaded` is the file's text and `parse(text)`, when the caller has them; the document is edited in place."""
        self.path = Path(path)
        if loaded is None:
            self._reload()
        else:
            self._take(*loaded)

    def _reload(self) -> None:
        text = harness_source(self.path).read_text()
        self._take(text, parse(text))

    def _take(self, text: str, doc: Any) -> None:
        self.text, self.doc = text, doc
        self._base: str | None = _dump(doc)         # `self.text` as ruamel writes it, taken before any edit; None: stale

    def _commit(self) -> dict:
        text = _dump(self.doc)
        cfg = yamlio.load(text) or {}               # what the runtime reads (`plain`)
        found = problems(cfg)
        if found:
            self._reload()                         # drop the bad edit
            raise HarnessConfigError(found, str(self.path))
        base = self._base if self._base is not None else _dump(_yaml().load(self.text))
        kept = _splice(self.text, base, text)
        try:
            same = yamlio.load(kept) == cfg
        except _pyyaml.YAMLError:
            same = False
        if same:                                   # what the runtime reads is exactly the edit: keep the file's lines
            text = kept
        ensure_harness(self.path)
        # In place, on the same inode: compose bind-mounts this one file into magi-core and magi-web, and an atomic
        # write's rename would leave both reading the old file until they restart.
        self.path.write_text(text)
        self.text, self._base = text, None
        return cfg

    def set_many(self, changes: Sequence[Change], *, create: bool = False) -> dict:
        """Make `changes` (`apply`), all of them or none. `create` makes a missing mapping, such as a new binding."""
        try:
            apply(self.doc, changes, create=create)
        except ValueError:
            self._reload()
            raise
        return self._commit()

    def delete_entry(self, path: tuple[str, ...]) -> dict:
        """Remove the key at `path`. A binding a role still names is refused, by the validation of the whole file."""
        if not path:
            raise ValueError("(top level): cannot be deleted")
        parent = _mapping(self.doc, path[:-1], create=False)
        if path[-1] not in parent:
            raise ValueError(f"{'.'.join(path)}: no such entry")
        del parent[path[-1]]
        return self._commit()

    def set_runner(self, name: str, **fields: Any) -> dict:
        runners = self.doc["runtime"]["runners"]
        if name not in runners:
            raise ValueError(f"unknown runner {name}")
        for k, v in fields.items():
            if k not in ("cli_version", "extension_version"):
                raise ValueError(f"runner field {k!r} not editable")
            runners[name][k] = _scalar(v)
        return self._commit()

    def replace_text(self, text: str) -> dict:
        y = _yaml()
        try:
            doc = y.load(text)
        except Exception as e:  # noqa: BLE001 - ruamel raises several parser/scanner error types
            raise HarnessConfigError([f"YAML does not parse: {str(e).splitlines()[0]}"], str(self.path)) from None
        found = problems(plain(doc))
        if found:
            raise HarnessConfigError(found, str(self.path))
        self._take(text, doc)
        return self._commit()
