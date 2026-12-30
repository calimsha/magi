"""Reads and saves of harness.yaml, for the Settings pages and for `magi config set-role`, `set-budget` and
`set-binding`. The pages save values by the names of a form's inputs, the CLI by key paths; both are refused what the
form refuses.

Every save is one write through `config.edit.HarnessEditor`, which validates the file as a whole, and a refused save
leaves the file untouched. A read takes the default file while the live one is missing, and a write creates the live one
first. A page's save names the version it read, and is refused when the file changed since."""
from __future__ import annotations

import hashlib
import json
import logging
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import HTTPException

from magi.commands.core import YES
from magi.config import edit as E
from magi.config import schema
from magi.config.defaults import KeyPath, value_at
from magi.config.paths import harness_source
from magi.config.schema import HarnessConfigError, no_binding
from magi.runtime import health as BH

from . import harness_forms as H
from . import viewmodels as VM

log = logging.getLogger(__name__)

ENTRY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
APPLIES = "applies to the next spawn; a running coordinator reloads on its next tick"
STALE = ("harness.yaml changed on disk since this page was loaded, so nothing was written: do it again to write over the "
         "file as it is now, or reload the page to see it")
# CONFIRM: a deletion was not confirmed; UNREADABLE: the file does not parse, or a section's shape is not the schema's
SAVED, UNCHANGED, REFUSED, UNREADABLE, CONFIRM = "saved", "unchanged", "refused", "unreadable", "confirm"


def file_version(text: str) -> str:
    """The version of harness.yaml that a page reads and its save names."""
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def saved_message(lines: tuple[str, ...]) -> str:
    return f"saved {len(lines)} change(s): {'; '.join(lines)} — {APPLIES}"


@dataclass(frozen=True)
class Saved:
    """What one write of harness.yaml came to."""
    status: str
    lines: tuple[str, ...] = ()             # what changed, `key old → new` each, or the key of an entry added
    problems: tuple[str, ...] = ()          # why nothing was written
    audit: tuple[str, str] | None = None    # (action, detail) of the request's audit line
    stale: bool = False                     # refused because the file changed since it was read


def _stale(version: str | None, text: str, what: str, action: str = "settings.harness") -> Saved | None:
    """The refusal of a write to `what` when the file's `text` is not at `version`, else None. No `version`: the write
    reads the file itself, as the CLI's does."""
    if version is None or version == file_version(text):
        return None
    return Saved(REFUSED, problems=(STALE,), stale=True, audit=(action, f"{what}: refused: {STALE}"))


def read_text(hpath: Path) -> str:
    source = harness_source(hpath)
    return source.read_text() if source.exists() else ""


def read_file(hpath: Path) -> tuple[str, Any, dict | None, str | None]:
    """(text, ruamel document, its plain dict, why the forms cannot be shown) for harness.yaml as it is on disk."""
    text = ""
    try:
        text = harness_source(hpath).read_text()
        doc = E.parse(text)
        cfg = E.plain(doc)
    except Exception as e:  # noqa: BLE001 - ruamel raises several parser/scanner error types
        return text, None, None, f"harness.yaml does not parse: {str(e).splitlines()[0][:200]}"
    if not isinstance(cfg, dict):
        return text, None, None, "harness.yaml is not a mapping"
    return text, doc, cfg, None


def conform_of(section: str, cfg: dict, docker) -> tuple[dict[str, str], str | None]:
    """(each binding's last full conform result, why there are none), for the sections that pick bindings. Blocking."""
    if section not in ("roles", "bindings"):
        return {}, None
    try:
        return {r["name"]: r["conform"] for r in VM.binding_conform(cfg, docker())}, None
    except Exception as e:  # noqa: BLE001 - Docker unreachable: the page still edits, without the markers
        log.warning("binding conform records unavailable: %s", e)
        return {}, "conform records unavailable (Docker unreachable)"


def form_of(section: str, cfg: dict, doc: Any, conform: dict[str, str] | None = None) -> tuple[H.Page | None, str | None]:
    """(the section's form for the file as it is, why it cannot be built: the section's shape is not the schema's)."""
    try:
        return H.page(section, cfg, doc, conform), None
    except (AttributeError, TypeError, KeyError) as e:
        return None, f"this section's shape in harness.yaml is not what the schema expects ({e}): fix it in the raw editor"


def section_page(section: str, doc: Any, cfg: dict | None, docker) -> tuple[H.Page | None, str | None, str | None]:
    """(the section's form, why it cannot be shown, a note about the conform markers)."""
    if cfg is None or section not in H.SECTIONS:
        return None, None, None
    conform, note = conform_of(section, cfg, docker)
    page, shape = form_of(section, cfg, doc, conform)
    return page, shape, note if page is not None else None


def nav_groups(cfg: dict | None) -> list[dict[str, Any]]:
    """The grouped section list with the number of bindings and runners the file defines."""
    counts = {"bindings": len((cfg or {}).get("bindings") or {}),
              "runners": len(((cfg or {}).get("runtime") or {}).get("runners") or {})}
    return [{"title": title, "items": [{"key": k, "title": H.TITLES[k], "count": counts.get(k)} for k in keys]}
            for title, keys in H.GROUPS]


@dataclass
class SectionRead:
    """The file as one section's page reads it."""
    text: str
    cfg: dict | None                # None when the file does not parse
    unreadable: str | None          # why no form can be shown
    page: H.Page | None
    shape: str | None               # why this section's form cannot be built
    conform_note: str | None        # why the conform results are missing
    differs: list[dict[str, Any]]   # what the whole file sets away from its defaults


def read_section(ctx, section: str) -> SectionRead:
    """Section `section` of harness.yaml as it is on disk now. Blocking: the conform results are read through Docker."""
    if section not in H.TITLES:
        raise HTTPException(404, f"no settings section {section!r}")
    text, doc, cfg, why = read_file(ctx.hpath)
    page, shape, conform_note = section_page(section, doc, cfg, ctx.docker)
    return SectionRead(text, cfg, why if section in H.SECTIONS else None, page, shape, conform_note,
                       H.differs(cfg, doc) if page is not None and cfg is not None else [])


def section_model(ctx, section: str) -> dict[str, Any]:
    """The Settings page of `section` as data. `no_binding`: why a run start is refused for want of a binding, told on
    the two sections that can mend it. `text` is the file's, on the raw section alone."""
    r = read_section(ctx, section)
    cfg_error = ctx.cfg_error
    refused = (no_binding(r.cfg, schema.roles("required"))
               if section in ("roles", "bindings") and r.cfg is not None and not cfg_error else None)
    return {"section": section, "title": H.TITLES[section], "groups": nav_groups(r.cfg), "hpath": str(ctx.hpath),
            "cfg_error": cfg_error, "version": file_version(r.text), "unreadable": r.unreadable, "shape": r.shape,
            "conform_note": r.conform_note, "conform_help": BH.HELP, "no_binding": refused,
            "page": r.page.root.model if r.page is not None else None, "differs": r.differs, "text": r.text if section == H.RAW else None}


def _grouped(cfg: dict, at: KeyPath, edits: Sequence[E.Edit]) -> tuple[list[E.Change], list[str]]:
    """The changes of `edits` by mapping, and a `key old → new` line for each edit that changes the file. Where the file
    holds no mapping at `at`, the changes start by making one."""
    groups: dict[KeyPath, tuple[dict[str, Any], list[str]]] = {}
    if not isinstance(value_at(cfg, at), dict):
        groups[at] = ({}, [])
    lines: list[str] = []
    for e in edits:
        parent, key, cur = e.path[:-1], e.path[-1], value_at(cfg, e.path)
        if e.unset:
            groups.setdefault(parent, ({}, []))[1].append(key)
        elif e.value != cur:
            groups.setdefault(parent, ({}, []))[0][key] = e.value
        else:
            continue
        lines.append(f"{'.'.join(e.path)} {json.dumps(cur)} → "
                     f"{'default' if e.unset or e.value is None else json.dumps(e.value)}")
    return [(path, values, unset) for path, (values, unset) in groups.items()], lines


def _saved(hpath: Path, read: tuple[str, Any, dict], section: str, edits: Sequence[E.Edit], bad: Mapping[str, str],
           at: KeyPath = ()) -> Saved:
    """Write `edits` over harness.yaml as `read` (text, document, plain dict) holds it. Every problem is reported at
    once: `bad` (by input name, why it gives no edit), then the schema's with the other edits made."""
    text, doc, cfg = read
    chs, lines = _grouped(cfg, at, edits)
    found = [f"{name}: {why}" for name, why in bad.items()]
    if found:
        skip = tuple(f"{p.split(': ', 1)[0]}{sep}" for p in found for sep in ":.")
        found += [p for p in E.preview(cfg, chs) if not p.startswith(skip)]
    elif not chs:
        return Saved(UNCHANGED)
    else:
        try:
            E.HarnessEditor(hpath, (text, doc)).set_many(chs, create=True)
        except HarnessConfigError as e:
            found = e.problems
        except ValueError as e:
            found = [str(e)]
        else:
            return Saved(SAVED, tuple(lines), audit=("settings.harness", f"{section}: {'; '.join(lines)}"))
    return Saved(REFUSED, problems=tuple(found),
                 audit=("settings.harness", f"{H.TITLES[section]}: refused: {'; '.join(found)[:300]}"))


def save_section(hpath: Path, section: str, values: Mapping[str, Any], version: str | None = None) -> Saved:
    """Save a section from its form: `values` by input name, where None removes the key and its default applies;
    `version` is the one the section was read at."""

    def save(read: tuple[str, Any, dict], page: H.Page) -> Saved:
        if unknown := [n for n in values if n not in page.fields]:
            raise HTTPException(400, f"not a field of {section}: {', '.join(unknown[:5])}")
        fields = {f.path: f for f in page.fields.values()}
        edits, bad = H.typed(section, fields, [E.Edit(page.fields[n].path, v) for n, v in values.items()])
        return _saved(hpath, read, section, edits, bad)
    return _on_form(hpath, section, save, version, H.TITLES.get(section, section))


def _on_form(hpath: Path, section: str, then: Callable[[tuple[str, Any, dict], H.Page], Saved],
             version: str | None = None, what: str = "") -> Saved:
    """`then` over harness.yaml as it is (text, document, plain dict) and the form of `section`; UNREADABLE where there is
    no such form, and stale for a write to `what` when the file is not at `version`."""
    if section not in H.SECTIONS:
        raise HTTPException(404, f"no settings section {section!r}")
    text, doc, cfg, why = read_file(hpath)
    if cfg is None:
        return Saved(UNREADABLE, problems=(str(why),))
    if stale := _stale(version, text, what):
        return stale
    page, shape = form_of(section, cfg, doc)
    return then((text, doc, cfg), page) if page is not None else Saved(UNREADABLE, problems=(str(shape),))


def _put(hpath: Path, read: tuple[str, Any, dict], page: H.Page, at: KeyPath, values: Sequence[E.Edit]) -> Saved:
    """`values`, their paths inside the mapping at `at`, saved as the page's form saves them. A mapping that the page
    does not have is refused even without values."""
    fields = {f.path: f for f in page.fields.values()}
    if not any(path[:len(at)] == at for path in fields):
        return _saved(hpath, read, page.section, [], {".".join(at): f"not a field of {page.section}"})
    edits, bad = H.typed(page.section, fields, [e._replace(path=(*at, *e.path)) for e in values])
    return _saved(hpath, read, page.section, edits, bad, at)


def save_values(hpath: Path, section: str, at: KeyPath, values: Sequence[E.Edit]) -> Saved:
    """Save `values`, their paths inside the mapping at `at`, as the form of `section` saves them. A mapping the file
    lacks is made even without values, so a name the section cannot hold is refused."""
    return _on_form(hpath, section, lambda read, page: _put(hpath, read, page, at, values))


def _added(hpath: Path, read: tuple[str, Any, dict], path: KeyPath, name: str, values: Sequence[E.Edit],
           bad: Mapping[str, str]) -> Saved:
    """Add entry `name` to the collection at `path`, the paths of `values` inside the entry. A bad name and `bad` (by
    input name, why it gives no value) are reported together; the schema is asked only when there are neither."""
    text, doc, cfg = read
    name = name.strip()
    where = ".".join(path)
    found: list[str] = []
    if not ENTRY_NAME.fullmatch(name):
        found.append(f"{where}.<new>: a name of letters, digits, '-', '_' or '.', starting with a letter or digit")
    elif name in (value_at(cfg, path) or {}):
        found.append(f"{where}.{name}: already exists")
    shown = "<new>" if found else name
    found += [f"{where}.{shown}.{field}: {why}" for field, why in bad.items()]
    if not found:
        base = (*path, name)
        groups: dict[KeyPath, dict[str, Any]] = {base: {}}
        for e in values:
            groups.setdefault((*base, *e.path[:-1]), {})[e.path[-1]] = e.value
        try:
            E.HarnessEditor(hpath, (text, doc)).set_many([(p, v, []) for p, v in groups.items()], create=True)
        except HarnessConfigError as e:
            found = e.problems
        except ValueError as e:
            found = [str(e)]
        else:
            return Saved(SAVED, (f"{where}.{name}",), audit=("settings.harness", f"{where}.{name}: added"))
    return Saved(REFUSED, problems=tuple(found),
                 audit=("settings.harness", f"{where}.{name or '<new>'}: refused: {'; '.join(found)[:300]}"))


def add_entry(hpath: Path, section: str, path: KeyPath, name: str, values: Mapping[str, Any],
              version: str | None = None) -> Saved:
    """Add entry `name` to the collection at `path` from its new-entry form: `values` by input name, inside the
    entry."""

    def add(read: tuple[str, Any, dict], page: H.Page) -> Saved:
        if (coll := page.colls.get(path)) is None:
            raise HTTPException(404, f"no collection {'.'.join(path)} in {section}")
        return _added(hpath, read, path, name, *_new_values(section, coll, [E.Edit(tuple(n.split(".")), v) for n, v in values.items()]))
    return _on_form(hpath, section, add, version, f"{'.'.join(path)}.{name}")


def _new_values(section: str, coll: H.Coll, values: Sequence[E.Edit]) -> tuple[list[E.Edit], dict[str, str]]:
    """`values`, their paths inside the entry, as the new-entry form of `coll` takes them."""
    return H.typed(section, {f.path[len(coll.path) + 1:]: f for f in coll.new.walk()}, values)


def put_entry(hpath: Path, section: str, path: KeyPath, name: str, values: Sequence[E.Edit]) -> Saved:
    """Save `values`, their paths inside entry `name` of the collection at `path`. An entry the file lacks is added,
    refused as its new-entry form refuses it."""

    def put(read: tuple[str, Any, dict], page: H.Page) -> Saved:
        coll = page.colls.get(path)
        if coll is None:
            return _saved(hpath, read, section, [], {".".join(path): f"not a collection of {section}"})
        if any(e.path == (*path, name) for e in coll.entries):
            return _put(hpath, read, page, (*path, name), values)
        return _added(hpath, read, path, name, *_new_values(section, coll, values))
    return _on_form(hpath, section, put)


def delete_entry(hpath: Path, section: str, path: tuple[str, ...], confirm: str | None,
                 version: str | None = None) -> Saved:
    """Remove the collection entry at `path` once `confirm` says yes. The schema refuses it while a role names the
    binding, or a binding the runner."""
    where = ".".join(path)

    def delete(read: tuple[str, Any, dict], page: H.Page) -> Saved:
        coll = page.colls.get(path[:-1])
        if coll is None or not any(e.path == path for e in coll.entries):
            raise HTTPException(404, f"nothing to delete at {where}")
        if (confirm or "").lower() not in YES:
            return Saved(CONFIRM, problems=(f"{where}: deleting needs confirmation",))
        try:
            E.HarnessEditor(hpath, read[:2]).delete_entry(path)
        except HarnessConfigError as e:
            found = e.problems
        except ValueError as e:
            found = [str(e)]
        else:
            return Saved(SAVED, audit=("settings.harness", f"{where}: deleted"))
        return Saved(REFUSED, problems=tuple(found), audit=("settings.harness", f"{where}: delete refused: {'; '.join(found)[:300]}"))
    return _on_form(hpath, section, delete, version, where)


def replace_raw(hpath: Path, text: str, version: str) -> Saved:
    """Replace the whole file with `text`. The file it replaces is not parsed, so the raw editor is the way out of one
    that does not parse."""
    if stale := _stale(version, read_text(hpath), "harness.yaml", "settings.raw"):
        return stale
    try:
        E.HarnessEditor(hpath, ("", None)).replace_text(text)
    except ValueError as e:                    # HarnessConfigError included
        found = e.problems if isinstance(e, HarnessConfigError) else [str(e)]
        return Saved(REFUSED, problems=tuple(found), audit=("settings.raw", f"refused: {'; '.join(found)[:300]}"))
    return Saved(SAVED, audit=("settings.raw", "harness.yaml replaced"))
