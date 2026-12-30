"""Load and validate engagement.yaml, the work files and the owner files, and scaffold a new engagement directory.

An engagement's kind of work and target owner are written once, as it is created. An engagement loaded from a directory
carries the pair its ledger records, not the one its engagement.yaml says (`with_pair`).

engagement.yaml is the source of the scope and the settings, and the ledger records them (docs/architecture/ledger.md,
"Settings, knobs and closed sets"). After `scaffold`, the harness writes the file through `edit_engagement` alone, under
`engagement_lock`. An edit given the ledger records first and replaces the file last. It also records the hand edits it
finds: the ledger then holds each entry of the file in its section, with its commit, source code and `first` mark."""
from __future__ import annotations

import contextlib
import copy
import fcntl
import os
import re
from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal, get_args

import yaml
from pydantic import ValidationError

from magi import yamlio
from magi.addresses import address_key, host_of, hostname, is_network, network
from magi.config import paths, schema
from magi.fileio import PRIVATE_DIR, PRIVATE_FILE, flock_within, private_dir, write_atomic, write_private
from magi.state import DB_NAME, EventStore
from magi.state.db import LEDGER_FAILURES
from magi.state.db import recorded_pair as recorded
from magi.state.facets import FACET_ORIGINS, FacetPlace
from magi.state.fold.control import recorded_settings
from magi.state.fold.scope import scope_id
from magi.state.models import ScopeKind, ScopeSource
from magi.state.modes import Owner, Pair
from magi.state.not_tested import Terms

from .deliverables import set_shape
from .layout import BRIEF_FILE, ENGAGEMENT_FILE, ENGAGEMENT_LOCK, TRANSCRIPTS_DIR
from .models import (
    ASN,
    POD_WORKSPACE_DIR,
    REPO_PATH,
    REPO_URL,
    WORKED_FOR,
    Depth,
    Engagement,
    ProvidedSecret,
    Scope,
    ScopeEntry,
    entry_value,
    is_local_instance_host,
    is_login_only,
    is_pod_repo,
    provided_cred_name,
)
from .profile import OwnerProfile, WorkProfile, admission_problem, check_against_profiles, depth_problem

ENGAGEMENT_LOCK_WAIT_S = 30.0       # seconds; the holder may itself wait on the ledger (`state.db.LOCK_WAIT_S`)


def restrict_tree(d: str | Path) -> list[str]:
    """Make an engagement directory private: directories 0700, files 0600. Returns the paths that could not be changed.
    Symlinks and the `workspace` subtree, which belongs to the pod's users, are left as they are."""
    root = Path(d)
    if root.is_symlink() or not root.is_dir():
        return []
    failed: list[str] = []

    def tighten(p: Path, mode: int) -> None:
        try:
            p.chmod(mode)
        except OSError:
            failed.append(str(p))

    tighten(root, PRIVATE_DIR)
    for base, dirs, files in os.walk(root):
        if Path(base) == root and POD_WORKSPACE_DIR in dirs:
            dirs.remove(POD_WORKSPACE_DIR)
        for n in dirs:
            p = Path(base) / n
            if not p.is_symlink():
                tighten(p, PRIVATE_DIR)
        for n in files:
            p = Path(base) / n
            if not p.is_symlink() and p.is_file():
                tighten(p, PRIVATE_FILE)
    return failed


class EngagementError(Exception):
    pass


def fmt_errors(e: ValidationError) -> str:
    """The problems of a validation error on one line, each after its key path."""
    return "; ".join(f"{'.'.join(str(x) for x in err['loc'])}: "
                     f"{schema.UNREAD if err['type'] == 'extra_forbidden' else err['msg']}" for err in e.errors())


def _profile[P: (WorkProfile, OwnerProfile)](model: type[P], folder: str, name: str) -> P:
    p = paths.content_dir() / folder / f"{name}.yaml"
    if not p.exists():
        raise EngagementError(f"no {folder} file {p}")
    try:
        doc = yamlio.load(p.read_text())
        if not isinstance(doc, dict):
            raise EngagementError(f"{folder}/{p.name}: not a mapping")
        return model.model_validate(doc)
    except ValidationError as e:
        raise EngagementError(f"{folder}/{p.name}: {fmt_errors(e)}") from None


@lru_cache(maxsize=16)
def load_work(name: str) -> WorkProfile:
    return _profile(WorkProfile, "work", name)


@lru_cache(maxsize=4)
def _pipeline_files(pipelines: Path) -> dict[str, dict[str, Any]]:
    return {p.stem: yamlio.load(p.read_text()) or {} for p in sorted(pipelines.glob("*.yaml"))}


def _run_terms(pipelines: Path) -> Terms:
    files = _pipeline_files(pipelines)
    return Terms(runs={name: doc["words"] for name, doc in files.items() if doc.get("words")},
                 probes=frozenset(name for name, doc in files.items() if doc.get("probes") and not doc.get("session")))


def terms() -> Terms:
    """What each pipeline's run is called in words that do not name it, and which pipelines send values without an
    account."""
    return _run_terms(paths.content_dir() / "pipelines")


def catalogue() -> str:
    """The harness's scans as the planner is handed them to read the brief's bans against (`intake.Texts`), one a
    line."""
    return "\n".join(f"- {name} (contacts {doc.get('contacts')}): {doc.get('words')}. {' '.join(str(doc.get('description')).split())}"
                     for name, doc in _pipeline_files(paths.content_dir() / "pipelines").items())


def facet_places(store: EventStore) -> tuple[FacetPlace, ...]:
    """`order.facets` of the kind of work the ledger records; the default while it is not initialised."""
    return load_work(pair.work).order.facets if (pair := store.pair) is not None else FACET_ORIGINS


@lru_cache(maxsize=16)
def load_owner(name: str) -> OwnerProfile:
    return _profile(OwnerProfile, "owners", name)


def load_works() -> dict[str, WorkProfile]:
    return {p.stem: load_work(p.stem) for p in sorted((paths.content_dir() / "work").glob("*.yaml"))}


def load_owners() -> dict[str, OwnerProfile]:
    return {p.stem: load_owner(p.stem) for p in sorted((paths.content_dir() / "owners").glob("*.yaml"))}


def owner_directory(name: str) -> str:
    """The directory the engagements of target owner `name` live in. Any other `name` is taken for such a directory and
    returned as it is."""
    return load_owner(name).directory if name in get_args(Owner) else name


def read_doc(d: str | Path) -> dict:
    """engagement.yaml as parsed, not validated."""
    p = Path(d) / ENGAGEMENT_FILE
    if not p.exists():
        raise EngagementError(f"no {ENGAGEMENT_FILE} in {Path(d).resolve()}")
    try:
        doc = yamlio.load(p.read_text()) or {}
    except yaml.YAMLError as e:
        raise EngagementError(f"{p}: YAML does not parse: {str(e).splitlines()[0]}") from None
    if not isinstance(doc, dict):
        raise EngagementError(f"{p}: not a mapping")
    return doc


def with_pair(eng: Engagement, doc: dict, pair: Pair | None) -> Engagement:
    """`eng`, the model of `doc`, with the `pair` its ledger records; None, for a ledger not initialised, keeps the
    file's. A document without `mode` gets its owner's default_mode."""
    if pair is not None:
        eng = eng.model_copy(update=pair._asdict())
    return eng if doc.get("mode") else eng.model_copy(update={"mode": load_owner(eng.owner).default_mode})


def engagement_from(doc: dict, where: str = ENGAGEMENT_FILE, pair: Pair | None = None) -> Engagement:
    """A parsed engagement.yaml as a model, `with_pair`. `where` names the file in a refusal."""
    try:
        eng = Engagement.model_validate(doc)
    except ValidationError as e:
        raise EngagementError(f"{where}: {fmt_errors(e)}") from None
    return with_pair(eng, doc, pair)


def recorded_pair(d: str | Path) -> Pair | None:
    """The pair the ledger in `d` records; None while it is not initialised."""
    try:
        return recorded(Path(d) / DB_NAME)
    except LEDGER_FAILURES as e:
        raise EngagementError(f"{Path(d) / DB_NAME}: {e}") from None


def load_engagement(d: str | Path) -> Engagement:
    return engagement_from(read_doc(d), str(Path(d) / ENGAGEMENT_FILE), recorded_pair(d))


def engagement_in(store: EventStore) -> Engagement:
    """`load_engagement` for a caller that holds the ledger open."""
    return engagement_from(read_doc(store.dir), str(store.dir / ENGAGEMENT_FILE), store.pair)


def validate_engagement(d: str | Path, cfg: dict) -> tuple[Engagement, WorkProfile, OwnerProfile, list[str]]:
    """The engagement at `d` under harness config `cfg`, its two profiles and what keeps it from running
    (`settings.Effective.unrunnable`). EngagementError when engagement.yaml does not validate."""
    from .settings import get_effective
    eff = get_effective(d, cfg)
    return eff.eng, eff.work, eff.owner, eff.unrunnable()


def engagement_problems(d: str | Path, eng: Engagement, work: WorkProfile, owner: OwnerProfile,
                        secrets: Collection[str] = ()) -> list[str]:
    """What keeps a valid engagement.yaml from running: the cross-checks with its profiles, and secret files that are
    missing and not among `secrets`, those about to be written with it."""
    d = Path(d)
    root = d.resolve()
    out = check_against_profiles(eng, work, owner)
    for c in eng.roe.provided_credentials:
        p = (d / c.secret_file).resolve()
        if c.secret_file not in secrets and (not p.is_relative_to(root) or not p.is_file()):
            out.append(f"provided credential {c.label}: secret_file {c.secret_file} is not a file in the engagement directory")
    return out


def scope_entry_for(host: str, note: str) -> ScopeEntry:
    """The scope entry for one destination: an address, a dotted hostname, a CIDR or a `*.suffix`. ValueError for
    anything else, a name without a dot included."""
    h = hostname(host)
    kind = infer_scope_kind(h)
    if kind not in ("host", "cidr", "domain"):
        raise ValueError(f"{host}: not an IP, CIDR, *.suffix or dotted hostname")
    return ScopeEntry(kind=kind, value=h, note=note or None)


@contextlib.contextmanager
def engagement_lock(d: str | Path) -> Iterator[None]:
    """The exclusive lock of a read-modify-write of engagement.yaml, or `TimeoutError` after ENGAGEMENT_LOCK_WAIT_S.
    Not re-entrant."""
    # on a sibling file, since a write replaces engagement.yaml itself
    with flock_within(Path(d) / ENGAGEMENT_LOCK, fcntl.LOCK_EX, ENGAGEMENT_LOCK_WAIT_S):
        yield


@dataclass
class EngagementEdit:
    """One locked edit of engagement.yaml, for the body of `edit_engagement` to fill in."""
    doc: dict                               # the parsed file, to change
    pair: Pair | None = None                # what the ledger records
    secrets: dict[str, str] = field(default_factory=dict)       # the text of each secret file to write (`provide`)
    # ledger events recorded with the scope changes, before them: a rule and the entry it implies stand or fall together
    events: list[dict] = field(default_factory=list)
    # setting -> the sentences of the brief the body read it from, each with what of a list it brought, recorded with the change
    sentences: dict[str, dict[str, list[Any]]] = field(default_factory=dict)
    deltas: list[str] = field(default_factory=list)             # the ledger's answers, once the edit is written

    @property
    def work(self) -> str:
        return self.pair.work if self.pair else str(self.doc.get("work"))


def entry_id(e: Mapping[str, Any]) -> str:
    """The ledger's id of a document's scope entry `e`, whichever way the file writes its value."""
    return scope_id(str(e.get("kind")), entry_value(str(e.get("value")), e.get("kind")))


def _doc_scope(doc: dict) -> dict[str, tuple[str, dict]]:
    """{id: (section, entry)} of the document's scope, each value as admitted; scope.out wins an entry listed in
    both."""
    scope = doc.get("scope") or {}
    out: dict[str, tuple[str, dict]] = {}
    for section in ("in", "out"):
        for e in scope.get(section) or []:
            out[entry_id(e)] = (section, {**e, "value": entry_value(str(e.get("value")), e.get("kind"))})
    return out


def _ledger_scope(st: dict) -> dict[str, tuple[str, dict]]:
    return {r["id"]: (r["section"], {k: r[k] for k in ("kind", "value", "name", "commit", "note", "code", "first") if k in r})
            for r in st.get("scope") or []}


def _placed(scope: dict[str, tuple[str, dict]]) -> dict[str, tuple[str, str | None, str | None, bool]]:
    """{id: (section, commit, code, first)} of scope entries: one that changes any of these is recorded as removed and
    added again, and a change of its name or note alone is not recorded."""
    return {sid: (section, e.get("commit") or None, e.get("code") or None, bool(e.get("first")))
            for sid, (section, e) in scope.items()}


def scope_drifted(eng: Engagement, st: dict) -> bool:
    """Whether `eng`'s scope differs from the one in the ledger's snapshot `st` in anything `_placed` compares: a hand
    edit that `sync_ledger` has yet to record."""
    doc = eng.model_dump(by_alias=True, mode="json", include={"scope"})
    return _placed(_doc_scope(doc)) != _placed(_ledger_scope(st))


def _scope_events(st: dict, before: dict[str, tuple[str, dict]], after: dict[str, tuple[str, dict]], source: str,
                  vhost_of: str | None = None, parent: str | None = None) -> list[dict]:
    """The scope.remove events, then the scope.add ones, that turn `before` into `after`. `vhost_of` goes on the added
    scope.in entries, `parent` on the added `cidr` ones."""
    was, now = _placed(before), _placed(after)
    held = {(r["section"], r["id"]): r for r in st.get("scope") or ()}
    out: list[dict] = []
    for sid, (section, e) in before.items():
        if now.get(sid) != was[sid]:
            out.append({"kind": "scope.remove", "section": section, "entry_kind": e["kind"], "value": str(e["value"]),
                        "source": source})
    for sid, (section, e) in after.items():
        if was.get(sid) != now[sid]:
            ev: dict[str, Any] = {"kind": "scope.add", "section": section, "entry_kind": e["kind"],
                                  "value": str(e["value"]), "source": source}
            ev |= {k: e[k] for k in ("name", "commit", "note", "code", "first") if e.get(k)}
            if vhost_of and section == "in":
                ev["vhost_of"] = vhost_of
            if parent and e["kind"] == "cidr":
                ev["parent"] = parent
            # an entry recorded again in its section keeps where it came from; its scope.remove says who changed it
            if sid in was and was[sid][0] == section:
                row = held.get((section, sid), {})
                ev |= {k: row[k] for k in ("source", "vhost_of", "parent")
                       if k in row and (k != "parent" or (section, scope_id("asn", row[k])) in held)}
            out.append(ev)
    return out


@contextlib.contextmanager
def edit_engagement(d: str | Path, store: EventStore | None = None, *, cfg: dict, source: ScopeSource,
                    actor: str = "coordinator", vhost_of: str | None = None, parent: str | None = None,
                    via: str | None = None, strict: bool = False) -> Iterator[EngagementEdit]:
    """The read-modify-write of engagement.yaml under `engagement_lock`: the body changes `doc` in place or replaces it.
    A body that raises, an invalid document or a refused event changes neither the file nor the ledger."""
    # The body does no slow work: it holds the lock. `via`: the source of the settings it changed, else `source`.
    # `parent`: the `asn` entry the added `cidr` entries come from. `strict`: a changed document that could not run, or
    # with an override that cannot apply, is refused too
    from .settings import effective_of, setting_events
    d = Path(d)
    with engagement_lock(d):
        before = yamlio.load((d / ENGAGEMENT_FILE).read_text()) or {}
        ed = EngagementEdit(copy.deepcopy(before), recorded_pair(d))
        yield ed
        changed = ed.doc != before
        if changed:
            try:
                Engagement.model_validate(ed.doc)
            except ValidationError as e:
                raise EngagementError(f"{ENGAGEMENT_FILE}: {fmt_errors(e)}") from None
            if strict:
                eff = effective_of(d, ed.doc, cfg, ed.pair, ed.secrets)
                if found := [*eff.problems, *eff.ignored]:
                    raise EngagementError("; ".join(found)[:400])
        if store is not None:
            # one transaction, in this order: the body's events, the hand edits found in the file, the body's changes
            found = _doc_scope(before)
            evs = (ed.events + _scope_events(store.state, _ledger_scope(store.state), found, "engagement.yaml")
                   + setting_events(before, ed.doc, store.state, recorded_settings(store), cfg=cfg, pair=ed.pair,
                                    source=via or source, sentences=ed.sentences)
                   + _scope_events(store.state, found, _doc_scope(ed.doc), source, vhost_of, parent))
            if evs:
                ed.deltas = store.apply_many(evs, actor=actor).deltas
        _write_secrets(d, ed.secrets)
        if changed:
            write_engagement(d, ed.doc)


def sync_ledger(d: str | Path, store: EventStore, *, cfg: dict, actor: str = "coordinator") -> list[str]:
    """Record what the ledger lacks of engagement.yaml's scope and of the settings in force, after a hand edit or a
    changed default. Returns the ledger deltas."""
    with edit_engagement(d, store, source="engagement.yaml", actor=actor, cfg=cfg) as ed:
        pass
    return ed.deltas


def add_scope_entry(doc: dict, entry: ScopeEntry, section: Literal["in", "out"], *, work: str,
                    on_conflict: Literal["skip", "move"] = "skip", repin: bool = False) -> str:
    [outcome] = add_scope_entries(doc, [entry], section, work=work, on_conflict=on_conflict, repin=repin)
    return outcome


def add_scope_entries(doc: dict, entries: Iterable[ScopeEntry], section: Literal["in", "out"], *, work: str,
                      on_conflict: Literal["skip", "move"] = "skip", repin: bool = False,
                      admitted: Collection[str] = ()) -> list[str]:
    """Join `entries` to `doc`'s scope.<section> and return the outcome of each, as `join` names it. After an
    EngagementError the caller drops `doc`: it may hold some of them."""
    # `on_conflict`: "move" takes an entry denied out of scope.in. `repin`: a listed repo takes the new entry's commit,
    # or none. `admitted`: the ids of listed entries that take no `first` mark
    index: dict[str, tuple[str, dict]] = {entry_id(e): (where, e) for where in ("in", "out")
                                          for e in (doc.get("scope") or {}).get(where) or []}
    login_only = _login_only(doc)

    def join(entry: ScopeEntry) -> str:
        if section == "in" and entry.kind not in load_work(work).scope_kinds:
            raise EngagementError(f"{entry.kind} entries are not allowed in {work}'s scope.in")
        if section == "out" and entry.first:
            raise EngagementError("`first` marks an entry of scope.in, and scope.out takes none")
        sid = scope_id(entry.kind, entry.value)
        where, listed = index.get(sid, ("", {}))
        added = entry.model_dump(exclude_defaults=True)
        if where == section:
            marks = entry.first and not listed.get("first")
            if marks and sid in admitted:
                return "admitted"
            if marks:
                listed["first"] = True
            if repin and entry.kind == "repo" and (listed.get("commit") or None) != entry.commit:
                listed.pop("commit", None)
                listed |= {"commit": entry.commit} if entry.commit else {}
                return "repinned"
            return "marked" if marks else "present"
        if where == "out":
            return "excluded"           # an exclusion stays until the operator removes it
        if section == "in" and is_login_only(entry.host or entry.value, login_only):
            return "login-only"
        if where == "in" and on_conflict != "move":
            return "listed in scope.in"
        scope = doc["scope"] = doc.get("scope") or {}
        if where == "in":
            scope["in"] = [e for e in scope.get("in") or [] if entry_id(e) != sid]
        if not scope.get(section):
            scope[section] = []
        scope[section].append(added)
        index[sid] = (section, added)
        return "moved" if where == "in" else "added"

    return [join(e) for e in entries]


def _login_only(doc: dict) -> list[str]:
    return [str(v) for v in (doc.get("scope") or {}).get("login_only") or []]


def asn_note(asn: str, holder: str) -> str:
    """The note of a `cidr` entry recorded from the expansion of `asn`, for reading only: what links the two is the
    ledger's record (`expanded`)."""
    return f"{asn}: {holder}" if holder else asn


def asn_section(doc: dict, asn: str) -> Literal["in", "out"] | None:
    """The section of `doc`'s scope that lists `asn` entry `asn`: scope.out when both do, None when neither does."""
    listed = _doc_scope(doc).get(scope_id("asn", asn))
    return None if listed is None else "out" if listed[0] == "out" else "in"


def expanded(scope: Scope, st: dict, asn: str, section: Literal["in", "out"]) -> dict[str, str]:
    """{network: its registered holder, "" when none was read} of the `cidr` entries of `scope`'s `section` that the
    expansion of `asn` recorded there. The ledger's `st` links them, never the note in engagement.yaml."""
    linked = {r["id"]: r.get("note") or "" for r in st.get("scope") or []
              if r["kind"] == "cidr" and r["section"] == section and r["source"] == "asn" and r.get("parent") == asn}
    lead = f"{asn}: "
    return {str(network(e.value)): note.removeprefix(lead) if note.startswith(lead) else ""
            for e in (scope.in_ if section == "in" else scope.out)
            if e.kind == "cidr" and (note := linked.get(scope_id("cidr", e.value))) is not None}


CLASHES_NAMED = 8                     # how many entries of the other section a refused expansion names


def record_expansion(d: str | Path, store: EventStore, asn: str, section: Literal["in", "out"],
                     prefixes: Mapping[str, str], *, cfg: dict, actor: str) -> dict[str, str]:
    """Join the confirmed `prefixes` of `asn`, {network: its registered holder}, to scope.<section> as `cidr` entries,
    all or none. Returns {network: outcome}."""
    # `section` is where the caller read the entry before it asked the registries. Moved since, the entry refuses the
    # expansion, so that an exclusion never turns into an inclusion
    other: Literal["in", "out"] = "in" if section == "out" else "out"
    with edit_engagement(d, store, cfg=cfg, source="asn", actor=actor, parent=asn) as ed:
        if (now := asn_section(ed.doc, asn)) != section:
            raise EngagementError(
                f"{asn} was an asn entry of scope.{section} when its prefixes were read and is "
                + (f"one of scope.{now}" if now else "no entry of the declared scope")
                + " now: nothing was recorded; run the command again")
        across = {str(network(str(e.get("value")))): str(e.get("value"))
                  for e in (ed.doc.get("scope") or {}).get(other) or [] if e.get("kind") == "cidr"}
        if clash := [f"cidr:{across[net]}" for net in prefixes if net in across]:
            more = len(clash) - CLASHES_NAMED
            raise EngagementError(
                f"{asn} is in scope.{section} and scope.{other} already holds {', '.join(clash[:CLASHES_NAMED])}"
                + (f" and {more} more" if more > 0 else "") + ": nothing was recorded; remove the entry there "
                f"(/scope remove {other} cidr:<prefix>) or name the other prefixes with --prefix")
        return dict(zip(prefixes, add_scope_entries(
            ed.doc, [ScopeEntry(kind="cidr", value=net, note=asn_note(asn, holder)) for net, holder in prefixes.items()],
            section, work=ed.work), strict=True))


def record_scope_rule(d: str | Path, store: EventStore, host: str, action: Literal["allow", "deny"], *, cfg: dict,
                      note: str = "", source: ScopeSource, actor: str, write_entry: bool = True
                      ) -> tuple[list[str], str]:
    """Record a standing scope rule and the engagement.yaml entry it implies, an allow in scope.in and a deny in
    scope.out, in one transaction. Returns the ledger deltas and what became of the entry, in words."""
    # `write_entry` False: the host of a gate is no plausible destination, so the rule alone is recorded
    rule = {"kind": "scope.rule", "host": host, "action": action, "note": note}
    if not write_entry:
        return [store.apply(rule, actor=actor)], "not a plausible destination, no entry"
    if not (Path(d) / ENGAGEMENT_FILE).exists():
        return [store.apply(rule, actor=actor)], f"no {ENGAGEMENT_FILE}"
    with edit_engagement(d, store, cfg=cfg, source=source, actor=actor) as ed:
        if action == "allow" and is_login_only(host, _login_only(ed.doc)):
            outcome = (f"no rule recorded: {hostname(host)} is a login-only host (scope.login_only), reached to log "
                       "in and never tested; remove it from scope.login_only to make it a target")
        else:
            ed.events.append(rule)
            try:
                entry = scope_entry_for(host, note)
            except ValueError:
                outcome = "not a scope entry (an IP, CIDR, *.suffix or dotted hostname)"
            else:
                try:
                    outcome = add_scope_entry(ed.doc, entry, "in" if action == "allow" else "out", work=ed.work,
                                              on_conflict="move")
                except EngagementError as e:
                    outcome = str(e)
    return ed.deltas, outcome


def engagement_text(doc: dict) -> str:
    """The text engagement.yaml holds for `doc`: the header comment, then the document."""
    from .settings import settings_comment
    return _YAML_HEAD + settings_comment() + yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)


def write_engagement(d: str | Path, doc: dict) -> None:
    """Validate `doc`, then replace engagement.yaml with it atomically. It takes no lock and records nothing."""
    try:
        Engagement.model_validate(doc)
    except ValidationError as e:
        raise EngagementError(f"{ENGAGEMENT_FILE}: {fmt_errors(e)}") from None
    p = Path(d) / ENGAGEMENT_FILE
    write_atomic(p, engagement_text(doc))


def provide(doc: dict, creds: list[ProvidedSecret]) -> dict[str, str]:
    """Add the roe.provided_credentials entry of each of `creds` to `doc`, or update the one of its label and type, and
    validate `doc`. Returns {secret file: its text}, which the caller writes."""
    roe = doc.get("roe") or {}
    doc["roe"] = roe
    new = {(c.label, c.type) for c in creds}
    was = {(e.get("name") or e.get("username"), e.get("type", "password")): e for e in roe.get("provided_credentials") or []}
    entries = [e for key, e in was.items() if key not in new]
    files = {}
    for c in creds:
        rel = f"creds/{provided_cred_name(c.label, c.type)}"
        files[rel] = c.secret
        e: dict[str, Any] = {**(was.get((c.label, c.type)) or {"username" if c.type == "password" else "name": c.label}),
                             "type": c.type, "secret_file": rel}
        said = {"use": c.use, "targets": None if c.targets is None else list(c.targets), "role": c.role, "sharing": c.sharing}
        e |= {k: v for k, v in said.items() if v is not None}
        entries.append({k: v for k, v in e.items() if v not in ("", [])})
    roe["provided_credentials"] = entries
    Engagement.model_validate(doc)
    return files


def _write_secrets(d: Path, secrets: Mapping[str, str]) -> None:
    for rel, secret in secrets.items():
        private_dir((d / rel).parent)
        write_private(d / rel, secret)


def save_provided_creds(d: str | Path, doc: dict, creds: list[ProvidedSecret]) -> None:
    """`provide` with its secret files written at once, for a caller that saves `doc` itself."""
    _write_secrets(Path(d), provide(doc, creds))


_CTF_NOTE = """
<!-- ctf mode is for sanctioned, disposable targets; for your own infrastructure create the engagement with
     `magi new <slug> --work pentest --owner own` (supervised) -->"""

_BRIEF = """# {slug} — brief

Work: {work}. Target owner: {owner}. Mode: {mode}. Deliverables: {deliverables}.{note}
<!-- read at the next run start after each change: credentials, tokens and keys, in/out-of-scope destinations and
     rules of engagement stated here are copied into engagement.yaml (secrets into creds/), and what else a session has to
     know becomes a standing order or a sentence of roe.about, roe.rating or roe.delivery. The rest is read by the planner
     alone; this file stays as written -->

## Context
<!-- who/what/why, in a few lines; authorization reference if applicable -->

## Goals
<!-- what done looks like: the flags, the access or the impact a record will show, or every target tested -->

## Rules of engagement (prose)
<!-- anything that is not expressible in engagement.yaml's roe block, one sentence for each thing: how to behave, what
     helps on a host, how findings are rated and what is known already, what the report has to be -->

## Endpoints
<!-- endpoints to test that no page links, one a line and nothing else on it: `METHOD /path` or `METHOD URL`, a parameter in
     braces, then its JSON or form body; or a URL alone. Only this section is read for them and every such line is requested:
     what must not be tested goes under the rules of engagement. An API description or a request collection goes under
     endpoints/<host>/ of this directory -->

## Notes
"""



def heads(line: str) -> bool:
    """Whether `line` is the one `scaffold` heads a brief with: the engagement's work, owner and mode."""
    return line.startswith("Work: ") and "Target owner: " in line


def says(brief: str) -> bool:
    """Whether `brief` holds a line `scaffold` did not write."""
    given = {*_BRIEF.splitlines(), *_CTF_NOTE.splitlines()}
    return any(ln.strip() and ln not in given and not (ln.startswith("# ") and ln.endswith(" — brief"))
               and not heads(ln) for ln in brief.splitlines())


_YAML_HEAD = """# magi engagement — machine-readable scope and rules. Prose goes in brief.md.
# work, owner: the kind of work and the target owner, recorded as the engagement is created: the ledger's are in force,
#          and changing them here changes nothing (another pair is a new engagement)
# scope entry kinds: host (IP/hostname), cidr, domain (example.com or *.example.com: a web domain with its subdomains),
#                    ad_domain (corp.example.com: an Active Directory domain by its DNS name; every name under it is in
#                    scope and none is a target by it: list the machines to work too, its domain controllers first; a
#                    domain is recognised from its machines without an entry), url (https://host/prefix),
#                    repo (commit: a sha or tag pins it; unset: the default branch's head; /workspace/<path>: a tree
#                    already in the pod, audited in place), local_instance (loopback or an address on 10.77.0.0/16),
#                    asn (AS64496: an autonomous system; it covers nothing until `magi scope expand` records its
#                    prefixes as cidr entries);
#                    after (scope.in only): the scope.in values whose coverage must close before this entry is touched;
#                    neither set on an ad_domain or an asn entry nor naming one, which are no targets;
#                    first (scope.in only, true): the client named it first, so its hosts stand at the top of the list of
#                    hosts; not set on an ad_domain or an asn entry
#          `magi scope import FILE` writes one host entry for each host of a list, with `--first` each marked first
# roe.provided_credentials: secrets the client supplies — passwords, bearer/session tokens, API keys, hashes, tickets,
#          SSH keys, client certificates: {username and/or name, type (password | token | api-key | hash | ticket |
#          ssh-key | certificate; default password), secret_file (a file in this directory holding the secret), use
#          (how to present it: header, cookie, host — never the secret), role (what the account is to the application:
#          buyer, admin), targets (scope.in values it is used on, nowhere else; default all),
#          sharing (a password or hash: shared — several logins at once are safe, each row logs in for itself, the
#          default on a lab and on your own | single-session, the default on any other owner — a second login breaks the first: one
#          row logs in at a time and every row uses the session it records | exclusive — one row at a time, with every
#          session of it), login_check (false: roe.login_check never logs this account in nor takes it out of use;
#          default true)};
#          at each run start, and at the next pass for an entry added while a run goes, the coordinator copies the secret
#          into the pod at evidence/provided/<name>.<type> and records that reference in the ledger, approved, with its
#          sharing (its targets hold from the next call, any other change from the next run start).
#          Secrets never go in this file; brief intake copies any secret written in brief.md into creds/ and fills
#          scope and roe from what the brief states.
# Settings: this file goes over the target owner's and the kind of work's files, and those over harness.yaml.
#          `magi set KEY VALUE` changes one, `magi config show --eng <owner>/<slug>` prints each value in force with its
#          origin, and docs/engagement-files.md explains them
"""


def scaffold(d: str | Path, slug: str, work: str, owner: str, mode: str | None = None, *,
             cfg: dict, scope: list[dict] | None = None, depth: Depth | None = None) -> Path:
    """Create the engagement directory and its ledger, whose first record is the pair `work` and `owner`.
    engagement.yaml holds what is given and no default; the ledger also records the settings in force."""
    kind, target = load_work(work), load_owner(owner)
    if mode is not None and mode not in (allowed := target.modes_allowed):
        raise EngagementError(f"mode {mode} is not allowed on the target owner {owner} (allowed: {', '.join(allowed)})")
    d = Path(d)
    doc: dict[str, Any] = {"version": 1, "slug": slug, "work": work, "owner": owner}
    if mode is not None:
        doc["mode"] = mode
    if scope:
        doc["scope"] = {"in": list(scope)}
    if depth is not None:
        doc["roe"] = {"depth": depth}
    eng = engagement_from(doc)                   # refuses a bad slug or scope before anything is created
    if why := admission_problem(eng, kind, target) or depth_problem(eng, kind, target):
        raise EngagementError(why)
    if d.exists() and any(d.iterdir()):
        raise EngagementError(f"{d} exists and is not empty")
    private_dir(d)
    write_engagement(d, doc)
    note = _CTF_NOTE if eng.mode == "ctf" else ""
    write_private(d / BRIEF_FILE, _BRIEF.format(slug=slug, work=work, owner=owner, mode=eng.mode,
                                                deliverables=set_shape(kind), note=note))
    for sub in ("findings", TRANSCRIPTS_DIR):
        private_dir(d / sub)
    with EventStore(d, create=True) as s:
        s.apply({"kind": "engagement.init", "slug": slug, "work": work, "owner": owner, "mode": eng.mode})
        sync_ledger(d, s, actor="operator", cfg=cfg)
    restrict_tree(d)            # the ledger files; SQLite creates its -wal/-shm with the database file's mode
    return d


_KIND_ALIASES = {"ip": "host", "hostname": "host", "net": "cidr", "subnet": "cidr", "range": "cidr", "dom": "domain",
                 "wildcard": "domain", "web": "url", "git": "repo", "local": "local_instance", "instance": "local_instance"}
_KINDS = get_args(ScopeKind)


def infer_scope_kind(value: str) -> str:
    """The kind of a scope value given without one. A dotted name is a `host`, that name alone; only a `*.` makes it a
    `domain`, and an `ad_domain` is never inferred."""
    v = value.strip()
    if "://" in v:
        return "local_instance" if is_local_instance_host(host_of(v) or "") else "url"
    if ASN.fullmatch(v):
        return "asn"
    if REPO_URL.match(v) or REPO_PATH.match(v) or is_pod_repo(v):
        return "repo"
    if is_network(v):
        return "cidr" if "/" in v else "host"
    return "domain" if v.startswith("*.") else "host"


def host_name_hint(kind: str, value: str) -> str:
    """What to tell an operator who added this entry: how a hostname's subdomains would be covered too, or what is
    worked for an entry that is no target. "" for any other."""
    if kind in WORKED_FOR:
        return f"{value} is no target itself: what is worked for it is {WORKED_FOR[kind]}"
    if kind != "host" or address_key(value.strip()) is not None:
        return ""
    return f"{value} is that host only: `domain {value}` also covers its subdomains"


def scope_added(entries: list[dict], section: str = "in") -> str:
    """The line that tells an operator which entries were added, with the `host_name_hint` of each."""
    if not entries:
        return ""
    hints = [h for e in entries if (h := host_name_hint(str(e["kind"]), str(e["value"])))]
    return "; ".join([f"scope.{section}: " + ", ".join(f"{e['kind']} {e['value']}" + (" (first)" if e.get("first") else "")
                                                for e in entries), *hints])


def split_pin(value: str) -> tuple[str, str | None]:
    """A repo value and the commit its trailing `@<sha or tag>` pins, None without one. The user part of
    `git@host:org/proj` or `https://user@host/org/proj` is no pin."""
    head, at, tail = value.rpartition("@")
    if at and "/" in head and tail and not any(c in tail for c in ":/"):
        return head, tail
    return value, None


def parse_scope_line(line: str) -> dict:
    """The entry of `<kind> <value>`, `<kind>:<value>` or a bare value, whose kind is inferred. A kind is read in any
    case and by its aliases. The word `first` before any of them marks the entry (`ScopeEntry.first`)."""
    word, *rest = line.split(None, 1) or [""]
    if word.lower() == "first" and rest:
        ent = parse_scope_line(rest[0])
        if ent["kind"] in WORKED_FOR:
            raise ValueError(f"`first` does not apply to an {ent['kind']} entry, which is no target: set it on "
                             f"{WORKED_FOR[ent['kind']]}")
        return ent | {"first": True}
    ln = line.strip()
    if not ln:
        raise ValueError("empty scope line")
    parts = re.split(r"[:\s]+", ln, maxsplit=1)
    kind, value = (parts[0].strip().lower(), parts[1].strip()) if len(parts) == 2 else ("", "")
    kind = _KIND_ALIASES.get(kind, kind)
    if kind not in _KINDS or not value:
        kind, value = infer_scope_kind(ln), ln                      # not a kind prefix: treat the whole line as a value
    if kind == "url" and "://" not in value and " " not in value:
        value = "https://" + value
    ent = {"kind": kind, "value": value}
    if kind == "repo":
        ent["value"], commit = split_pin(value)
        if commit:
            ent["commit"] = commit
    return ent
