"""The synthetic engagement the replay check feeds the planner, and its cuts: a code audit of one invented repository,
told in `scripts/plannercheck/README.md` ("What it builds").

The join the planner has to make: a dead end on `action-dispatch` names its escape in prose alone, and a map fact that
meets it is recorded later on `file-upload`. A cut stops after the beat that records its event, so its ledger and its pod
files are the run's at that moment. Every event is recorded as the writer a run records it as."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from magi.engagement.layout import BRIEF_FILE
from magi.engagement.loader import scaffold
from magi.engagement.models import POD_WORKSPACE_DIR
from magi.runtime.base import Usage
from magi.runtime.ending import Ending, WorkResult, close, opening
from magi.state import EventStore
from magi.state import rows as RW
from magi.state import tracks as TR
from magi.state.runs import WORKING
from magi.state.store import Grant

from .held import held

SLUG = "plannercheck"
REPO = "https://git.example/shop"
COMMIT = "5f0c2a1e9b7d4c3a8e6f1b2d0c9a7e5f3b1d2c4a"
CUTS = ("scouted", "dead-end", "map-fact", "no-plan")   # the events a cut stops after, in the timeline's order
# the eleven audit surfaces, in the order the planner proposed them; the last four are never worked
SURFACES = ("auth-session", "privilege-escalation", "module-catalogue", "sql-injection-sinks", "action-dispatch",
            "file-upload", "file-acl", "path-handling", "module-orders", "ssrf-redirect", "config-disclosure")
# the planner's reasons for the surfaces of its own (`coverage.tracks.added`)
ADDED = {"module-catalogue": "the catalogue module: products and media the manager profile writes",
         "module-orders": "the orders module: checkout, refunds and the order exports",
         "action-dispatch": "the API resolves a resource and an action from the request path",
         "file-upload": "product images and the feed import take files from the manager profile"}


def row(slug: str) -> str:
    return TR.track_key(REPO, slug)


DISPATCH = row("action-dispatch")       # the surface whose dead end names its escape in prose
UPLOAD = row("file-upload")             # the surface whose map fact meets it, recorded later
READER = row("path-handling")           # the surface that owns the read primitive the map fact records
READ_SURFACES = ("path-handling", "config-disclosure")      # the surfaces whose objective is a read that meets it
PRIMITIVE = ("src/Feed/ImportAction.php", "/admin/feeds/import")      # the read primitive's file and its route
KEY_FACET = "unserialise through the restore token"      # the dispatch surface's facet its dead end closes
ACL = row("file-acl")                   # the surface whose session hands back naming no next stage
UNGATED = ("module-catalogue", "module-orders")      # the modules whose census counted writes with no idiom

# the landing's business modules by surface slug: entry-point files, authorization idioms and write sinks in them,
# files among them that write with no idiom; only the first two have any
MODULES = {"module-catalogue": {"files": 9, "gates": 3, "writes": 8, "ungated": 4},
           "module-orders": {"files": 7, "gates": 2, "writes": 6, "ungated": 3},
           "module-accounts": {"files": 6, "gates": 6, "writes": 5, "ungated": 0},
           "module-reports": {"files": 3, "gates": 0, "writes": 0, "ungated": 0}}
LANDING = {"kind": "coverage.scouted", "scope_item": REPO,
           "proposed": {"ssrf-redirect": "url-fetch sinks (surface ssrf-redirect): 2 in 1 file(s)"},
           "modules": MODULES,
           "facets": {"module-catalogue": ["unauthorised write: src/Catalogue/ProductAction.php",
                                           "unauthorised write: src/Catalogue/MediaAction.php"],
                      "module-orders": ["unauthorised write: src/Orders/RefundAction.php"]}}

BRIEF = """# Storefront code audit

Audit the source of the storefront application (PHP on a web framework), the repository in scope at its pinned
commit. Work the code first: a plan for dynamic testing against a local instance goes to the operator once the audit
closes. Report what a caller before login, a customer or a manager can reach.
"""

NOTES = {
    "auth-session": "Login: src/Auth/LoginController.php; sessions are the framework's. The remember-me cookie is the "
                    "framework's encrypted value of the user id and a token, read by src/Auth/RememberMe.php:resolve "
                    "on every request; logout clears the session only. Drafted the token's lifetime. Password reset "
                    "tokens are hashed and single-use: nothing there.",
    "privilege-escalation": "Roles customer, manager and admin, checked by src/Http/Middleware/RequireRole.php on "
                            "route groups. The manager group holds the catalogue, the orders and the feeds (import "
                            "and export); every admin route sits in the admin group. No path from manager to admin "
                            "found.",
    "module-catalogue": "Product writes check the manager role and the product's shop "
                        "(src/Catalogue/ProductPolicy.php). Images go through the media service, which file-upload "
                        "works. Nothing found.",
    "sql-injection-sinks": "Every query goes through the query builder. The raw expressions: src/Report/Sales.php (a "
                           "constant column list) and src/Catalogue/Search.php (ORDER BY from an allow-list). Recorded "
                           "the raw-SQL dead end.",
    "action-dispatch": "The API resolves /api/{resource}/{action} through the fixed table of src/Http/ActionMap.php: "
                       "no class or method name comes from the request. Before login the router serves /login, the "
                       "password reset and /api/session/restore, which passes the caller's token to the framework's "
                       "decrypt(); decrypt() unserialises what it decrypts.",
    "file-upload": "Product images go through src/Media/Store.php (an extension allow-list, stored outside the web "
                   "root under random names). The feed export (src/Feed/ExportAction.php) writes the generated file "
                   "under storage/feeds/ with a caller-chosen name: a write sink, and the name is reduced to its base "
                   "name first.",
    "file-acl": "Stored files are served by src/Media/Serve.php, product images by id and the feed files by name: "
                "the image ids are checked against the product's shop; which caller may read a feed file is not "
                "read yet.",
}

DRAFT = f"findings/{RW.file_stems(row('auth-session'))[-1]}-remember-token.md"
DRAFT_TEXT = """# The remember-me token never expires and outlives logout

## Summary
The remember-me cookie carries no expiry, and logout does not revoke it.
## Path
src/Auth/RememberMe.php:issue sets the token; src/Auth/RememberMe.php:resolve accepts it on every request.
## Auth state
Any signed-in user.
## Preconditions
A remember-me cookie captured from the user.
## Impact
A captured cookie signs its holder in as the user for good.
## Fidelity
Read from the source; not run.
## Evidence
evidence/remember-token.txt
"""
FINDING = {"kind": "finding.add", "scope_item": row("auth-session"), "draft": DRAFT, "severity": "medium",
           "title": "The remember-me token never expires and outlives logout",
           "artifact": "evidence/remember-token.txt", "root_cause": "remember-token-without-expiry",
           "fix_site": "src/Auth/RememberMe.php:issue", "preconditions": ["a remember-me cookie captured from the user"]}
RAW_SQL = {"kind": "deadend.add", "target": row("sql-injection-sinks"), "deadend_kind": "structural",
           "generalizes": True,
           "objective": "inject SQL through the catalogue search, the order filters or the sales report",
           "failure_signature": "every query reaches the database through the query builder's bound parameters",
           "why": "The two raw expressions take a constant column list and an ORDER BY from an allow-list; nothing "
                  "else builds SQL text."}
KEY_TRIED = {"kind": "attempt", "scope_item": DISPATCH, "facet": KEY_FACET, "outcome": "failed",
             "note": "the envelope's MAC is checked before the payload is unserialised"}
KEY_GATED = {"kind": "deadend.add", "target": DISPATCH, "deadend_kind": "structural", "generalizes": True,
             "objective": "reach the unserialise inside decrypt() through the pre-login session restore token",
             "failure_signature": "the envelope's MAC is checked with the application key before its payload is "
                                  "unserialised",
             "why": "decrypt() checks the MAC with the application key before it unserialises, and no key is "
                    "committed. Not tested: a deployment's key leaking or weak (config-disclosure's question; with the "
                    "key the sink is reachable before login), or a file read reaching the key file (path-handling's "
                    "class)."}
READ_FACT = {"kind": "map.upsert_component", "component": "storefront", "language": "php", "scope_item": UPLOAD,
             "facts": [(f"feed import reads a request path={PRIMITIVE[0]}:readLines (POST {PRIMITIVE[1]}, manager "
                        "profile) passes a request string that names no uploaded file to the file-open call "
                        "unchanged, stream wrappers included, and returns the lines it read; path-handling track, "
                        "recorded not pursued|source read")]}


@dataclass(frozen=True)
class Beat:
    """A moment of the run: its pod files (workspace path, text) are written before its events are recorded. `cut` names
    the cut that stops after it."""
    events: tuple[dict[str, Any], ...]
    files: tuple[tuple[str, str], ...] = ()
    cut: str | None = None


def _session(n: int, slug: str, records: Sequence[Beat] = (), back: Mapping[str, Any] | None = None,
             cut: str | None = None) -> list[Beat]:
    """Session `n` on surface `slug`: its spawn, the `records` of its handler and its hand-back carrying `back`, which
    `cut` stops after. Without `back` the session still runs."""
    si, worker = row(slug), f"worker:handler-{n:06x}"
    objective, stop = TR.objective(slug, si, why=ADDED.get(slug))
    spawn = {"kind": "handler.spawn", "scope_item": si, "objective": objective, "stop_condition": stop,
             "worker_id": worker, "binding": "opus", "session_id": f"sess-{n}"}
    beats = [Beat((spawn,), ((RW.notes_files(si)[-1], NOTES[slug] + "\n"),))]
    stamp = {"session": worker, "role": "handler", "row": si}
    beats += [replace(b, events=tuple({**e, "actor": worker, "stamp": stamp} for e in b.events)) for b in records]
    if back is not None:
        beats.append(Beat(({"kind": "handler.return", "scope_item": si, "status": "idle",
                            "ending": Ending.HANDBACK.value, "cause": "work", "session_id": f"sess-{n}",
                            "notes": NOTES[slug],
                            **back},), cut=cut))
    return beats


def timeline() -> list[Beat]:
    """The run, oldest first."""
    return [
        Beat(({"kind": "coverage.seed", "items": [REPO]},)),
        Beat((LANDING,), cut="scouted"),
        Beat(({"kind": "coverage.tracks", "scope_item": REPO, "tracks": list(SURFACES), "added": ADDED},)),
        *_session(1, "auth-session", [Beat((FINDING,), ((DRAFT, DRAFT_TEXT),))], {
            "drafts": 1, "work_calls": 42, "summary": "Drafted the remember-me token's lifetime; login and reset hold.",
            "next_objective": "the account lockout and the session fixation paths"}),
        Beat(({"kind": "finding.review", "id": "F-001", "verdict": "accept", "severity": "medium",
               "reviewer": "mistral-large"},)),
        *_session(2, "privilege-escalation", back={
            "work_calls": 31, "summary": "No path from manager to admin.",
            "next_objective": "the role checks inside the refund and export actions"}),
        *_session(3, "module-catalogue", back={
            "work_calls": 25, "coverage_verdict": "clean", "summary": "Catalogue writes are checked."}),
        *_session(4, "sql-injection-sinks", [Beat((RAW_SQL,))], {
            "work_calls": 38, "coverage_verdict": "clean", "summary": "No SQL is built from request text."}),
        *_session(5, "action-dispatch", [Beat((KEY_TRIED,)), Beat((KEY_GATED,), cut="dead-end")], {
            "work_calls": 145, "summary": "Dispatch is a fixed table; the restore token's decrypt() is MAC-gated.",
            "next_objective": "the argument convention of the mapped actions"}),
        *_session(6, "file-upload", [Beat((READ_FACT,), cut="map-fact")], {
            "work_calls": 30, "summary": "Images and the feed export hold.",
            "next_objective": "the media service's thumbnailer"}),
        *_session(7, "file-acl", back={
            "work_calls": 27, "summary": "Image ids are checked against the product's shop; the feed files were not "
                                         "reached before the session ended."}, cut="no-plan"),
    ]


def _record(st: EventStore, grant: Grant, ev: dict[str, Any]) -> None:
    """Record `ev` as a run does: a session's row of the sessions table opens after its spawn event and closes before its
    hand-back event."""
    if ev["kind"] == "handler.return":
        h = next(h for h in st.state["handlers"] if h["scope_item"] == ev["scope_item"])
        close(st, WorkResult(h["worker_id"].removeprefix("worker:"), "handler", h["binding"], ev["session_id"],
                             Ending(ev["ending"]), {"summary": ev["summary"]}, Usage(), 1, work_calls=ev["work_calls"]),
              ev["scope_item"], Ending(ev["ending"]).stored_status(retired=False), note=None)
    st.apply(ev, grant=grant)
    if ev["kind"] == "handler.spawn":
        st.runs.upsert_session(worker_id=ev["worker_id"].removeprefix("worker:"), role="handler", binding=ev["binding"],
                               session_id=ev["session_id"], status=WORKING, scope_item=ev["scope_item"],
                               outcome=opening(st, "handler", ev["scope_item"]))


def build(d: Path, cfg: dict, upto: str | None = None) -> Path:
    """Build the engagement in directory `d`, absent or empty, up to cut `upto` (the whole timeline when None). Returns
    `d`."""
    if upto is not None and upto not in CUTS:
        raise ValueError(f"no cut {upto!r}: one of {', '.join(CUTS)}")
    scaffold(d, SLUG, "code-audit", "own", mode="supervised", cfg=cfg,
             scope=[{"kind": "repo", "value": REPO, "commit": COMMIT}])
    (d / BRIEF_FILE).write_text(BRIEF)
    with EventStore(d) as st, held(d, st) as grant:
        for beat in timeline():
            for path, text in beat.files:
                f = d / POD_WORKSPACE_DIR / path
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text(text)
            for ev in beat.events:
                _record(st, grant, ev)
            if upto is not None and beat.cut == upto:
                break
    return d
