"""The log's readings, held from the source of src/magi (ADR-0034). Whole means any span of the log: `Log.events`,
`metrics.metrics`, `Log.kinds`, `db.events`, or SQL that selects from `events` with no `LIMIT`, no seek on `seq`
and no lone `MIN` or `MAX`. ALLOWED names the modules that may read whole (replay, audit, rebuild); one that
declares a table projection does so only in its reference function (`rows=`). READERS names the functions of
`state/db.py` and `state/log.py` that the test sees as reading whole.
Bounded is a page its reader asks for again from its own position: WALKS names each caller of the walks over
pages (`tail`, `backward`, `events_at`, with arguments) with the bound of its walk. Keyed reads (`last`,
`scoped`, `span`) and one page (`events_after`, `newest`, `recorded_at`) are any module's."""
import ast
import re
from collections.abc import Iterator
from functools import cache

from fixtures.content import SRC
from fixtures.source import base_of, module_of

DB = "magi.state.db"
FOLDS = "state/fold/"
WALKERS = ("tail", "backward", "events_at")
ALLOWED = {
    "state/store.py": "replay: replay, verify, rebuild and the repair of the section versions",
    "state/metrics.py": "audit: `metrics`, the eval's",
    "state/invariants.py": "audit: `recorded`, what the run's invariants and its account read",
    "state/fold/control.py": "rebuild: the references of the settings and of the requests' table",
    "state/fold/findings.py": "rebuild: the reference of the drafts",
    "state/fold/footholds.py": "rebuild: the reference of the footholds",
    "state/fold/gates.py": "rebuild: the reference of the gate history",
    "state/fold/handlers.py": "rebuild: the reference of the sessions",
    "state/fold/inventory.py": "rebuild: the reference of where each host was first recorded",
    "state/fold/leases.py": "rebuild: the reference of the derivation table",
    "state/fold/logged.py": "rebuild: the references of the notes, the console's lines and the planner's wakes",
    "state/fold/map.py": "rebuild: the reference of the CVE facts",
    "state/fold/planner.py": "rebuild: the reference of the operator's messages",
    "state/fold/scanned.py": "rebuild: the reference of what the scans recorded",
    "coordinator/closeout.py": "audit: the close-out, once per round: the report's writers",
    "cli/state_cmd.py": "audit: `magi state events`",
    "cli/common.py": "audit: `magi metrics`",
    "web/tabs/activity.py": "audit: the Events sub-tab's text filter over every event of a kind, its page cut in SQL, "
                            "and the kinds the log holds",
}
READERS = {
    ("state/db.py", "events"): "whole: the reading itself, `Log.events`",
    ("state/db.py", "event_kinds"): "whole: the kinds the log holds, `Log.kinds`",
    ("state/log.py", "Log.events"): "whole: the store's reading of it, `db.events`",
    ("state/db.py", "newest"): "bounded: a page from the log's end, its `LIMIT` joined where it is run",
    ("state/db.py", "last_event"): "keyed: the one row the kind index finds",
    ("state/db.py", "scoped_event"): "keyed: the one row the scope index finds",
}
WALKS = {
    ("coordinator/accounts.py", "_tried"): "the records of the accounts alone, back to the newest that put one of the few it "
                                           "asks about out of use, once per host with such an account a pass",
    ("coordinator/gate_kinds.py", "acted_since"): "the records of a few kinds after the standstill ask's opening, "
                                                  "once per gate pass while it is pending and per pick of its `go on`",
    ("mcp/tools_ledger.py", "LedgerTools._helper_told"): "one scope item, back from the log's end to the return of its "
                                                         "booking, once per wait it answers",
    ("mcp/tools_ledger.py", "LedgerTools.spawn_helper"): "the one booking the call recorded, at its position",
    ("coordinator/helpers.py", "_start"): "the one booking it starts, at its position",
    ("coordinator/helpers.py", "_return"): "after its booking's position, once per booking",
    ("web/foothold_map.py", "_when"): "the records of the steps a page of the Chain view shows, at their positions",
    ("state/wakes.py", "left_by"): "one scope item, back from the log's end to its newest own hand-back or reject",
    ("state/wakes.py", "saved"): "the findings, dead ends, credentials and attempts recorded since the oldest of the saved stages "
                                 "asked about was written or answered, once per planner turn and per queue it asks for",
    ("state/wakes.py", "_named_anew"): "the credentials recorded, once per reading of the saved stages",
    ("state/wakes.py", "_asks"): "one scope item's \"does not apply\" records, from the last ruling on their step to the "
                                 "first after it, once per look at an owed wake one of them is",
    ("state/wakes.py", "quiet"): "the hops recorded after the planner's newest turn, once per look at an owed wake that may "
                                "be quiet",
    ("engagement/briefmarks.py", "_settings"): "the settings recorded, a few per change of the operator's, once per reading of the "
                                               "brief's page",
    ("engagement/briefmarks.py", "_orders"): "the standing orders recorded, a few per run, once per reading of the brief's page",
    ("state/closures.py", "closed"): "the scope rules and their removals: once per page of an artifact read, per pipeline "
                                     "start, per hand-back that names a host, per reading of the recon and per rule removed",
    ("state/closures.py", "owed"): "the scope rules, their removals and the records of the pipelines' runs: once per start of a "
                                   "run by the harness and per pass one of these was recorded before",
    ("state/modes.py", "withdrawn"): "the scope rules and their removals, a ctf rule per lab host reached, where the log "
                                     "holds a removal: once per scope check that names an undeclared host in ctf, "
                                     "per pass with a counted host no rule names and per judging of gates on a host no "
                                     "scope entry names",
    ("state/requests.py", "began"): "one scope item's hand-backs and rejects, back from the log's end to its newest "
                                    "that ended a stage, once per row a request's events name as the pass admits it",
    ("coordinator/loop.py", "Coordinator._pauses"): "the stages' endings recorded after the planner's newest turn, once per look "
                                                    "at a wake within ten seconds of that turn",
    ("coordinator/stages.py", "_stage_brief"): "after its row's newest hand-back, once per stage a resumed session "
                                              "starts: that scope item's records, and the goal and rank records; "
                                              "one scope item's starts, hand-backs and records on a facet, once per "
                                              "stage that names facets",
    ("runtime/worker_run.py", "Runtime._row_brief"): "one scope item's starts, hand-backs and records on a facet, "
                                                     "once per handler session's first prompt",
    ("coordinator/loop.py", "Coordinator.stalls"): "one scope item's starts, hand-backs, records on a facet and stall "
                                                    "records, once the change feed names a hand-back of it",
    ("coordinator/repairs.py", "_sets"): "what was recorded of the supports, a few per tunnel lost, once per look and per repair "
                                         "started while one is down",
    ("coordinator/repairs.py", "_spent"): "the handlers' starts and returns since a support's network was lost, once per look "
                                          "while it is down",
    ("coordinator/reviews.py", "Reviews._joined"): "the positions the drafts' projection keeps of one version",
    ("coordinator/reviews.py", "Reviews._settled"): "the positions the drafts' projection keeps of one version",
    ("state/engagement_rules.py", "_Ledger.__init__"): "the settings and notices recorded, the refusals under a rule and the "
                                                       "logins counted under a limit, once per render of the client's report",
    ("exec/gateway_report.py", "spans_of"): "the runs of the pipelines, once per `magi gateway report` or look at the web history",
    ("coordinator/tracking.py", "dropped"): "one scope item's track records, when a set calls for a track it lacks",
    ("coordinator/tracking.py", "openings"): "one scope item's track records, once per track's first stage",
    ("state/landing.py", "landings"): "the landings, one per repository of the scope",
    ("state/not_tested.py", "_stages"): "one scope item's starts, hand-backs and records on a facet, once per row that "
                                        "holds a step of the deeper look, as the debrief or a report is rendered",
    ("state/not_tested.py", "_starts"): "the starts of the pipelines, once per debrief or report rendered, where the ledger "
                                        "holds a known table",
    ("state/goal_records.py", "changed"): "the goals stated anew after the newest naming of their records or the opening of the "
                                          "ask that shows them, once per opening, per decision and per naming while it is pending",
    ("state/goal_records.py", "worth"): "the picks and the leads after the newest naming of the leads worth a look, once per opening of the ask "
                                        "that shows them and per gate pass while it is pending",
    ("state/picks.py", "looked"): "the leads recorded and the picks of them, once per `lead settle` and per lead named as worth a "
                                  "look, as the naming is judged and as the ask that shows it is opened or read again",
    ("state/recon.py", "_began"): "one container row's runs, back from the log's end to the oldest start of those its "
                                  "steps rest on, once per seed per reading of the recon",
    ("state/recon.py", "_named"): "the scope's entries added and removed since the oldest start the steps of the named "
                                 "hosts rest on, once per reading of the recon",
    ("state/recon.py", "_recon"): "the positions the snapshot keeps of the newest runs of a seed's steps, once per seed per "
                                  "reading of the recon",
    ("state/inventory.py", "promoted_in_run"): "the settings of rows since the end of the run before, per ask and per digest of "
                                        "the planner's",
    ("coordinator/driver.py", "_unfollowed"): "the positions the snapshot keeps of the runs started and not "
                                              "followed",
    ("coordinator/reconcile.py", "_left"): "one scope item's holds, settings aside and closes since its work in flight "
                                           "began, while the row takes no work",
    ("coordinator/reconcile.py", "cuts"): "the operator's words that end a session or the run since the oldest work in "
                                          "flight began",
    ("coordinator/reviews.py", "Reviews.cancelled"): "the operator's words that end a session, after the newest run's "
                                                     "end",
    ("coordinator/chain.py", "passed_over"): "one scope item's starts, returns and holds, back from the log's end to the "
                                             "spawn of another stage, once per start and per ending",
    ("coordinator/owed.py", "_Row._ran"): "one scope item's starts and returns after the run's start or its last "
                                          "verdict on a draft, when it may owe a cleanup or a revision",
    ("coordinator/owed.py", "_Row.judged"): "one scope item's decisions and marks after the hand-back judged, when a "
                                            "denied gate names it",
    ("coordinator/inbox.py", "SessionInbox._read"): "the positions the inbox's projection keeps of the items past one "
                                                    "session's cursor, and the hand-backs their reviews name",
    ("coordinator/inbox.py", "SessionInbox.answered"): "the positions the inbox's projection keeps of one session's "
                                                       "feedback items its cursor passed",
    ("coordinator/loop.py", "Coordinator.notify"): "the notices, a few per run, and the settings recorded, a few per "
                                                   "change of the operator's, once per look while the window holds "
                                                   "the run or its goals are met",
    ("coordinator/turns.py", "_positions"): "back to the start of the newest turn the operator's messages opened",
    ("coordinator/reviews.py", "Reviews._written"): "one scope item, from the log's end to its last written version",
    ("coordinator/reviews.py", "Reviews._wrote"): "one scope item, after its last sweep",
    ("state/views/plan.py", "first_read"): "one scope item's reads, after a spawn of it to its first prompt's, once per "
                                           "start shown that goes on with its stage in course",
    ("state/standing.py", "pictures"): "the positions the planner's wakes keep of the pictures",
    ("coordinator/passes.py", "Read.log"): "after a follower's own position, when a record of its kinds stands past it",
    ("coordinator/loop.py", "Coordinator._said_missed"): "what one whole pass wrote, after the head it began at",
    ("web/assistant.py", "_asked"): "the positions of the gates the thread's postings are of",
    ("web/assistant.py", "_settled"): "one scope item, after the gate's position",
    ("web/gates.py", "pending_gates"): "the positions of the pending gates' openings",
    ("web/console.py", "_lines_on"): "the positions the lines' projection places on the row shown",
}
_SELECT, _FROM = re.compile(r"(?i)\bSELECT\b"), re.compile(r"(?i)\bFROM\s+events\b")
_BOUND = re.compile(r"(?i)\bLIMIT\b|\bseq\s*(=|IN\b)")
_ONE = re.compile(r"(?i)\s*(MIN|MAX)\s*\(\s*\w+\s*\)\s*")


def _scopes(tree: ast.Module) -> Iterator[tuple[str, ast.AST]]:
    """(name, node) of each function, method and other statement of a module; what a function nests counts as
    its own."""
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            for inner in node.body:
                named = isinstance(inner, (ast.FunctionDef, ast.AsyncFunctionDef))
                yield (f"{node.name}.{inner.name}" if named else node.name), inner
        else:
            yield (node.name if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else "<module>"), node


def _text(n: ast.AST, consts: dict[str, str]) -> str | None:
    """The text of string literal `n`, an f-string's known `consts` filled in and other values left `{}`; None
    otherwise."""
    if isinstance(n, ast.Constant) and isinstance(n.value, str):
        return n.value
    if isinstance(n, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) and isinstance(v.value, str) else
                       consts.get(v.value.id, "{}") if isinstance(v, ast.FormattedValue) and isinstance(v.value, ast.Name)
                       else "{}" for v in n.values)
    return None


def _clause(rest: str) -> str:
    """`rest` up to the parenthesis that closes the query it is in."""
    depth = 0
    for i, ch in enumerate(rest):
        depth += (ch == "(") - (ch == ")")
        if depth < 0:
            return rest[:i]
    return rest


def _unbounded(sql: str) -> bool:
    """Whether `sql` selects from `events` with no `LIMIT`, no seek on `seq` and no lone `MIN` or `MAX` in a query."""
    for m in _FROM.finditer(sql):
        selected = _SELECT.split(sql[:m.start()])
        if len(selected) > 1 and not (_ONE.fullmatch(selected[-1]) or _BOUND.search(_clause(sql[m.end():]))):
            return True
    return False


def _whole(node: ast.AST, db: set[str], called: set[int], sql: set[int]) -> Iterator[str]:
    """The readings under `node`: `db` the names its module gives `magi.state.db`, `called` the uses of `events` it
    names bare, `sql` its literals that select from the log whole."""
    for n in ast.walk(node):
        named = isinstance(n, ast.Attribute) and n.attr == "events" and isinstance(n.value, ast.Name) and n.value.id in db
        call = n.func.attr if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) else None
        if (isinstance(n, ast.Attribute) and n.attr == "events" and isinstance(n.ctx, ast.Load)
                and isinstance(n.value, ast.Attribute) and n.value.attr == "log"):
            yield "Log.events"
        elif call == "metrics" or (isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "metrics"):
            yield "metrics.metrics"
        elif (call == "kinds" and isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
              and isinstance(n.func.value, ast.Attribute) and n.func.value.attr == "log"):
            yield "Log.kinds"
        elif call in WALKERS and isinstance(n, ast.Call) and (n.args or n.keywords):
            yield f"Log.{call}"
        elif named or id(n) in called:
            yield "db.events"
        elif id(n) in sql:
            yield "SQL"


@cache
def reads() -> frozenset[tuple[str, str, str]]:
    """(module path, function, reading) of every whole reading of the log and every walk over its pages in src/magi."""
    out = set()
    for path in sorted(SRC.rglob("*.py")):
        mod, is_pkg, tree = module_of(path), path.name == "__init__.py", ast.parse(path.read_text())
        froms = [(n, base_of(mod, is_pkg, n)) for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
        db = {a.asname or a.name for n, base in froms for a in n.names if f"{base}.{a.name}" == DB}
        db |= {a.asname for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names
               if a.name == DB and a.asname}
        called = {id(n) for n, base in froms if base == DB and any(a.name == "events" for a in n.names)}
        called |= {id(n) for n in ast.walk(tree) if mod == DB and isinstance(n, ast.Call)
                   and isinstance(n.func, ast.Name) and n.func.id == "events"}
        assigned = {n.targets[0].id: n.value for n in tree.body if isinstance(n, ast.Assign) and len(n.targets) == 1
                    and isinstance(n.targets[0], ast.Name) and isinstance(n.value, ast.Constant)
                    and isinstance(n.value.value, str)}
        consts: dict[str, str] = {name: value.value for name, value in assigned.items() if isinstance(value.value, str)}
        fstrings = [n for n in ast.walk(tree) if isinstance(n, ast.JoinedStr)]
        filled = {v.value.id for n in fstrings for v in n.values
                  if isinstance(v, ast.FormattedValue) and isinstance(v.value, ast.Name) and v.value.id in consts}
        skip = {id(v) for n in fstrings for v in n.values} | {id(assigned[name]) for name in filled}
        sql = {id(n) for n in ast.walk(tree) if id(n) not in skip and (s := _text(n, consts)) and _unbounded(s)}
        out |= {(path.relative_to(SRC).as_posix(), name, reading)
                for name, node in _scopes(tree) for reading in _whole(node, db, called, sql)}
    return frozenset(out)


@cache
def references() -> frozenset[tuple[str, str]]:
    """Each function a table projection declares as its reference (`projection.table(..., rows=)`), with its fold
    module's path."""
    out = set()
    for path in sorted((SRC / FOLDS).glob("*.py")):
        for n in ast.walk(ast.parse(path.read_text())):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "table":
                out |= {(path.relative_to(SRC).as_posix(), kw.value.id) for kw in n.keywords
                        if kw.arg == "rows" and isinstance(kw.value, ast.Name)}
    return frozenset(out)


def test_the_log_is_read_whole_only_by_the_modules_that_replay_audit_or_rebuild():
    declaring = {module for module, _ in references()}
    bad = [f"{module}::{name} reads {reading}" for module, name, reading in sorted(reads())
           if reading.removeprefix("Log.") not in WALKERS and (module, name) not in READERS
           and (module not in ALLOWED or (module in declaring and (module, name) not in references()))]
    assert not bad, ("whole readings of the log outside the modules that replay, audit or rebuild (a hot path asks a "
                     "projection, one row or a page):\n" + "\n".join(bad))


def test_the_log_is_walked_only_by_the_callers_named_with_their_bound():
    bad = [f"{module}::{name} walks {reading}" for module, name, reading in sorted(reads())
           if reading.removeprefix("Log.") in WALKERS and (module, name) not in WALKS]
    assert not bad, ("walks over the log's pages by a caller WALKS does not name with its bound (its own cursor, one "
                     "scope item, a pass's head, the positions a projection keeps):\n" + "\n".join(bad))


def test_every_named_module_and_function_still_reads_the_log():
    found = reads()
    assert ALLOWED.keys() - {module for module, _, _ in found} == set()
    assert (READERS.keys() | WALKS.keys()) - {(module, name) for module, name, _ in found} == set()
