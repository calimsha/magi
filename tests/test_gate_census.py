"""The gate census of an audited repository (`mcp.census`): the rows `gate_census` answers over a repository read
through a real shell, what it refuses, and what a repository's landing makes of it (`seeding.landing_event`, the
`coverage.scouted` record): the surfaces of its sink classes, which the landing's settle records (never on a repository
the operator holds or set aside), and its business modules, whose rows that write with no authorization idiom become
the facets their audit surface opens with."""
import base64
import importlib
import os
import re
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fixtures.content import SKILLS, real_skills
from fixtures.ledger_seed import each_line, seeded_store, spawn
from fixtures.pod import git_checkout, local_pod, scripted_exec, write_tree
from fixtures.scope import scope_check
from fixtures.worker import caller, mcp_over, refused_text, tool_text

from magi.engagement.models import Roe, Window
from magi.mcp import census as CN
from magi.mcp.worker import WorkerContext, make_exec
from magi.state import EventStore
from magi.state import tracks as TR

REPO = "/workspace/app"                     # a source tree the operator placed in the pod
OTHER = "/workspace/lib"                    # another repository of the scope
CLONED = "https://git.example/acme/app"     # a repository the workers clone
PLAIN = "10.0.0.6"                          # a host without source code

# billing: a write and no authorization idiom
PAY = '<%\nconn.Execute "UPDATE invoices SET paid=1 WHERE id=" & Request("id")\n%>\n'
# admin: a session test before its write
USERS = ('<%\nIf Session("admin") <> "1" Then Response.Redirect "login.asp"\n'
         'conn.Execute "DELETE FROM users WHERE id=" & Request("id")\n%>\n')
# catalog: reads only
LIST = '<%\nSet rs = conn.Execute("SELECT * FROM items")\n%>\n'
# orders, by the route prefix its blueprint declares: a decorator before two writes
ORDERS = ('from flask import Blueprint\n\nbp = Blueprint("orders", __name__, url_prefix="/api/v1/orders")\n\n\n'
          '@bp.route("/<int:oid>", methods=["POST"])\n@login_required\ndef cancel(oid):\n'
          '    db.session.delete(Order.query.get(oid))\n    db.session.commit()\n')
TREE = {"billing/pay.asp": PAY, "admin/users.asp": USERS, "catalog/list.asp": LIST, "shop/views.py": ORDERS,
        "shop/util.py": "def total(xs):\n    return sum(xs)\n",       # declares no entry point
        "inc/db.inc": PAY,                                              # a fragment: no entry point of any stack
        "tests/pay.asp": PAY, "node_modules/x/index.js": "app.post('/x', (req, res) => db.save(req.body))\n"}
ROWS = ["path | business module | surface | authorization idioms | write sinks",
        "billing/pay.asp | billing | module-billing | 0 | 1",
        "shop/views.py | orders | module-orders | 1 | 2",
        "admin/users.asp | admin | module-admin | 1 | 1",
        "catalog/list.asp | catalog | module-catalog | 0 | 0"]


def audit(tmp_path, monkeypatch, si=REPO, *, role="handler", repo=REPO, files=TREE):
    """A session of `role` on row `si` of a ledger whose scope holds repository `repo`, OTHER and PLAIN, over a real
    shell whose workspace holds `files` under app/: (its context, its tool caller, the workspace)."""
    (tmp_path / "pod").mkdir(parents=True)
    pod = local_pod(monkeypatch, tmp_path / "pod")
    st = seeded_store(tmp_path / "ledger", items=(repo, OTHER, PLAIN), type_="client", mode="supervised")
    for kind, value in (("repo", repo), ("repo", OTHER), ("host", PLAIN)):
        st.apply({"kind": "scope.add", "section": "in", "entry_kind": kind, "value": value, "source": "engagement.yaml"})
    if role == "handler":
        spawn(st, si, worker_id="worker:w1")
    ctx = WorkerContext("w1", role, si, st, scripted_exec(), real_skills())
    ws = Path(pod.workspace)
    write_tree(ws / "app", files)
    return ctx, caller(mcp_over(ctx, pod.adopt(make_exec(st, "local-pod")))), ws


def census(call, **arguments) -> list[str]:
    """The lines of one `gate_census` answer."""
    return tool_text(call("gate_census", **arguments)).splitlines()


@pytest.mark.parametrize("role", ["handler", "scout"])
def test_gate_census_answers_one_row_per_entry_point_file_with_its_module_and_counts(tmp_path, monkeypatch, role):
    """A fragment, a test, a dependency and a file declaring no route are no rows. The module is the declared route
    prefix, else the directory. The call records nothing."""
    ctx, call, ws = audit(tmp_path, monkeypatch, role=role)
    recorded = len(ctx.store.log.events())
    head, *rows = census(call, repo=REPO)
    assert len(ctx.store.log.events()) == recorded
    assert each_line([head], (REPO, f"{ws}/app", "4 entry-point file(s)", "4 business module(s)", "1 writing"))
    assert rows == ROWS
    assert census(call, repo="app/")[1:] == ROWS                                # the repository however it is spelled
    one = census(call, repo=REPO, path="billing")
    assert each_line(one[:1], (REPO, f"{ws}/app", "billing", "1 entry-point file(s)", "0 writing"))
    # one directory holds no idiom at all: its file does not read as ungated, and the answer says why
    assert "idiom" in one[1]
    assert one[2:] == [ROWS[0], ROWS[1]]


UNREAD = "file(s) not read"
BUNDLE = "app.post('/x', (req, res) => db.save(req.body))\n" + "// generated\n" * (CN.FILE_BYTES // 13 + 1)


def test_a_source_file_over_the_census_limit_is_left_out_and_counted(tmp_path, monkeypatch):
    _ctx, call, _ws = audit(tmp_path, monkeypatch, files={**TREE, "static/app.bundle.js": BUNDLE})
    head, *rows = census(call, repo=REPO)
    assert f"; 1 {UNREAD}" in head and rows == ROWS


def test_a_source_file_whose_name_holds_a_newline_is_counted_once_unread_and_never_named(tmp_path, monkeypatch):
    """A source file named across lines is one file not read, large or not, and no other file's row."""
    files = {**TREE, "shop/two\nlines.py": ORDERS, "static/a\nb\nc.js": BUNDLE}
    _ctx, call, _ws = audit(tmp_path, monkeypatch, files=files)
    head, *rows = census(call, repo=REPO)
    assert f"; 2 {UNREAD}" in head and rows == ROWS


def test_a_source_file_whose_name_does_not_decode_is_counted_unread_and_never_read_as_its_lookalike(tmp_path, monkeypatch):
    """A name holding a byte that is no UTF-8 reaches the census with U+FFFD in its place, the name of a sibling that
    holds U+FFFD itself: neither is read or named, each is one file not read."""
    _ctx, call, ws = audit(tmp_path, monkeypatch, files={**TREE, "shop/caf\ufffd.py": ORDERS})
    (ws / "app" / "shop" / os.fsdecode(b"caf\xff.py")).write_text(ORDERS)
    head, *rows = census(call, repo=REPO)
    assert f"; 2 {UNREAD}" in head and rows == ROWS


def test_gate_census_pages_its_rows_and_says_how_to_read_less(tmp_path, monkeypatch):
    _ctx, call, _ws = audit(tmp_path, monkeypatch)
    first = census(call, repo=REPO, limit=3)
    assert first[1:3] == ROWS[:2] and first[3].startswith("[lines 1-3 of 6") and "offset=4" in first[3]
    assert census(call, repo=REPO, offset=4) == ROWS[2:]


def test_gate_census_reads_a_cloned_repository_by_its_origin_and_no_other_clone(tmp_path, monkeypatch):
    _ctx, call, ws = audit(tmp_path, monkeypatch, si=CLONED, repo=CLONED, files={})
    git_checkout(ws / "src", TREE, origin=CLONED + ".git")
    git_checkout(ws / "vendored", {"pay/now.asp": PAY}, origin="https://git.example/acme/lib")
    head, *rows = census(call, repo="git.example/acme/app")
    assert f"read at {ws}/src:" in head and rows == ROWS
    assert census(call, repo=CLONED)[1:] == ROWS                                # the vendored clone is no row of it


def test_gate_census_refuses_a_path_outside_the_checkout_and_a_repository_that_is_not_its_rows(tmp_path, monkeypatch):
    """No file outside the repository is ever printed: a `..`, an outside path or a link out is refused and the walk
    follows no link."""
    ctx, call, ws = audit(tmp_path, monkeypatch)
    outside = '<%\nconn.Execute "DELETE FROM secrets WHERE kept=\'outside the repository\'"\n%>\n'
    write_tree(ws, {"loot/admin/purge.asp": outside, "lib/pay.asp": PAY})
    (ws / "app" / "out").symlink_to(ws / "loot")                                # a directory link out of the checkout
    (ws / "app" / "billing" / "purge.asp").symlink_to(ws / "loot" / "admin" / "purge.asp")
    printed: list[str] = []
    sh = ctx.exec.sh

    def spy(script, **kw):
        code, out, err = sh(script, **kw)
        printed.append(out)
        return code, out, err
    ctx.exec.sh = spy                                                           # type: ignore[method-assign]
    shell = f"$(touch${{IFS}}{ws}/ran)"                                         # shell text is a directory's name
    for path in ("../loot", "billing/../../loot", f"{ws}/loot", "/etc", "out", "out/admin", "nowhere", shell):
        assert path in refused_text(
            call("gate_census", repo=REPO, path=path)), path
    assert not (ws / "ran").exists()
    assert census(call, repo=REPO)[1:] == ROWS                                  # neither link was walked
    assert census(call, repo=REPO, path=f"{ws}/app/admin")[-1] == ROWS[3]       # an absolute path inside is one
    assert printed and not any("purge.asp" in out or base64.b64encode(outside.encode()).decode() in out
                               for out in printed)
    for repo in (OTHER, "/workspace/loot", "/workspace", "/etc", CLONED, "../app"):
        assert repo in refused_text(call("gate_census", repo=repo)), repo
    _ctx, plain, _ws = audit(tmp_path / "plain", monkeypatch, si=PLAIN)
    assert "your row has none" in refused_text(plain("gate_census", repo=REPO))
    _ctx, gone, _ws = audit(tmp_path / "gone", monkeypatch, si=OTHER)           # a repository the pod does not hold
    assert OTHER in refused_text(
        gone("gate_census", repo=OTHER))


def test_gate_census_is_refused_while_the_rules_of_engagement_hold(tmp_path, monkeypatch):
    ctx, call, _ws = audit(tmp_path, monkeypatch)
    ctx.scope = scope_check("host 10.0.0.1")
    reached: list[str] = []
    sh = ctx.exec.sh

    def spy(script, **kw):
        reached.append(script)
        return sh(script, **kw)
    ctx.exec.sh = spy                                                           # type: ignore[method-assign]
    ctx.roe = Roe(window=Window(start=datetime(2026, 1, 1, tzinfo=UTC), end=datetime(2026, 1, 2, tzinfo=UTC)))
    assert "testing window" in refused_text(call("gate_census", repo=REPO)) and not reached
    ctx.roe = Roe(window=Window(start=datetime.now(UTC) - timedelta(hours=1)))
    assert census(call, repo=REPO)[1:] == ROWS and reached


def test_the_projects_own_checks_count_once_the_map_names_them(tmp_path, monkeypatch):
    """A check the table does not know counts once the map names it as an `authz-idiom` fact of the repository's
    component."""
    files = {"membres/edit.asp": '<%\nCheckDroit "membres"\nconn.Execute "UPDATE membres SET nom=\'x\'"\n%>\n',
             "membres/purge.asp": '<%\nconn.Execute "DELETE FROM membres"\n%>\n'}
    ctx, call, _ws = audit(tmp_path, monkeypatch, files=files)
    head, note, *_rows = census(call, repo=REPO)
    assert "0 writing" in head and '"facts": ["authz-idiom=<name>"]' in note
    ctx.store.apply({"kind": "map.upsert_component", "component": "app", "scope_item": REPO,
                     "facts": ["authz-idiom=checkdroit|read in inc/secu.inc", "authz-idiom=x", "note=CheckDroit"]})
    head, *rows = census(call, repo=REPO)
    assert "1 writing" in head and head.endswith(": checkdroit")
    assert rows[1:] == ["membres/purge.asp | membres | module-membres | 0 | 1",
                        "membres/edit.asp | membres | module-membres | 1 | 1"]


def test_a_business_modules_surface_slug_keeps_the_last_words_of_its_name():
    assert TR.module_slug("admin/membres") == "module-admin-membres" and TR.module_slug(CN.TOP) == "module-root"
    deep = TR.module_slug("src/main/java/com/acme/portal/web/billing/invoices")
    assert deep == "module-java-com-acme-portal-web-billing-invoices" and len(deep) <= TR.SLUG_MAX
    assert TR.is_module(deep) and TR.is_surface(deep) and not TR.is_module("module") and not TR.is_module("auth-session")
    track = TR.track_of("module-admin-membres")
    assert track is not None and track.refs == TR.MODULE_REFS and "admin-membres" in track.objective
    refs = SKILLS / "code-audit-methodology" / "references"
    assert all((refs / f"{name}.md").is_file() for name in TR.MODULE_REFS)


def test_every_stack_of_the_census_compiles_and_owns_its_extensions_alone():
    exts = [e for s in CN.STACKS for e in s.exts]
    assert len(exts) == len(set(exts)) and all(e == e.lower() and e.isalnum() for e in exts)
    for s in CN.STACKS:
        for patterns in (s.entry, s.gates, s.writes, s.prefix):
            if patterns:
                CN._rx(patterns)
        assert s.gates and s.writes, s.name
        assert all(CN._rx((p,)).groups == 1 for p in s.prefix), s.name


def src(*lines: str) -> str:
    """A source file of `lines`."""
    return "".join(f"{line}\n" for line in lines)


# one file per stack as a framework writes it: path -> (its text, its row's module, idioms and write sinks; None: no
# entry point)
SAMPLES: dict[str, tuple[str, tuple[str, int, int] | None]] = {
    "app/Http/Controllers/InvoiceController.php": (src(
        "<?php", "class InvoiceController extends Controller {",
        "    public function __construct() { $this->middleware('auth'); }",
        "    public function destroy($id) { Invoice::destroy($id); }",
        "    public function store(Request $r) { $i = new Invoice($r->all()); $i->save(); }", "}"),
        ("app/Http/Controllers", 1, 2)),
    "public/upload.php": (src(
        "<?php", "if (!isset($_SESSION['user'])) { header('Location: login.php'); exit; }",
        "move_uploaded_file($_FILES['f']['tmp_name'], 'up/' . $_FILES['f']['name']);",
        "mysqli_query($db, \"INSERT INTO files (name) VALUES ('\" . $_POST['n'] . \"')\");"),
        ("public", 1, 2)),
    "lib/helpers.php": (src("<?php", "function total($xs) { return array_sum($xs); }"), None),
    "src/main/java/com/acme/web/BillingController.java": (src(
        "package com.acme.web;", "@RestController", '@RequestMapping("/api/v2/billing")',
        "public class BillingController {", "    @PreAuthorize(\"hasRole('ADMIN')\")", '    @DeleteMapping("/{id}")',
        "    public void delete(@PathVariable long id) { invoiceRepository.deleteById(id); }", "    @PostMapping",
        "    public Invoice create(@RequestBody Invoice i) { return invoiceRepository.save(i); }", "}"),
        ("billing", 2, 2)),
    "src/main/java/com/acme/domain/Invoice.java": (src("package com.acme.domain;", "public class Invoice { long id; }"),
                                                   None),
    "web/admin/purge.jsp": (src(
        '<% if (session.getAttribute("user") == null) { response.sendRedirect("login.jsp"); return; }',
        '   stmt.executeUpdate("DELETE FROM logs"); %>'),
        ("web/admin", 1, 2)),
    "src/routes/users.js": (src(
        "const router = require('express').Router();",
        "router.get('/', requireAuth, async (req, res) => res.json(await User.find()));",
        "router.delete('/:id', async (req, res) => { await User.deleteOne({_id: req.params.id}); });"),
        ("src/routes", 1, 1)),
    "src/orders/orders.controller.ts": (src(
        "@Controller('orders')", "@UseGuards(AuthGuard)", "export class OrdersController {",
        "  @Post() create(@Body() dto: CreateOrderDto) { return this.repo.save(dto); }", "}"),
        ("orders", 1, 1)),
    "src/util/format.ts": (src("export const fmt = (n: number) => n.toFixed(2);"), None),
    "internal/api/handlers.go": (src(
        "package api", "func Register(r *gin.Engine) {", '    admin := r.Group("/admin")',
        "    admin.Use(AuthRequired())", '    admin.POST("/users", createUser)', "}",
        "func createUser(c *gin.Context) { db.Create(&u) }"),
        ("admin", 1, 1)),
    "internal/model/user.go": (src("package model", "type User struct{ ID int }"), None),
    "Controllers/AccountsController.cs": (src(
        "[ApiController]", '[Route("api/accounts")]', '[Authorize(Roles = "Admin")]',
        "public class AccountsController : ControllerBase {",
        "    [HttpPost] public async Task<IActionResult> Create(Account a) { await _db.SaveChangesAsync(); return Ok(); }",
        "}"),
        ("accounts", 1, 1)),
    "Admin/Purge.aspx": (src(
        '<%@ Page Language="C#" %>', '<script runat="server">',
        'void Page_Load() { new SqlCommand("DELETE FROM Logs", conn).ExecuteNonQuery(); }', "</script>"),
        ("Admin", 0, 2)),
    "app/controllers/admin/users_controller.rb": (src(
        "class Admin::UsersController < ApplicationController", "  before_action :authenticate_user!",
        "  def destroy", "    User.find(params[:id]).destroy", "  end", "end"),
        ("admin", 1, 1)),
    "app/models/user.rb": (src("class User < ApplicationRecord", "end"), None),
    "src/handlers/account.rs": (src(
        '#[post("/accounts")]', "async fn create(user: AuthUser, pool: web::Data<PgPool>) -> HttpResponse {",
        '    sqlx::query("INSERT INTO accounts (name) VALUES ($1)").execute(pool.get_ref()).await;',
        "    HttpResponse::Ok().finish()", "}"),
        ("src/handlers", 1, 2)),
    "shop/models.py": (src("from django.db import models", "class Order(models.Model):", "    pass"), None),
}


def test_each_stack_counts_its_frameworks_idioms_and_write_sinks_in_its_entry_point_files(tmp_path, monkeypatch):
    """A model, a helper or a type declaration is no entry point."""
    _ctx, call, _ws = audit(tmp_path, monkeypatch, files={path: text for path, (text, _row) in SAMPLES.items()})
    rows = {line.split(" | ")[0]: line.split(" | ")[1:] for line in census(call, repo=REPO)[2:]}
    assert rows == {path: [row[0], TR.module_slug(row[0]), str(row[1]), str(row[2])]
                    for path, (_text, row) in SAMPLES.items() if row is not None}


# a Laravel controller that decrypts a request value, a service (no entry point) that opens a path held in a variable,
# and a bootstrap file whose includes all name literal paths
LARAVEL = {
    "app/Http/Controllers/TokenController.php": src(
        "<?php", "class TokenController extends Controller {",
        "    public function show(Request $request) { return decrypt($request->input('token')); }", "}"),
    "app/Services/ReportService.php": src(
        "<?php", "class ReportService {", "    public function read($path) { return fopen($path, 'r'); }", "}"),
    "bootstrap/app.php": src("<?php", "require_once __DIR__ . '/../vendor/autoload.php';", "include 'config.php';",
                             "require dirname(__FILE__) . '/routes.php'; $app = 1;"),
}
DECRYPT = "deserialisation sinks (surface deserialization): 1 in 1 file(s)"
FOPEN = "file-read sinks (surface path-handling): 1 in 1 file(s)"


def test_gate_census_counts_each_sink_class_in_every_source_file_and_names_its_surface(tmp_path, monkeypatch):
    """Entry point or not. An include whose path holds no variable (a literal, `__DIR__`, `dirname(__FILE__)`) counts
    nothing."""
    _ctx, call, _ws = audit(tmp_path, monkeypatch, files=LARAVEL)
    _head, *rest = census(call, repo=REPO)
    assert rest[:2] == [f"{DECRYPT}, the most in app/Http/Controllers/TokenController.php",
                        f"{FOPEN}, the most in app/Services/ReportService.php"]
    assert not any("sinks (surface" in line for line in rest[2:])


def test_each_sink_class_counts_on_php_and_python_and_names_the_files_with_the_most(tmp_path, monkeypatch):
    """A lone literal path and a safe YAML loader count nothing. Classes come most first, each naming three files,
    most first and ties by path."""
    long = "a" * 201
    php = src("<?php", "$o = unserialize($_POST['o']);", "include $_GET['page'] . '.php';",
              "$r = fopen(storage_path('reports') . $_GET['r'], 'r');", "$e = fopen('/etc/app.conf', 'r');",
              "return file_get_contents($a) . file_get_contents($b);", f'$l = file_get_contents("{long}" . $path);',
              "$h = curl_init($_GET['url']);", "system('ping ' . $_GET['host']);", "eval($_POST['code']);",
              "$x = simplexml_load_string($_POST['xml']);", "$c = file_get_contents('config.json');")
    py = src("@app.route('/x', methods=['POST'])", "def x():", "    o = pickle.loads(request.data)",
             "    y = yaml.load(request.data, Loader=yaml.SafeLoader)",
             "    with open(request.args['f']) as f, open('static/a.txt') as g:", "        pass",
             "    n = open(os.path.join(BASE, request.args['n']))", r'    q = open("a\"b.txt")',
             "    m = open(", '        request.args["path"]', "    )", "    s = open(         request.args['s'])",
             f'    k = open("{long}")',
             "    requests.get(request.args['u'])", "    subprocess.run(request.args['c'], shell=True)",
             "    t = render_template_string(request.args['t'])", "    return ET.fromstring(request.data)")
    files = {"web/index.php": php, "web/views.py": py, "jobs/a.py": src("pickle.loads(x)"),
             "jobs/z.py": src("pickle.loads(x)", "pickle.loads(y)"),
             "web/static.js": src(r'fs.readFileSync("a\"b.txt");', "fetch", "(req.query.url);")}
    _ctx, call, _ws = audit(tmp_path, monkeypatch, files=files)
    both = ", the most in web/index.php, web/views.py"
    assert census(call, repo=REPO)[1:7] == [
        f"file-read sinks (surface path-handling): 9 in 2 file(s){both}",
        "deserialisation sinks (surface deserialization): 5 in 4 file(s), the most in jobs/z.py, jobs/a.py, web/index.php",
        "url-fetch sinks (surface ssrf-redirect): 3 in 3 file(s), the most in web/index.php, web/static.js, web/views.py",
        f"command-execution sinks (surface command-execution): 2 in 2 file(s){both}",
        f"template-evaluation sinks (surface template-evaluation): 2 in 2 file(s){both}",
        f"xml-parse sinks (surface xml-parser): 2 in 2 file(s){both}"]


def test_every_sink_pattern_compiles_under_a_known_class_whose_surface_a_repo_row_takes(tmp_path):
    st = _audit_store(tmp_path).state
    assert all(TR.is_surface(slug) and TR.takes(st, REPO, slug) for slug in CN.SINKS.values())
    for s in CN.STACKS:
        assert s.sinks and set(s.sinks) <= set(CN.SINKS), s.name
        for patterns in s.sinks.values():
            assert patterns and all(re.compile(p, re.MULTILINE) for p in patterns) and CN._rx(patterns), s.name


_PARSER = importlib.import_module("re._parser")     # the parse `re` compiles from: what a pattern reads, in order


def _set_member(items) -> str:
    """A character of the set `items` (a parsed `[...]`, `\\w` or `\\s`)."""
    op, av = items[0]
    if op is _PARSER.LITERAL:
        return chr(av)
    if op is _PARSER.RANGE:
        return chr(av[0])
    return " " if av is _PARSER.CATEGORY_SPACE else "a"


def _cuts(items, seen: str, out: list[str]) -> str:
    """Walk the parsed pattern `items` from the text `seen` that reaches them, taking each alternation's first branch
    and each run's fewest repeats; at each run whose length varies the text so far is added to `out`."""
    for op, av in items:
        if op is _PARSER.LITERAL:
            seen += chr(av)
        elif op is _PARSER.IN:
            seen += _set_member(av)
        elif op is _PARSER.SUBPATTERN:
            seen = _cuts(av[-1], seen, out)
        elif op is _PARSER.BRANCH:
            seen = _cuts(av[1][0], seen, out)
        elif op in (_PARSER.MAX_REPEAT, _PARSER.MIN_REPEAT, _PARSER.POSSESSIVE_REPEAT):
            out += [seen] if av[0] != av[1] else []
            for _ in range(av[0]):
                seen = _cuts(av[2], seen, out)
    return seen


def test_no_sink_pattern_backtracks_far_on_a_hostile_file():
    """No pattern may hold two runs over the same characters, or an unbounded run before a test that can fail at each
    position: either costs minutes on the 64 KiB inputs here."""
    runs = [c * (64 * 1024) + end for c in " a\"'`(" for end in ("", "\n")]
    start = time.process_time()                  # its own work, whatever else the machine runs
    for s in CN.STACKS:
        for run in runs:
            CN._count(tuple(p for patterns in s.sinks.values() for p in patterns), run)
            for patterns in s.sinks.values():
                cuts: list[str] = []
                for p in patterns:
                    _cuts(_PARSER.parse(p), "", cuts)
                for name in dict.fromkeys(cuts):
                    CN._rx(patterns).match(name + run)
    assert time.process_time() - start < 10


def _audit_store(tmp_path) -> EventStore:
    s = seeded_store(tmp_path, items=(REPO,), type_="codeaudit", mode="supervised")
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "repo", "value": REPO, "source": "engagement.yaml"})
    return s
