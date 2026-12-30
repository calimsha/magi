
# Code Audit — Python

Scope/ROE and severity caveats: see `code-audit-methodology`.

File-specific: exploitation lives in the `web-*`
skill each sink links to.

## Entry points

| Framework | Declaration to grep | Modelled by stock CodeQL |
|---|---|---|
| Django | `urlpatterns`, `path(...)`, `re_path(...)`, CBV `View` subclasses | yes |
| Flask | `@app.route`, `@bp.route`, `MethodView` | yes |
| FastAPI | `@app.get/post/...`, `APIRouter` | yes |
| Starlette | `Route(...)`, `Mount(...)` | partly |
| Tornado | `RequestHandler` subclasses, `Application([...])` | partly |
| aiohttp | `@routes.get`, `app.router.add_*` | partly |
| Pyramid | `@view_config`, `config.add_view` | partly |
| GraphQL | graphene/strawberry/ariadne resolver classes, `@strawberry.field` | partly |
| gRPC | generated `*_pb2_grpc.py` servicers, `add_XServicer_to_server` | partly |
| Celery / RQ | `@task`, `@shared_task` — an entry point whose input is the queue | **no** |
| **In-house frameworks** | the project's own decorator | **no — model it** |

Anything in the last two rows means `skill_ref('code-audit-methodology', 'framework-modeling')` before any taint
result is meaningful. Also treat as entry points: CLI `argparse` handlers, WSGI/ASGI
middleware, signal/webhook receivers, and anything reading a file or environment
variable an attacker can influence.

Four of those rows are not plain routes: Celery/RQ, webhook receivers and Beat schedules
have no request and no principal (`skill_ref('code-audit-methodology', 'entrypoints-async-operational')`), while GraphQL
and gRPC carry many operations behind one route or connection (`skill_ref('code-audit-methodology', 'entrypoints-rpc-realtime')`).

`request` objects are not uniformly tainted. `request.args/form/json/files/cookies/
headers` and path parameters are attacker-controlled; the app config, the ORM session
and the database connection hanging off the same object are not.

## Sink catalogue

**Code execution** — `eval`, `exec`, `compile`, `__import__`, `importlib.import_module`
with an attacker-influenced name, `types.FunctionType`, `ast.literal_eval` *only* if the
input reached `eval` first. Also every "sandboxed" evaluator a framework ships
(`safe_eval`, `simpleeval`, RestrictedPython): they are sinks, they are usually not
modelled: check their escape surface.
→ `web-injection-other`

**Deserialization** — `pickle.load/loads`, `dill`, `shelve`, `marshal`,
`yaml.load` without `SafeLoader`, `jsonpickle.decode`, `numpy.load(allow_pickle=True)`,
`pandas.read_pickle`, `torch.load` on an untrusted file. Pickle is arbitrary code
execution by design; there is no safe way to load an untrusted one.
→ `web-injection-deserialization`, and `llm-testing-supply-chain` for model files

**A parser that remembers between calls.** The assumption "decoding depends only on these bytes"
fails when a process-wide key cache has a weak hash: one request's keys stand in for those of a
later, unrelated one. Signal: a long-lived worker that decodes attacker JSON and also JWT claims or
permission maps with `orjson` (no upstream fix at its 10 Dec 2026 disclosure). Test, local Python
with the pinned version:
`orjson.loads(b'{"admin":false}'); print(orjson.loads(b'{"group:tkim2bobgfja6gmln7n":true}'))`.
Proof: the second result has an `admin` key its input lacks. Not it: a one-shot process, or stdlib
`json`. Sibling: any decoder with a global intern or memo table keyed on input.

**OS command** — `os.system`, `os.popen`, `subprocess.*` with `shell=True`, `commands.*`,
`popen2`. With `shell=False` and a list argv the injection is gone (except a Windows batch
target, see the spine), but **argument injection remains**: an attacker-controlled value
starting with `-` becomes a flag.
→ `web-injection-other`

**SQL** — raw `cursor.execute` with `%`/`.format`/f-string interpolation;
`Model.objects.raw()`, `.extra()`, `RawSQL`; SQLAlchemy `text()` with concatenation;
`connection.execute` on a built string. ORM-level injection also exists where the
*column or table name* is caller-supplied, since those cannot be parameterized.
→ `web-injection-sqli`

**A caller's string that becomes a name.** The assumption "the ORM escapes it" holds for values;
aliases and column names take another path. Signal: an export, table builder or field selector
passing request strings to `.values(*fields)`/`.values_list(*fields)`, or as `**kwargs` keys to
`annotate`/`alias`. Django has let a `data__<key>` argument on a `JSONField` become the SQL column
alias. Test on a local SQLite fixture model `M(data=JSONField())`:
`list(M.objects.values('data__a" FROM "other"; --'))`, control `values('data__safe')`. Proof: `no such
table: other`, so the quote closed the alias; a fixed release (4.2.15, 5.0.8 and later) raises
`ValueError` naming quotation marks and SQL comments before any query. Not it:
literal names, or names checked against the model's fields.

**Template / SSTI** — `Template(user_input)` in Jinja2, Mako, Django templates or
Tornado; `render_template_string`; `flask.render_template_string`. Distinguish a
user-supplied *template* (SSTI, usually RCE) from a user-supplied *value* rendered by a
fixed template (XSS at most).
→ `web-injection-ssti`

**XSS / markup** — `Markup(...)`, `|safe`, `mark_safe`, `format_html` with unescaped
substitution, `autoescape off`, `json.dumps` output injected into a `<script>` block.
In an auto-escaping engine the sink is the *trust assertion*, not the output.
→ `web-xss`, `web-client-side`

**Path traversal** — `open`, `os.path.join` with an absolute or `..`-bearing second
argument, `send_file`, `send_from_directory` with an unvalidated name, `shutil`, `zipfile`/
`tarfile` extraction (Zip Slip).
→ `web-authz`

Upload and archive handling (`secure_filename`'s empty result, `tarfile` extraction filters by version,
Django upload settings): `skill_ref('code-audit-methodology', 'upload-pipelines')`.

**SSRF** — `requests`, `urllib`, `httpx`, `aiohttp` with a caller-supplied URL; webhook
registration; PDF/thumbnail generators fetching remote assets.
→ `web-injection-ssrf`

**XXE** — `lxml.etree` with `resolve_entities=True`, `xml.dom.minidom`, `xml.sax`,
`xmlrpc`. `defusedxml` and recent stdlib defaults are safe; check which is used.
→ `web-injection-xml`

**Crypto and randomness** — `random` for anything security-relevant (use `secrets`),
`hashlib.md5/sha1` for password storage, `==` comparison of secrets rather than
`hmac.compare_digest`, a hardcoded IV or key.
→ `web-crypto`

JWT/OAuth/SAML verification (`jwt.decode(... verify_signature=False)`, PyJWT and `python-jose` versions,
`signing.dumps` salts), `verify=False`, work factors and `PASSWORD_HASHERS`: `skill_ref('code-audit-methodology', 'crypto-token-validation')`.

**Authorization** — `@login_required`, `@permission_required`, `@user_passes_test` and
`LoginRequiredMixin`/`PermissionRequiredMixin` present or absent per Django view; DRF
`permission_classes` and `has_object_permission`; Flask `@login_required`, `@jwt_required`,
`@roles_required`; a FastAPI `Depends(...)` or `Security(...)` on the current user per
route or per router, where a route added outside the router skips it; `is_authenticated`,
`is_staff`, `has_perm` tested in the body, and the `abort(403)` that follows. `gate_census`
counts these per entry-point file (`skill_ref('code-audit-methodology', 'authz-mechanism-mapping')`).
→ `web-authz`

Django and DRF configuration as a decision procedure (settings sweep, `LoginRequiredMixin` position,
`has_object_permission` bypass, ORM lookups from the request, `SECRET_KEY`): `skill_ref('code-audit-methodology', 'framework-checks')`.
Session fixation, `SESSION_*`/`CSRF_*` settings and `@csrf_exempt`: `skill_ref('code-audit-methodology', 'session-csrf-review')`.

## Python-specific footguns

**`os.path.join` absolute-component reset.** `join("/safe", "/etc/passwd")` is
`"/etc/passwd"`. Every path-building site needs the result re-checked against the base
directory: resolve both paths, then require `os.path.commonpath([base, candidate]) == base`
or `Path(candidate).resolve().is_relative_to(Path(base).resolve())`. Reject different
roots/drives and resolution errors; test sibling-prefix paths such as `/safe-other`.
String `startswith`/`commonprefix` is not containment, and filtering `..` is insufficient.

Resolution followed by a later open also needs protection against symlink replacement races
when an attacker can change the filesystem.

**Mutable default arguments.** `def f(x, cache={})` shares the dict across every call,
process-wide. Where the cached thing is per-user, that is a cross-user data leak.

**Mass assignment through `**kwargs`.** A handler that passes `**request.json` into a
model constructor or `update()` binds every field the attacker names, including ones no
form exposes.
→ `web-injection-other` (mass assignment)

**Comparison and truthiness surprises.** `"1" == 1` is False but `1 == True` is True; a
missing key defaulting to `None` reads as "no restriction" in a permissions check; `if
user.is_admin` on a lazily-evaluated ORM attribute can be truthy for the wrong reason.

**Monkeypatching.** Frameworks replace stdlib behaviour at import, process-wide, so a gadget that works in an
isolated script can be dead in the application: `skill_ref('code-audit-methodology', 'dynamic-verification')`.

**Import-time side effects.** Code at module level runs on import. Both an audit
question (what does importing this do?) and a review question for
`llm-testing-supply-chain` `skill_ref('llm-testing-supply-chain', 'backdoors')`.

**`assert` disappears under `-O`.** An `assert` used as a security check is absent in an
optimized run. Whether that is a finding depends entirely on whether the project ships
`-O` — check before writing it up; usually it is a CWE-617 hardening note.

## Analysers

- **`semgrep`** (installed) — the default. `--config auto`, or write rules for
  project-specific shapes. Best for syntactic and inventory questions.
- **`codeql`** (operator-provisioned: check `command -v codeql`) — buildless extractor for Python,
  just `--language=python`. The right tool for interprocedural taint. Stock query suite:
  `codeql/python-queries:codeql-suites/python-security-extended.qls`.
- **`bandit`** (operator-provisioned: check `command -v bandit`) — fast, pattern-based, noisy. Useful as a first sweep to see
  the shape of the codebase; not a substitute for taint analysis. Its output is large —
  run it as a `job_start` job and triage the JSON per `skill_ref('code-audit-methodology', 'taint-triage')`.
- **`pip-audit`** (operator-provisioned: check `command -v pip-audit`) — dependency CVEs.

If a prerequisite is missing, hand back its exact name; workers do not install it.
Continue the applicable Semgrep/manual source review and mark unavailable taint or
dependency-CVE coverage explicitly rather than claiming that fallback is equivalent.

## Next steps

- The framework is not in the table above → `skill_ref('code-audit-methodology', 'framework-modeling')`
- Turning a big bandit/CodeQL result set into a shortlist → `skill_ref('code-audit-methodology', 'taint-triage')`
- Proving a survivor → `skill_ref('code-audit-methodology', 'dynamic-verification')`
- The entry point is a Celery/RQ task, a webhook receiver or a scheduled job → `skill_ref('code-audit-methodology', 'entrypoints-async-operational')`; a GraphQL resolver or gRPC servicer → `skill_ref('code-audit-methodology', 'entrypoints-rpc-realtime')`
- Debug pages (`DEBUG`, Werkzeug console), fail-open `except`, logged secrets → `skill_ref('code-audit-methodology', 'error-handling-logging')`; `get_or_create` races, regex/decompression cost, `requests` with no timeout → `skill_ref('code-audit-methodology', 'resource-exhaustion')`, `skill_ref('code-audit-methodology', 'concurrency-races')`
- A `SECRET_KEY` or Flask `secret_key` found in the tree → `skill_ref('code-audit-methodology', 'framework-secrets')`
- Deserialization exploitation → `web-injection-deserialization`; SSTI → `web-injection-ssti`; SQLi → `web-injection-sqli`
