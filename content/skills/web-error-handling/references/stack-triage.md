# Stack-Trace Triage — What Each Framework Leaks

Read a stack trace by what each line class tells you, record the facts, rate severity by what they enable. After the first full trace the *remediation* finding is made; further fuzzing targets different code paths.

## What to extract from every trace

Record each of these as a map fact (`record_map`, in `components` or `hosts`) — this is the evidence content, not the trace itself:

| Line class | What it gives | Where it goes |
|---|---|---|
| Framework name + version | CVE matching: exact product/version + the trace as evidence go to the `cve` helper (`cve-research`) via the handler; other roles hand the component fact back | map fact: `component=<fw>@<ver>` |
| Absolute filesystem paths | Source-tree root, deploy layout, sometimes config paths (`/var/www/app/...`, `C:\inetpub\...`) | map fact; feeds `web-authz` path traversal depth calc |
| Class/package/module names | Internal API structure, vendored libraries with versions | component facts |
| Internal hostnames/IPs in JDBC/SMTP/queue URLs | Backend topology | `record_map` host facts (do not touch them — `new-host` gate if interaction would be needed) |
| Line numbers in app frames | Confirms source layout matches a released version (for `code-audit-methodology` cross-check) | evidence note |
| SQL fragments in ORM traces | The query shape — feeds `web-injection-sqli` testing | evidence pointer, class only per `rules/core.md` §7 |

## Framework-specific tells (non-exhaustive, per-engine)

- **Java/JVM** (Tomcat/Jetty/Undertow): `java.lang.Exception` header + package tree (`org.springframework`, `org.apache`, `com.<client>...`); Spring's `Whitelabel Error Page` when no custom handler; versions sometimes in `java.lang.ClassCastException` target classes. SQL errors surface as `SQLException` chains with vendor codes (Oracle ORA-xxxxx, MySQL, PostgreSQL).
- **PHP**: raw `Fatal error: Uncaught Exception in /path/file.php:NN` with the full include path; `Xdebug` traces add full argument values (highest-leak form — captures variables, possibly credentials in args); framework names in the file path (`/vendor/laravel/...`, `/wp-includes/...`).
- **.NET**: `Server Error in '/' Application` + the yellow screen of death; the `Stack Trace:` section names assemblies (`App_Web_xxxx`, `[XxxException]: message`); `TargetInvocationException` chains wrap the real throw.
- **Python** (Django/Flask/FastAPI): `Traceback (most recent call last)` with `File "<path>", line N, in <function>` frames — full paths; unhandled `django.db.utils.` exception prefixes name the DB driver; `werkzeug` debugger pages (dev mode leaked to prod) expose an interactive console — that is Critical.
- **Ruby (Rails)**: `ActionView::Template::Error` / `ActiveRecord::` prefixes, full gem paths in frames; Rails' dev-mode error page is interactive (console/DB) — same Critical treatment as werkzeug.

If the framework is unrecognizable, compare the trace against `skill_ref('web-recon', 'discovery-fingerprinting')` and the route-table/enumeration surface (`skill_ref('web-recon', 'attack-surface-mapping')`) before guessing.

For ASP.NET hosts, also walk the diagnostic-endpoint and detailed-error probes in the section below before deciding the stack exposes nothing; a 404 on `/trace.axd` is not proof the application disables it elsewhere.

## Verbose/debug modes worth trying (once each, they are state-neutral requests)

- Trailing path/parameter combos that flip frameworks into verbose errors: unknown route patterns on some frameworks return the route table (a direct entry-point map — `web-recon` `skill_ref('web-recon', 'attack-surface-mapping')`).
- `Accept` header mismatches (`application/xml` on an API that never serves it), oversized JSON, deeply-nested JSON — parser errors are the most verbose class.

### ASP.NET black-box exposure

An ASP.NET (Framework) or ASP.NET Core host can expose request traces, error logs and stack traces from the outside with no account. Fingerprints first (`Server: Microsoft-IIS/…`, `X-Powered-By: ASP.NET`, `ASP.NET_SessionId`, `.aspx`/`.asmx`/`.svc`/`.ashx` routes), then probe each well-known diagnostic endpoint once, unauthenticated:

- **`/trace.axd`** — ASP.NET tracing. When `<trace enabled="true"/>` is on and the handler is not removed, `trace.axd` lists recent requests and each `trace.axd?id=<n>` shows cookies, headers, view state and exceptions. A 200 with the "Application Trace" table proves the handler is live; an `about:blank`-like refusal or 403 is not proof that tracing is off.
- **`/elmah.axd`** — ELMAH error-log viewer. Often left reachable without auth or with a default backdoor path (`/elmah.axd`, `/admin/elmah.axd`). A 200 listing errors (source, message, stack trace, server variables) is a direct disclosure; the log can include other users' requests.
- **Detailed errors** — `<customErrors mode="Off"/>` or `<compilation debug="true">` makes every unhandled exception return the yellow screen of death (`Server Error in '/' Application`, `[XxxException]: …`, `Stack Trace:` with `App_Web_xxxx` assemblies and `C:\inetpub\...` paths), in both ASP.NET Framework and non-production ASP.NET Core (`UseDeveloperExceptionPage`). Trigger one controlled exception per input class (unknown route, malformed query value, wrong content type, oversized body) and read the response, not the server log. Compare with `customErrors="RemoteOnly"`: a local-looking `X-Forwarded-For: 127.0.0.1` or `Host: localhost` does not flip RemoteOnly in modern IIS unless the host trusts that header; probe once, do not rely on it.
- **ViewState and request details** — the `__VIEWSTATE` body of a detailed-error page or a 500 from a malformed post often leaks the machine-key configuration section; keep the page as evidence and cross-check the source-side findings in `skill_ref('code-audit-methodology', 'error-handling-logging')` and `skill_ref('code-audit-methodology', 'framework-checks-rails-aspnet-node')`.

A `.NET` XML parser can also be probed from outside. Endpoints that accept XML (`.asmx` SOAP, `.svc`, RSS/Atom feeds, SAML/WS-Fed, SVG/Office uploads parsed by `XmlDocument`, `XmlTextReader`, `DataSet.ReadXml`, XSLT via `XslCompiledTransform`) use a non-null `XmlResolver` on older Framework builds and fetch external entities by default. Black-box check with a harmless external-entity marker: send a document whose DOCTYPE declares an entity pointing at a listener or a target-host URL you control (`http://<your-listener>/xxe-<random>`) and confirm the callback in the listener log; a DTD that is rejected with a parse error naming DTD/entity processing, or no callback from a parser that accepts the same document without the DOCTYPE, is the negative control. File-read proof follows the same marker discipline as `skill_ref('web-injection-xml', 'xxe')` (a file whose first line is known and in scope, never `/etc/shadow`), and a SOAP endpoint's nested XXE/blind-XPath patterns are in `skill_ref('web-injection-xml', 'soap-nested-xxe-blind-xpath')`. For source-side defaults (`XmlResolver = null`, DtdProcessing.Prohibit, `XslCompiledTransform` loading), see `skill_ref('code-audit-languages', 'lang-dotnet')`.

A `.aspx` page on .NET Framework also takes its URL path into the compiler on an unpatched host: `skill_ref('web-injection-other', 'aspnet-path-compilation')`.

## Recording

`/workspace/evidence/<scope-item>-errh.md`, one section per endpoint class: the exact request, the verbatim trace (full copy — it is the artifact), and a **facts table** of what was extracted per the table above. The finding draft cites the evidence file and lists the extracted facts, never the raw trace inline. Severity per the spine's rubric: version+framework alone Low; source paths and backend topology Low-Medium; an interactive debugger page Critical (full RCE class, chain to `internal-methodology` if it reaches a shell).
