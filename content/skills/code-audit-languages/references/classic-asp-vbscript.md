
# Code Audit — Classic ASP / VBScript

Scope/ROE and severity caveats: see `code-audit-methodology`.

File-specific: no CodeQL extractor and no useful stock semgrep pack; the analysis is `rg` plus reading. Every
`.asp` under the web root is a handler; `.inc` files are fragments they include.

## Sinks and footguns

Confirm where
`code-audit-methodology` puts the proof, with a harmless marker (a string or arithmetic result echoed back),
never a payload that starts a process.

**`Execute`, `ExecuteGlobal`, `Eval`, `GetRef`.**
- Grep: `rg -n -i '\b(Execute|ExecuteGlobal|Eval|GetRef)\b' --glob '*.{asp,inc}'`, then follow the
  argument back to its assignment.
- Why: each turns a string into code (`GetRef` turns a string into a callable). The argument is
  often assembled from request data, and the common mistake is escaping the **value** while the
  parameter **name** is concatenated into the code: `Execute "p_" & key & " = """ & Replace(val, """", """""") & """"`
  loops over `Request.Form` or `Request.QueryString` keys, so the name is code. Check every
  loop that walks a request collection by key.
- Test: send a parameter whose name carries a marker expression (`a = 1 + 1` style, result
  written to a variable the page echoes) and see the evaluated result. A name that is only
  stored as text proves nothing.
- Not it: the string is built from a literal list, a loop counter, or a name checked
  against a fixed allowlist before use.

**JSON parsed by a script engine.**
- Grep: `rg -n -i 'MSScriptControl|ScriptControl|\.Language *= *"(J|VB)Script"|\.Eval\(|\.AddCode\(|JScript'`.
- Why: a "JSON parser" that hands the body to a script engine (`ScriptControl.Eval("(" & body & ")")`,
  or a JScript `eval`) executes the body: the request is code, not data, whatever its shape claims.
- Test: post a body that is valid script and observably different from valid JSON (an
  arithmetic expression where a number belongs) and read the evaluated result back.
- Not it: the engine only receives a fixed script and the body is passed as a string
  argument to a function, never concatenated into the evaluated text.

**`CreateObject` on a name from data.**
- Grep: `rg -n -i 'CreateObject\(' --glob '*.{asp,inc}'` and keep every call whose argument is
  not a string literal.
- Why: a class name or ProgID read from a table, a setting or the request lets whoever writes
  that value instantiate any registered COM class (file system, shell, scripting, XML objects).
  Rank by who can write the source of the name.
- Test: name the writer of the value; on a local instance set it to a harmless registered
  class and see the object created. Do not instantiate anything with side effects.
- Not it: the name comes from a constant, or is checked against a fixed list first.
- Beyond the call site: a stock powerful class (`WScript.Shell`, `Scripting.FileSystemObject`) is a sink ranked
  by who controls its argument; a custom or third-party ProgID is code the tree may not contain (a `.wsc`
  is readable source, a `.dll` is a binary). Classify every ProgID, record the COM boundary as a map fact and
  say where static coverage ended: `skill_ref('code-audit-methodology', 'source-to-live-routing')`, "Classic ASP: the COM boundary".

**`Request.ServerVariables("HTTP_*")` is the client's.**
- Grep: `rg -n -i 'ServerVariables\("?HTTP_'`, plus `Request.Headers` equivalents.
- Why: `HTTP_HOST`, `HTTP_X_FORWARDED_FOR`, `HTTP_X_FORWARDED_HOST`, `HTTP_REFERER` and any
  custom identity header (`HTTP_X_USER`, `HTTP_X_ROLE`, a tenant or customer header) are set by
  whoever sends the request. Used for an access decision (internal-address check, "behind the
  proxy" test, trusted-user header, tenant selection) they grant access to anyone who sends the
  value. `REMOTE_ADDR`, `AUTH_USER` and `LOGON_USER` are not headers.
- Test: send the request with and without the header; the behaviour change is the proof, and
  the same request carrying a different value is the negative control. Also check whether a
  front proxy strips the header; if you cannot tell, say so.
- Not it: the header is only logged or displayed, or the application sits behind a
  proxy that overwrites it and that is verified in its configuration.

**MSXML with script or external resolution.**
- Grep: `rg -n -i 'MSXML2|Microsoft\.XMLDOM|DOMDocument|XSLTemplate|transformNode|selectNodes|setProperty|AllowXsltScript|ResolveExternals|ServerHTTPRequest'`.
- Why: with `AllowXsltScript` (or the legacy default of the older DOM classes) a stylesheet may
  carry `msxsl:script` blocks that run code; with external resolution on, `document()` and
  entity references read files or fetch URLs. A stylesheet path or a stylesheet body taken
  from the request, a stored value or an uploaded file makes whoever chooses it a code author.
- Test: locally, a stylesheet whose script block returns a marker string, loaded through the
  path the request controls; and one with `AllowXsltScript = False` as the negative control.
- Not it: stylesheet path is a literal, the properties are explicitly set safe before
  `load`, and the loaded document is never request-influenced.

**`Server.Transfer` / `Server.Execute` on stored paths.**
- Grep: `rg -n -i 'Server\.(Transfer|Execute)'`.
- Why: both run another script in the current request context. A path read from the database,
  a setting or the request chooses which script runs, and may reach pages whose own checks
  were meant to run first.
- Test: point the stored value at a harmless existing page that echoes a marker.
- Not it: the path is constant or picked from a fixed map.

**Files served as text, and include paths a setting controls.**
- Grep the tree for `*.inc`, `*.config`, `*.mdb`, `*.bak`, `*.tlb`, `*.dll.config`, `global.asa`
  and read the web server mapping. Also `rg -n '#include (file|virtual)'`, and any code that
  reads a file and runs it (`Execute` of a `ReadAll`).
- Why: an extension that is not mapped to the script engine is served as plain text, so an
  `.inc` holding a connection string, a key or the whole logic is a download. Type libraries
  and config files leak structure and secrets the same way.
- Test: request the file name and compare the body with the file in the
  tree. For include-by-setting, name who writes the setting; an include path that a stored value
  chooses executes whatever file it names.
- Not it: the mapping or request filtering denies the extension, verified by the
  request, not by reading a config alone.

**`On Error Resume Next` hiding a failed check.**
- Grep: `rg -n -i 'On Error Resume Next'` and read what follows, up to the matching
  `On Error GoTo 0` (or the end of the procedure, which in VBScript does not reset it for callers).
- Why: when the line that decides access (a lookup, a type conversion, a call into an
  authorization helper) raises, execution continues on the next line with the variable unset
  or stale, and the code after it runs as if the check passed. A comparison against an empty
  value or an unset flag often falls through to "allowed".
- Test: locally, make the check raise (an input that fails the conversion, a missing row)
  and observe whether the guarded block still runs; a working check refusing the same request
  is the negative control.
- Not it: the statement is a cleanup or optional lookup and `Err.Number` is tested
  immediately after.

**Path helpers that strip a few characters.**
- Grep: `rg -n -i 'Replace\(.*(\.\.|/|\\\\)|MapPath|FileSystemObject|OpenTextFile|GetFile|ADODB\.Stream'`.
- Why: a helper that removes `../` once, or only a leading slash, still accepts `....//`,
  backslashes, encoded forms and `..` alone, and a second pass produces the traversal.
  `Server.MapPath` does not confine anything on its own.
- Test: request a harmless existing file outside the intended directory by the helper's
  weakest accepted form and compare against the plain form it refuses.
- Not it: the result is canonicalised and checked to start with the intended root.

**SQL behind a home-made type wrapper.**
- Grep: `rg -n -i '(SELECT|INSERT|UPDATE|DELETE)[^"]*"\s*&'` and the wrapper names
  (`SafeInt`, `CLng`-like helpers, `SQLStr`, `Clean`).
- Why: a wrapper that validates the shape (it is numeric, it is a date, it has no quote) and is
  then concatenated is only as strong as its shape test. Review the wrapper once, then every
  call site: a text field wrapped by a numeric helper, a quote-doubling helper used in an
  unquoted numeric context, a wrapper that returns the original string on failure, a column
  or `ORDER BY` name taken from the request.
- Test: a harmless marker the wrapper should reject, then one it should accept but which
  changes the query meaning (arithmetic on a number: `1+1` returning row 2). The rejected form
  is the negative control.
- Not it: parameterised `ADODB.Command` with `Parameters.Append`, or a value passed
  through an integer conversion that raises and is not hidden by `Resume Next`.

**Framework entry point that loads the session and refuses nothing.**
- Grep: the first include of each handler (`#include file="…"` at the top), and what the
  shared include does when no user is logged in.
- Why: a common prelude often loads session state and then returns, whether or not anyone is
  signed in, so every page has to add its own check. A page that forgot is open, and nothing
  in the framework says so.
- Test: request the page with no session and with a low-privilege one; the refusal on a
  sibling page that includes the check is the negative control.
- Not it: the prelude redirects or halts when the session is empty (`Response.End`
  after `Redirect`), verified by the request.

## Census: idioms against write sinks

1. List every entry-point file (`.asp`, and any other extension the server maps to the engine).
2. For each file, count the authorization idioms the application uses (the project's own
   check calls, a session-flag test, a role compare; name them from the shared include first)
   and count the write sinks (`INSERT`/`UPDATE`/`DELETE`, `Execute`-family, `CreateObject`
   of a file or mail class, file writes, `Session(...) =` of identity values, `Response.Redirect`
   with a request value).
3. Sort. Read first the files with writes and no idiom, then files whose idiom count is
   lower than their write count, then the rest. A file with an idiom whose definition always
   passes is a different case: see the gates that always pass in `skill_ref('code-audit-methodology', 'authz-standing-questions')`.

`gate_census(repo)` does these three steps for every `.asp` page, counting a session value tested in a
condition as the idiom. Record the project's own check calls first
(`record_map(components=[{"component": "<path>", "facts": ["authz-idiom=<name>"]}])`); a census counting no idiom in any page
knows no check of this application and lists no page as unguarded
(`skill_ref('code-audit-methodology', 'authz-mechanism-mapping')`, "The gate census").

## Analysers

- `rg` is the tool: sweep the sink lists above across `*.asp` and `*.inc` and walk back by hand.
- `semgrep` has generic-mode rules that can match the sinks textually; there is no taint.
- Say in the write-up that no interprocedural analysis covered the tree.
- The engine is IIS's ASP and the components must be registered on Windows: a Linux pod cannot run the
  application and no emulator is assumed. Unless the brief provides a Windows host, the confirmations above are
  not run, the PoC's fidelity is `none`, and the finding stands as a traced, unverified candidate
  (`skill_ref('code-audit-methodology', 'poc-bar-sweep-recording')`, the PoC bar).

## Next steps

- Entry-point census and provenance → `skill_ref('code-audit-methodology', 'intake-provenance')`
- Mapping the checks and the pages that skip them → `skill_ref('code-audit-methodology', 'authz-mechanism-mapping')`
- Narrowing a large `rg` sweep → `skill_ref('code-audit-methodology', 'taint-triage')`
- Proving a candidate on a local instance, where one is called for → `skill_ref('code-audit-methodology', 'dynamic-verification')`
- A COM object, a key in `global.asa`, or a finding that might also be live → `skill_ref('code-audit-methodology', 'source-to-live-routing')`
- Error pages, `On Error Resume Next` and logs → `skill_ref('code-audit-methodology', 'error-handling-logging')`
- Exploiting a confirmed sink → `web-injection-sqli`, `web-injection-xml`, `web-injection-other`
