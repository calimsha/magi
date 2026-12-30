# SSTI — Go (text/template, html/template) — what the app passed in decides the impact

**Mechanism / ceiling** — Go's `text/template` and `html/template` only invoke **methods and fields
already present on the data passed to the template**. There is no template-syntax route to arbitrary
packages or `os`, unlike Jinja/Freemarker, so the language adds no escape: what the app passed in decides the
rating, from info-disclosure up to a chain that reaches RCE through what the object can read.

```
{{ . }}                         # dumps the context object: fields only, methods stay hidden
{{ .Password }}  {{ .SecretKey }}  {{ .Session.Token }}
{{ printf "%s" .SomeField }}
{{ .SomeExposedMethod "arg" }}  # a method is called directly; it reaches code only if the app passed one that reads files or shells out
{{ call .FuncField "arg" }}     # `call` takes a function-valued field or value, never a method
```

**When impact is real:**
- The context struct holds sensitive fields → `{{.}}` / field access leaks them (info-disclosure).
- The app deliberately passed a method that shells out or reads files → `{{ .Method "arg" }}` reaches it (the
  "gadget" is whatever the app *chose* to expose, not a language escape). Call it directly: `call` on a method
  evaluates the method with no arguments first, so `{{ call .Request.Cookie "x" }}` errors at execution and renders
  the raw fallback, which reads as a miss.
- `text/template` (unlike `html/template`) does **not** auto-escape — `text/template` rendered into an
  HTML response is an **XSS** vector (→ `web-xss`).

**What a dump hides** — `{{ . }}` and `{{ printf "%#v" . }}` list fields only. Methods never show in a
dump, so an exposed `File`, `Read`, `Open`, `Exec`, `Run` or `Get` looks absent until it is called. Take the
type name from the dump (`*handlers.notesCtx`), then call its exported methods by name, shaped to what the
object does for the page (a PDF or mail context: `File`, `Attachment`, `Template`, `Render`, `Env`). A method
resolves only when it runs: try it with no argument, with one string (`{{ .File "/proc/self/environ" }}`) and
with `.`. Draw the candidate names from the app's own artifacts (type and package names, error strings,
client code, source when there is any); a generic function wordlist holds none of the names the app chose.

**Existence oracle** — Go resolves *function* names when it parses the template, so
`OK{{if false}}{{NAME}}{{end}}` renders `OK` only when `NAME` is a defined function, whatever arguments it
takes. Run `printf` (defined) and a nonsense name (undefined) as controls first. `{{template "X" nil}}` names
resolve only when they execute, so run them; an unexecuted branch proves nothing. A parse failure and a runtime
failure often render the same raw fallback: an unexplained fallback is not a negative.

**From read to chain** — a readable-file method reads `/proc/self/environ`, app config and unit files. Signing
keys and API tokens there open whatever the app signs or trusts (an HMAC-signed QR or ticket payload, a JWT, an
internal API): forge a payload with a harmless canary command first, then act. Rate the finding by the chain it
reaches, and report the read primitive as its own finding. Record each secret as a credential reference.
