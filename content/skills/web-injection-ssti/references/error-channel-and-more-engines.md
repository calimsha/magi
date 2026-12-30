# SSTI — Error-Channel Oracles and Additional Engines

Extends `detection-oracle.md` (probe matrix, blind oracles, option injection) with (1) the **error-channel** method for sinks that execute but echo nothing, and (2) engines not covered by the per-language files: Pebble, Jinjava, Groovy templates, Handlebars helpers, Elixir EEx, plus the logic-less engines that look injectable but are not. Every proof is an arithmetic/string marker; command execution stays behind the gate stated in `SKILL.md`.

## 1. Error-channel oracle

Verify each primitive on a lab copy of the engine before the target.

1. **Does an error reach you at all?** Compare responses (status, body, length, timing, log line) for a template with a syntax error versus a clean one (`{{`, `${`, `<%` unterminated). A 500/“template error” page that differs from the clean response is the channel. If errors are swallowed to a generic page, fall back to timing/OOB in `detection-oracle.md`.
2. **Boolean through a conditional error** — evaluate an expression that **raises only when a condition holds**. Division by zero is the portable primitive where the engine raises on it:
   - Raises: Jinja2/Twig/Python-based `{{ 1/(7*7-49) }}`, Freemarker `${1/(7*7-49)}`, ERB `<%= 1/(7*7-49) %>`, Velocity/Spring EL equivalents. Does not raise: `{{ 1/(7*7-48) }}`.
   - JavaScript engines (EJS, Pug, Handlebars helpers, Nunjucks) do **not** raise on `1/0` (`Infinity`); use a primitive that throws: property access on `null`/`undefined` (`null.x`), `JSON.parse('')`, `new Array(-1)`.
   - Proof pair: `condition = (7*7==49)` errors, `condition = (7*7==48)` does not. A consistent difference over several repetitions is an oracle; a single difference is noise.
3. **Data-in-error** (read the value without any output channel): make the engine raise an exception whose *message contains the computed value*. The usual shapes are a failed type conversion of a string (`int("abc")`-style `ValueError: invalid literal … 'abc'`), a missing-key/attribute lookup whose key is your computed string, or a template/include path built from the value (`FileNotFound: <value>`). Whether the message reaches you depends on debug settings; check for a stack trace/exception page first. Which primitive exists is engine- and version-specific: test it with a harmless known value (`'MARK'`) before using any secret.
4. **Extraction**: one character per request via the boolean-error pair (`substr(x,i,1)=='a'`), or whole values through data-in-error. Read only what the finding needs (the engine's own config variable or an environment variable you are authorised to read), keep to a bounded number of requests and stop at proof.
5. **Negative control**: the same payload in a non-templated field produces no error difference; a template error from malformed syntax alone is *evidence of parsing*, not of evaluation of your expression.

Also useful with **quote-error classification** for code injection (not just templates): `ldap-code-sinks.md` in `web-injection-other` (`skill_ref('web-injection-other', 'ldap-code-sinks')`).

## 2. Engines not covered by the language files

| Engine (runtime) | Confirm evaluation | What matters next |
|---|---|---|
| **Pebble** (Java) | `{{ 7*7 }}` → `49`; `{{ 'a'\|upper }}` → `A` | Older releases let templates reach `getClass()`/reflection to `Runtime`; Pebble added method-access validation in later 3.x releases that blocks that route, so record the version and check the release notes. If blocked, the ceiling is expression evaluation plus whatever objects the app put in the context (record as a ceiling, not "not vulnerable") |
| **Jinjava** (Java, HubSpot) | `{{ 7*7 }}`; `{{ 'abc'\|upper }}` | Jinja-like syntax but a Java sandbox; early versions escaped via reflection (`getClass().forName`), later versions restrict classes/methods (published advisories on sandbox bypasses; version-gate the route). Jinja2 probes mislead here: confirm with `{{ [1,2]\|length }}` and Java-only behaviour |
| **Groovy** `SimpleTemplateEngine`, `GStringTemplateEngine`, `MarkupTemplateEngine` | `${7*7}` or `<%= 7*7 %>` (scriptlets) | The template *is* Groovy: any Groovy expression runs with the app's classpath and no sandbox unless a `SecureASTCustomizer` is configured. Proof: `${1337*1}` or `${"MARK".reverse()}`. Treat as RCE class; do not execute commands |
| **Handlebars helpers** (Node, also Java/PHP ports) | `{{#if true}}X{{/if}}` evaluates; `{{7*7}}` never answers `49` (a parse error on Node) | Logic-less engines are not arithmetic oracles. Server-side RCE needs a compile-time sink or a prototype-reaching chain; version-bound and covered in `nodejs.md` (Handlebars) and prototype-pollution gadgets (`skill_ref('web-injection-prototype-pollution', 'exploitation-gadgets')`). Record: helpers registered, `lookup` access, version (prototype access defaults were tightened in 4.6.0) |
| **Elixir EEx** | `<%= 7*7 %>` → `49` | EEx compiles templates to Elixir code, so `EEx.eval_string`/`EEx.compile_string` on user input is code injection (Phoenix HEEx templates are compiled at build time and are not injectable unless the app evaluates dynamic template strings). Proof: `<%= 1337*1 %>` |
| **Liquid** (Ruby/Shopify, Jekyll) | `{{ 7 \| plus: 7 }}` → `14` | Designed as a sandbox: no code execution by design; impact is variable/object disclosure and DoS (infinite loops, memory); report as information disclosure or business-logic issue unless the host exposes dangerous drops |
| **Mustache** | `{{#section}}…{{/section}}` | Logic-less: no execution; injection gives variable disclosure only |

If the probe matrix in `detection-oracle.md` stays ambiguous (both `${7*7}` and `{{7*7}}` literal, `<%= 7*7 %>` evaluating) test `<%= 7*7 %>` for ERB/EJS/EEx/ASP-style engines before concluding "no SSTI".

## Completion

Per engine: the confirmed evaluation marker, the version, whether a sandbox/method validator applies, the error-channel pair that proved a blind sink (with repetition count), and the stated ceiling (arbitrary expression, object-graph reach, or RCE capability) — without running commands.
