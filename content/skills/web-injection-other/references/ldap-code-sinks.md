# Blind LDAP Extraction and Code-Injection Sinks

Extends `parser-injection.md` (LDAP auth bypass/wildcard) and the Code Injection section of `code-ssi-jndi.md`.

## Blind and error-based LDAP injection

LDAP filters are prefix-notation boolean expressions, so the blind-SQLi method transfers: pick a **true/false oracle** (login success vs failure, record present vs absent, result count, response size/time) and extract one attribute value at a time with `*` prefixes. Operate on your own entry or an approved directory subset; attribute dumping of other users is data extraction — keep to the minimum (one attribute of one test object) unless scope says otherwise.

1. **Establish the filter shape** with inert probes: `*` (everything), `)` or `(` (syntax error), `\2a` (an escaped `*` — if a layer escapes metacharacters per RFC 4515: `\28 \29 \2a \5c \00`, injection is blocked), `*)(objectClass=*` and a trailing `%00` (some stacks truncate a filter at NUL). Error text may name the stack: `InvalidSearchFilterException`, `Bad search filter`, `LDAPException`, OpenLDAP `ldap_search ... Bad search filter`.
2. **Confirm control with a differential**: `admin)(|(uid=*` vs `admin)(|(uid=zzzz` — true and false must give different oracle results; if both give the same, the injection did not reach a boolean position.
3. **Attribute-existence probes** (what attributes exist): `(&(uid=admin)(description=*))` true/false per candidate attribute (`description`, `mail`, `telephoneNumber`, `userPassword`, `sAMAccountName`, `memberOf`, `pwdLastSet`).
4. **Character extraction** on one attribute: `(&(uid=<me>)(description=a*))`, then `aa*` … binary-search with ranges if the server supports ordering matches: `(attr>=m)`/`(attr<=m)`.
5. **Hash/secret attributes** (`userPassword`, `unicodePwd`): reading them via filters exposes credential material; stop at proving that *existence/prefix* is distinguishable and do not extract full hashes without approval; treat extracted values as credentials (`record_cred`).
6. **Automation**: write a small, bounded script (≤ a few hundred requests, rate-limited), or use sqlmap-style tooling only if it supports LDAP; otherwise manual Burp Intruder with a capped payload list. Do not run unbounded brute force.
7. **Negative control**: the same payloads against a known-escaped field (or with metacharacters escaped as `\2a`) produce identical oracle results.

Auth-bypass shapes stay in `parser-injection.md`; once bypass works, confirm only that you reach an authenticated area as the first directory entry and stop.

## Code-injection sinks — where to look and the inert proof

The question is whether user data becomes **source text** evaluated by the language runtime (versus a string argument). Prove with arithmetic or a unique string, never a command.

| Runtime | Sinks | Inert proof | Notes |
|---|---|---|---|
| PHP | `eval($x)`, `assert($x)` (string form, PHP < 8), `preg_replace('/e')` (PHP < 7), `create_function` (removed in 8), `include $x`, `$f()`/`call_user_func($_GET['f'],…)`, variable-variables | `1337*1;`/`print(1337*1);` or `;echo 191*7;//` | quote context decides the breakout: `';echo 1337;//`, `";echo 1337;//` |
| Node.js | `eval`, `new Function`, `setTimeout(str)`, `vm.runInNewContext` (not a security boundary), template-literal evaluation, `require(userPath)` | `1337*1` in the evaluated expression | `Function` bodies see only globals; `vm` contexts escape via `this.constructor.constructor("return process")()` — report as the vulnerability, do not run commands |
| Python | `eval`, `exec`, `compile`, `str.format` with attribute traversal, `pickle`, `yaml.load` | `1337*1`; `{0.__class__}` style for `str.format` | `format` leaks objects; deserialization → `skill_ref('web-injection-deserialization', 'python')` |
| Ruby | `eval`, `instance_eval`, `send`/`public_send` with user symbol, `ERB.new(user).result`, `Kernel#open("|…")` | `1337*1`, `ERB`: `<%= 1337*1 %>` | `send` lets users call any method name: prove with a harmless method (`:class`) |
| Java | `ScriptEngine.eval`, SpEL `parseExpression`, OGNL, MVEL, Groovy `Eval`, JEXL, EL | `1337*1`, SpEL `T(java.lang.Math).abs(-1337)` | engine-specific routes: `skill_ref('web-injection-ssti', 'java')` |
| ASP/VBScript | `Eval`, `Execute`, `ExecuteGlobal`, `Server.Execute` | `1337*1` | live COM/ProgID variant: `classic-asp-com.md` |

**Detection when output is not echoed — "quote and error" oracle**: submit a lone `'`, `"`, backtick, `\`, `${`, `{{`, `#{` and compare responses; an error that quotes language-specific text (PHP `Parse error`, Python `SyntaxError`, Node `SyntaxError: Unexpected token`, Java `ScriptException`) tells you the language and the quote context. An expression that **raises an error whose message contains a computed value** (for example forcing a type error that stringifies `1337*1`, or an exception built from the result) turns a blind sink into a readable one: this is the "Successful Errors" technique; the SSTI-side method is in `skill_ref('web-injection-ssti', 'detection-oracle')`. Remember that a single quote causing an error is *not* proof of injection; the arithmetic marker must evaluate.

## Completion

LDAP: oracle chosen and its true/false control, the one attribute/prefix recovered from your own object, request count, rate. Code injection: runtime, sink location or evidence, the evaluated arithmetic marker, the quote-context breakout used, and the negative control (same input in a non-evaluated parameter stays literal).
