# Classic ASP — Live COM/ProgID Trust-Boundary Test

Black-box counterpart to the **source** audit in `skill_ref('code-audit-languages', 'classic-asp-vbscript')`. Use when only the running site is available: proves, with a **harmless object construction**, whether request data selects the COM class the server instantiates, and stops there.

## Step 1 — Is it classic ASP, and is object construction reachable?

- Pages end `.asp`/`.inc`; `Server: Microsoft-IIS/…`; session cookie `ASPSESSIONID<random>=`; `global.asa`; error pages in the style `Microsoft VBScript runtime error '800a…'` or `Server object error 'ASP 0177 : 800401f3'` (these may be disabled by custom errors).
- Parameters that look like they choose a component or driver: `?obj=`, `?type=`, `?class=`, `?provider=`, `?driver=`, `?engine=`, `?parser=`, `?format=xml|json|csv`, `?db=`, `?mailer=`, `?upload=`, hidden form fields holding names such as `Scripting.Dictionary`, `ADODB.Connection`, `MSXML2.*`, `Persits.*`/`CDO.*`/`JMail.*` (third-party components that the target app installs), or values stored in a settings table the user can edit.

## Step 2 — Differential on the class name (no side effects)

The **error text distinguishes three states** without running any method:

| Response to the class name you send | Meaning |
|---|---|
| Page works / expected output | ProgID resolved and constructed |
| `Server object error 'ASP 0177 : 800401f3' Server.CreateObject Failed` or "Invalid class string" | the value reached `Server.CreateObject`/`CreateObject` and no such ProgID is registered |
| `Microsoft VBScript runtime error '800a01ad' ActiveX component can't create object: '<name>'` (VBScript error 429) | the name reached `CreateObject` and the class exists but cannot be created in this context (permissions, bitness) |

Procedure, one request each, own session, no loops:
1. Baseline with the application's own legitimate value.
2. **Control**: a syntactically valid but unregistered ProgID, e.g. `No.Such.Progid`. A `800401f3`/ASP 0177 error (or an error that **quotes your string**) shows the value is used as a class name. No change at all means the value is not the sink.
3. **Harmless construction**: send a ProgID with no side effect on construction and a benign readable result, such as `Scripting.Dictionary` (`.Count` = 0), `MSXML2.DOMDocument` or `ADODB.Recordset`. If the page proceeds and any visible behaviour changes versus the control, the attacker-chosen class was instantiated. **This is the trust-boundary proof.** Stop here; do not call methods on it that the app did not call already.
4. Record the exact bytes, the three responses and the page's later behaviour (the app's follow-on code often calls a method name that the substituted object lacks, which yields `800a01b6` "Object doesn't support this property or method" — that error is *additional* evidence that your object was constructed, because the failing call is the app's).

## Step 3 — Bounded impact assessment (approval first)

Impact depends on **which classes are registered** and the app-pool identity:
- At most **two or three existence checks** with names that matter to severity (for example `Scripting.FileSystemObject`, `WScript.Shell`) using only the error-state differential above (a created object vs `800401f3`); do not invoke their methods. State in the finding that the class is *constructible*, and that exploitation would require calling attacker-controlled methods, which is excluded from this test.
- If the app passes **method or property names** from the request (`CallByName`, `Eval`, `Execute`, `ExecuteGlobal`, `Server.Execute`/`Server.Transfer(Request(...))`) the construction proof upgrades to code-injection/inclusion: prove with arithmetic only (`1337*1`) via `Eval`, and treat command or file operations as a gated, separately approved step (`skill_ref('web-injection-other', 'code-ssi-jndi')` for the SSI/exec shapes; `skill_ref('windows-host-methodology', 'windows-privesc')` only after authorized host access).
- **Connection-string injection** (user input inside an ADO `Provider=…;Data Source=…` string): a harmless proof is an error or timing difference from a bogus `Data Source`; pointing it at a listener you host is outbound traffic that can leak the app identity's NTLM challenge, so it is gated like SSRF (`skill_ref('web-injection-ssrf', 'detection-vectors')`).

## Negative controls and false positives

- The value is checked against a fixed list (valid names accepted, others show a custom "unknown type" message rather than `800401f3`): not exploitable; record the allow-list behaviour.
- The name is concatenated into **output** (a label) but never into `CreateObject`: the "quoted string" in the error comes from an `Err.Description`; the harmless-construction step (changed behaviour with `Scripting.Dictionary`) separates the two.
- The component exists on a **different** server than the web server (remote DCOM) or a wrapper component filters the name: the control/construct responses will not differ.

## Evidence and cleanup

Evidence: request/response pairs for baseline, control and harmless construct, the error codes, and the page behaviour difference. Cleanup: none expected (no object method was invoked, nothing written). If a settings-table value was edited to drive the test, restore it and record it as a state change.

## Completion

Reported as "attacker-controlled COM ProgID reaches `CreateObject`" with the constructed class, the control response, the identity/permission unknowns, and the source-audit cross-reference for the sink (`skill_ref('code-audit-languages', 'classic-asp-vbscript')`) when code is available.
