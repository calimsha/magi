
# Code Audit Source-to-Live Routing — the Hand-Off to Live Testing and the Classic ASP COM Boundary

Scope/ROE and severity caveats: see `code-audit-methodology`.

A source finding is a claim about a tree. **Whether it is also true of a running system is a
scope decision and a fingerprint question**, and where its proof is taken is the spine's boundary. What is not
proved live is handed over in a form the live skills can act on: what the source proves and what confirming
live would take.

## Scope

- The routing rule and the hand-off block
- Classic ASP: the COM boundary — static pointers, what can and cannot be verified, live routing
- Calibration and completion for the hand-off and the COM boundary
- Framework secrets (what each signs or encrypts, the local proof, the live skill) and a key you found (placeholder or real, the credential rule) → `references/framework-secrets.md`

## 1. The routing rule

1. **Trace first.** A hand-off or a live request carries a traced finding, not a hunch.
2. **Scope decides**, from the rules of engagement and the scope: is a host running this code in scope, and is
   testing this class on it authorized? With the target in scope, a traced finding goes live at once, with no
   local PoC or version matrix first, unless the spine keeps its proof on a local instance. With the target
   out of scope, or a brief that names none, write the hand-off block and send nothing.
3. **Fingerprint before firing.** Whether the live system runs the audited build is a read-only question
   (response headers, a version endpoint, a hash of a static asset compared with the same asset in the tree or
   a local build, a build id in the page). Run it only when the scope allows traffic to that host, and record
   the result as *same build / different build / unknown*. A match lifts no gate.
4. **Send the differentiating probe, not the exploit.** The first live request is the *negative-control-shaped*
   one that is harmless and informative (the request whose answer differs between the vulnerable and fixed
   build). Anything that changes state or starts a process waits for the class skill's gates.
5. **A credential is not a probe.** A live secret found in source goes to the credential rule in
   `references/framework-secrets.md` ("A key you found") and `references/secrets-history.md`; it is not used to "confirm" anything.

**The hand-off block** (written into the finding draft; it is the whole message a live skill needs):

```
HAND-OFF  finding: <id>   class: <web-session|web-injection-deserialization|...>
audited build: <repo@commit, version>   fingerprint to compare: <asset path + sha256 | header | endpoint>
entry point: <method path, auth level>   precondition: <the secret/state the exploit needs>
local proof: <evidence file or none>   negative control: <what differs>   differentiating probe: <request>
destructive?: <no | what changes>   scope needed: <host class, authorization sentence>
```

Route by class: `web-session` (cookie/JWT forging, `skill_ref('web-session', 'tokens-hsts')`,
`skill_ref('web-session', 'cookies-fixation')`), `web-injection-deserialization` (signed-payload RCE, per-language
references there), `web-authz` (IDOR, OAuth, SAML), `web-config` (`.env`, actuator, debug pages,
`skill_ref('web-config', 'files-admin')`), `web-injection-sqli`/`-other`/`-xml`/`web-xss` by sink. Currency of
the product's public advisories: the handler's `cve` helper (`skill="cve-research"`).

## 2. Classic ASP: the COM boundary

Classic ASP pages call into compiled components through `Server.CreateObject("ProgID")`, `CreateObject`,
`<object runat="server">` in `global.asa`, and `Server.Execute`/`Transfer` to other pages. The source shows the
**call site and its arguments**; the component's own handling of those arguments is code you may not hold.

**Static census.**

```bash
rg -n --no-heading -i 'CreateObject\s*\(|Server\.CreateObject|<object[^>]+(progid|classid)|GetObject\s*\(' \
  /workspace/<name> --glob '*.{asp,inc,asa,vbs,wsc}'
rg -n --no-heading -i 'Scripting\.FileSystemObject|WScript\.Shell|Shell\.Application|ADODB\.|MSXML2|Microsoft\.XMLDOM|CDO\.|Persits|ASPUpload|Chilkat' \
  /workspace/<name> --glob '*.{asp,inc,asa,vbs,wsc}'
```

Classify each ProgID, and record each non-stock one as a map fact
(`record_map(components=[{"component": "<path>", "facts": ["com-boundary=<ProgID> args-from-request=<yes|no>"]}])`):

| Class | Examples | What the audit does |
|---|---|---|
| Stock, low risk with fixed arguments | `Scripting.Dictionary`, `ADODB.Connection` (parameterized) | check the arguments (`skill_ref('code-audit-languages', 'classic-asp-vbscript')`: SQL wrapper, path helpers) |
| Stock, powerful | `Scripting.FileSystemObject`, `WScript.Shell`, `Shell.Application`, `ADODB.Stream`, `MSXML2.ServerXMLHTTP` | rank by who controls the argument: a path, a command, a URL from the request is the sink |
| Third-party or in-house component | `Acme.Billing`, `Persits.Upload`, vendor mailers | the call site is reviewable; the component body is the boundary |
| Name from data | `CreateObject(rs("class"))` | `skill_ref('code-audit-languages', 'classic-asp-vbscript')`: who writes the name |

**What the tree may hold for a custom component:** a `.wsc` (Windows Script Component) is **XML plus script,
readable source**; `.dll`/`.ocx`/`.tlb` are binaries; `.reg`, installer scripts and `regsvr32` lines map a
ProgID to a CLSID and a DLL path; a `.tlb`/IDL lists method names and argument types (the component's interface
without its code). Read those first: the interface tells you what the call site can pass.

**Reading a binary component.** `radare2` and Ghidra (`code-audit-methodology` Tooling) disassemble a
native COM DLL; a .NET assembly exposed to COM is IL that those tools read poorly and `jadx` does not read at
all (it decompiles Java/Android). Decompile only with a tool `command -v` finds in the pod; otherwise list the
exported method names (`strings`, `r2 -qc iz`) and write in the audit that static coverage **ended at the COM
boundary**, naming the ProgIDs that receive request data. That sentence is a result.

**A local instance of classic ASP.** The engine is IIS's ASP, which needs Windows, and the component has to
be registered there. A Linux pod cannot run it, and no emulator is assumed: unless the brief names an
operator-provided Windows host for the audit or a live target in scope, the PoC's fidelity is `none` for ASP
behaviour and the finding stands unverified with the missing piece stated (`references/poc-bar-sweep-recording.md`, the PoC bar). The
marker-style confirmations in `skill_ref('code-audit-languages', 'classic-asp-vbscript')` are written for such a local Windows instance.

**Live routing.** A classic ASP finding becomes live only through the section-1 rule. Fingerprint first
(read-only: the `.asp` extension surface, `Server: Microsoft-IIS/x`, `X-Powered-By: ASP.NET`, an asset or include
hash if `.inc` files are served as text), then the class skill. Impact turns on the process identity: the
application pool identity or `IUSR`, the component's DCOM identity, whether `Server.CreateObject` can reach
`WScript.Shell`, `AspEnableParentPaths`, and secrets in `global.asa` (`Application_OnStart` connection
strings). Read them from the tree and the installer scripts; state which you could not see.

## 3. Calibration and completion

- **Calibration.** Plant `CreateObject("WScript.Shell")` and `CreateObject(Request("c"))` in a scratch `.asp`
  and confirm the census lists both. For secrets: `references/framework-secrets.md`.
- **Caller-side evidence.** For COM, the call site, the arguments with their origin, and the ProgID's class from
  the table.
- **Completion.** Every non-stock ProgID has a map fact and a statement of how far static coverage went; every
  claim that might apply to a live system has a hand-off block with `scope needed` filled, or is marked as
  source-only; every framework secret in the tree is closed by the completion criterion of `references/framework-secrets.md`.

## Next steps

- The credential rule and history mining → `references/secrets-history.md`
- Framework secrets and a key you found → `references/framework-secrets.md`
- Token and signature verification a secret feeds → `references/crypto-token-validation.md`
- Per-framework configuration → `references/framework-checks.md`; session cookies → `references/session-csrf-review.md`
- Classic ASP sinks and census → `skill_ref('code-audit-languages', 'classic-asp-vbscript')`
- Live classes → `web-session`, `web-injection-deserialization`, `web-config`, `web-authz`
