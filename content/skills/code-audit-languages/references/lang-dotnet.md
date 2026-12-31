
# Code Audit — .NET / C#

Scope/ROE and severity caveats: see `code-audit-methodology`.

File-specific: like the JVM, CodeQL's C# extractor is build-traced, so the project must build. `dotnet` on the pod's
`PATH` is the `toolchain-dotnet` install: an SDK 10 under its own root, with no older SDK or runtime. Read the
repository's `global.json` first: one that pins an older SDK without a `rollForward` reaching 10 fails to resolve an
SDK, and is a prerequisite to hand back. A project that targets an older .NET may build with SDK 10, but its binaries
and tests need their runtime; `DOTNET_ROLL_FORWARD=Major` is an attempt on .NET 10's runtime, not a guarantee. A
legacy .NET Framework project that only builds under MSBuild on Windows may not build at all: plan for it early.

## Entry points

| Framework | Declaration to grep | Modelled by stock CodeQL |
|---|---|---|
| ASP.NET Core MVC / Web API | `[ApiController]`, `[Route]`, `[HttpGet/Post]`, controller actions | yes |
| Minimal APIs | `app.MapGet/MapPost/MapMethods` | mostly |
| Razor Pages | `OnGet`/`OnPost` handlers, `.cshtml.cs` | mostly |
| Blazor Server | `[Parameter]`, hub methods | partly |
| SignalR | `Hub` method names — invokable by any connected client | partly |
| WCF / .asmx | `[OperationContract]`, `[WebMethod]` | partly |
| Web Forms | `Page_Load`, event handlers, ViewState | partly |
| Azure Functions | `[FunctionName]`, `HttpTrigger` | partly |

Sources: route/query/form/header binding via `[FromQuery]`/`[FromBody]`/`[FromRoute]`/
`[FromForm]`/`[FromHeader]`, `Request.Query/Form/Headers/Cookies/Body`,
`HttpContext.User` claims that came from a token you have not verified, SignalR hub
arguments, and deserialized message-queue payloads.

**SignalR hub methods are public endpoints.** They read like internal service methods and
are callable by any client that can connect; `[Authorize]` on the hub or the method is
the only thing between them and anonymous callers.

Hub methods, gRPC methods and Blazor circuits authenticate the
*connection* once and then serve many operations over it, so the per-operation checks are
what to read (`skill_ref('code-audit-methodology', 'entrypoints-rpc-realtime')`). Azure Functions on a queue or timer
trigger have no caller at all (`skill_ref('code-audit-methodology', 'entrypoints-async-operational')`).

## Sink catalogue

**Deserialization** — `BinaryFormatter` (unsafe by design; obsolete and removed in
recent .NET, still present in legacy trees), `SoapFormatter`, `NetDataContractSerializer`,
`LosFormatter`, `ObjectStateFormatter`, `JavaScriptSerializer` with a
`SimpleTypeResolver`, `Json.NET` with `TypeNameHandling` set to anything but `None`,
`XmlSerializer` with an attacker-controlled type, `fastJSON`/`Nancy` legacy paths.
`TypeNameHandling.All` on an endpoint taking untrusted JSON is RCE.
→ `web-injection-deserialization`

**ViewState** — Web Forms `__VIEWSTATE` with MAC validation disabled
(`enableViewStateMac="false"`), or with a machine key leaked from a config file. A known
machine key is remote code execution.
→ `web-injection-deserialization`

**SQL** — `SqlCommand` with a concatenated `CommandText`, `string.Format`/interpolated
strings into SQL, EF Core `FromSqlRaw`/`ExecuteSqlRaw` (versus the interpolated `FromSql`
overload, which parameterizes), Dapper with `$"..."` rather than parameters.
→ `web-injection-sqli`

**Command** — `Process.Start` with `UseShellExecute = true` and a combined argument
string; `ProcessStartInfo.Arguments` built by concatenation (use `ArgumentList`).
→ `web-injection-other`

**Path traversal** — `Path.Combine(base, userInput)` — **an absolute second argument
discards the base**, the same trap as Python's `os.path.join`; `File.*`,
`PhysicalFile`, `Directory.GetFiles`, zip extraction via `ZipFile.ExtractToDirectory`
(fixed in newer .NET, still exploitable in old trees).
→ `web-authz`

**XXE** — `XmlDocument`/`XmlTextReader` with a non-null `XmlResolver` (older .NET
defaults are unsafe), `XmlReaderSettings.DtdProcessing = Parse`, `XslCompiledTransform`
with document/script enabled.
→ `web-injection-xml`

**SSRF** — `HttpClient`, `WebClient`, `WebRequest.Create` with a caller-supplied URI;
also `XmlResolver` and `XslCompiledTransform`, which fetch.
→ `web-injection-ssrf`

**XSS / Razor** — `@Html.Raw`, `HtmlString`, `MvcHtmlString`, `<%= %>` in Web Forms,
`JsonSerializer` output written into a `<script>` block. Razor `@` encodes by default,
so the sink is the explicit raw assertion.
→ `web-xss`

**Code execution** — `Assembly.Load`/`LoadFrom` with a caller-influenced path,
`Activator.CreateInstance` on a caller-named type, `CSharpCodeProvider`/Roslyn compiling
a supplied string, `Type.GetType(userInput)`. In a .NET Framework site, the request path itself, where
`<httpRuntime targetFramework>` is absent or below 4.6.2: `skill_ref('web-injection-other', 'aspnet-path-compilation')`.
→ `web-injection-other`

**Authorization** — `[Authorize]`/`[AllowAnonymous]` per controller and per action, and
whether a global filter is registered; endpoint-routing `RequireAuthorization()`;
`[ValidateAntiForgeryToken]` presence on state-changing actions.
→ `web-authz`

The CSRF half is its own procedure: `AddControllers` does not enable antiforgery tokens while
`AddControllersWithViews` does, minimal-API form endpoints need `UseAntiforgery()`, JSON endpoints on cookie
auth need an explicit defence (`skill_ref('code-audit-methodology', 'session-csrf-review')`). Pipeline order, the missing-fallback-policy
anonymous default, `RequireClaim` without values and `web.config` `<authorization>` ordering:
`skill_ref('code-audit-methodology', 'framework-checks-rails-aspnet-node')`. `TokenValidationParameters` and `JwtSecurityTokenHandler.ReadJwtToken`:
`skill_ref('code-audit-methodology', 'crypto-token-validation')`.

## .NET footguns

**Model binding over-posting.** A model bound directly from the request binds every
public settable property, including `IsAdmin`, `Role` or navigation properties.
`[Bind(Include=...)]`, a view model, or `TryUpdateModel` with an allowlist is the fix;
its absence is the finding.
→ `web-injection-other`

**Case-insensitive and culture-sensitive comparison.** `ToLower()`/`Equals` without
`StringComparison.Ordinal` is culture-dependent — the Turkish dotless-i problem turns an
allowlist check into a bypass on a machine with the wrong culture.

**`==` on secrets.** Use `CryptographicOperations.FixedTimeEquals`.

**Configuration in the tree.** `web.config`/`appsettings.json` with a machine key,
connection string, or `customErrors="Off"` — the last one turning every exception into
a stack trace for the caller.
→ `web-error-handling`, `web-config`

A literal `<machineKey>` or a committed Data Protection key ring is a forge capability, not just a secret in
a file: `skill_ref('code-audit-methodology', 'framework-secrets')`.

**Legacy request validation.** ASP.NET's built-in `ValidateRequest` is not an XSS
control and is frequently disabled (`validateRequest="false"`); its presence should not
count as mitigation in your severity.

## Analysers

If CodeQL is missing, hand back the prerequisite, continue Semgrep/manual review and record the coverage gap.

- **`codeql`** (operator-provisioned: check `command -v codeql`) — C# is build-traced:
  `--command='dotnet build /p:UseSharedCompilation=false'`. Stock query suite:
  `codeql/csharp-queries:codeql-suites/csharp-security-extended.qls`.
  If the project needs Windows-only MSBuild, say so and fall
  back to semgrep rather than reporting a clean.
- **`semgrep`** (installed) — no build needed; the right tool for attribute-presence
  questions (`[Authorize]` missing, `TypeNameHandling` set) and for decompiled sources.
- Optional: `security-code-scan` (Roslyn analyzer, integrates into the build),
  `dotnet list package --vulnerable` for dependency CVEs (no install needed).

## Next steps

- The project will not build, or the framework is in-house → `skill_ref('code-audit-methodology', 'framework-modeling')`
- Triaging a `csharp-security-extended` run → `skill_ref('code-audit-methodology', 'taint-triage')`
- Proving a ViewState or `TypeNameHandling` finding → `skill_ref('code-audit-methodology', 'dynamic-verification')`
- The entry point is a SignalR hub or gRPC method → `skill_ref('code-audit-methodology', 'entrypoints-rpc-realtime')`; an Azure Function on a queue/timer trigger → `skill_ref('code-audit-methodology', 'entrypoints-async-operational')`
- `IFormFile.FileName`, `MultipartBodyLengthLimit`, `MaxRequestBodySize` → `skill_ref('code-audit-methodology', 'upload-pipelines')`; `UseDeveloperExceptionPage`, `customErrors`, `elmah.axd` → `skill_ref('code-audit-methodology', 'error-handling-logging')`; `static` mutable state, EF concurrency tokens → `skill_ref('code-audit-methodology', 'resource-exhaustion')`, `skill_ref('code-audit-methodology', 'concurrency-races')`
- Exploitation: `web-injection-deserialization` (incl. ViewState and ysoserial.net), `web-injection-sqli`
