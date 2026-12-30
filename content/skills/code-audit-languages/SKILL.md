---
name: code-audit-languages
description: "Entry points, sinks and analysers per language in source: Python, Java, PHP, Node, Go, .NET, Ruby, Rust, C/C++, classic ASP, Swift, Dart. Use once code-audit-methodology has pinned the tree and the census names its languages: open each first-party language's reference, map its entry points, run its sink sweep, and state which analysers could not run."
cwe: [CWE-22, CWE-78, CWE-79, CWE-89, CWE-94, CWE-134, CWE-190, CWE-306, CWE-327, CWE-362, CWE-416, CWE-434, CWE-476, CWE-502, CWE-611, CWE-639, CWE-770, CWE-787, CWE-915, CWE-917, CWE-918, CWE-1321, CWE-1333, CWE-1336]
---

# Code Audit Languages — Picking the Language Reference

The per-language half of `code-audit-methodology`. That skill carries the engagement rules, the method
(model the framework, calibrate, triage, map enforcement, verify dynamically, build the version matrix) and the
routing; each reference here carries one stack's **entry-point declarations, sink catalogue, footguns and
analyser notes**. Exploiting a confirmed sink is the class's own `web-*` skill.

## Pick the reference

1. Read the languages from the map: the `map.json` component language facts and the `cloc` census from
   `skill_ref('code-audit-methodology', 'intake-provenance')`. One reference per language that holds
   first-party code; a polyglot tree opens each, the one carrying the entry points first.
2. Match the language to its row below and open it: `skill_ref('code-audit-languages', '<ref>')`.
3. Take the entry-point declarations from its table into the census (`gate_census`, `rg`), then the sink sweep,
   then the analyser section for what is installed. A framework the table marks unmodelled returns to
   `skill_ref('code-audit-methodology', 'framework-modeling')` before any zero is believed.
4. Android, Kotlin app code and iOS/Flutter source share `mobile-native-source`; a built `.ipa`/`.apk` without
   source is `skill_load('mobile-methodology')`.

| Language | Reference | Entry points it inventories | Distinct emphasis |
|---|---|---|---|
| Python | `lang-python` | Django/Flask/FastAPI/Starlette/Tornado routes, GraphQL resolvers, gRPC servicers, Celery/RQ tasks | `pickle`/`eval`/`yaml`/`subprocess`; bandit, semgrep, CodeQL |
| Java / Kotlin / Scala | `lang-java-jvm` | Spring MVC/WebFlux, JAX-RS, servlets, Struts/JSF, Kafka/JMS listeners, actuator, Android components | build-traced CodeQL database; deserialization, EL/SpEL, JNDI |
| PHP | `lang-php` | `routes/*.php`, Symfony routes, WordPress hooks, Drupal, every web-root `.php` file | type juggling, variable functions, includes, `unserialize` POP chains |
| Node / TypeScript | `lang-node-ts` | Express/Koa/Fastify/Nest routes, Next.js API and server actions, Socket.io, serverless | prototype pollution, `child_process`, `vm`, server versus client sinks |
| Go | `lang-go` | `net/http`, chi/gorilla/Gin/Echo, gRPC, Lambda | template split, `exec`, path traversal, SSRF, nil/zero-value traps |
| .NET / C# | `lang-dotnet` | MVC/Web API, minimal APIs, Razor Pages, SignalR, WCF/`.asmx`, Web Forms, Azure Functions | `BinaryFormatter`, ViewState, model binding, Razor |
| Ruby / Rails | `lang-ruby` | `config/routes.rb`, ActionCable, Sinatra/Grape, Sidekiq workers, Rack | `Marshal`/YAML, `send`/`constantize`, mass assignment, brakeman |
| Rust | `lang-rust` | axum, actix-web, rocket, warp, tonic/hyper, lambda | `unsafe` inventory, `PathBuf::join`, panic-as-DoS, cargo-audit |
| C / C++ | `lang-c-cpp` | every parser of untrusted bytes: file, network, IPC | memory safety, integer overflow, format strings; fuzzing beats reading |
| Classic ASP / VBScript | `classic-asp-vbscript` | every `.asp` under the web root, `.inc` fragments, `global.asa` | `Execute`/`Eval`/`GetRef`, `CreateObject` on data, idiom-versus-write-sink census |
| Swift / Objective-C / Dart / Kotlin app code | `mobile-native-source` | URL schemes, universal links, channels, bridges, exported components | what the analysers cannot cover; what to claim |

## Shapes every language shares

**A batch file behind an argument array.** The assumption "no shell, so no injection" fails on
Windows: a `.bat`/`.cmd` target is run by `cmd.exe`, which parses the line by other rules than the
runtime escapes for, and a bare name can resolve to one (Go searches `PATHEXT`). The runtime decides:
a current Python, Go, Ruby, Erlang or Java release still
passes the argument; since April 2024 Node refuses a batch target without `shell` (`EINVAL`), Rust
(1.77.2) escapes it or returns `InvalidInput`, and PHP patched its escaping. Where: request data in the arguments of `exec.Command`, `subprocess`,
`ProcessBuilder`, `spawn`, `Command::new` naming a batch file or a bare command. Test on a Windows host
you control (without one, report the trace and the runtime version): `test.bat` holding `@echo off`,
then Go ``exec.Command(`.\test.bat`, `"&echo MARKER`).Output()``, control `hello`. Proof: `MARKER` in
the output. Not it: an `.exe` target; a runtime that refuses the call. Live side:
`skill_ref('web-injection-other', 'file-command-injection')`.

**A decoded value copied into the upstream request.** The assumption "the backend reads the request
the proxy framed" fails when `%0d%0a` is decoded into a line or header the proxy sends on: one added
framing header desyncs the two. Where, in proxy configs and outbound-request code:
`rg -n '(proxy_pass|proxy_set_header).*\$(uri|document_uri|[0-9])'` (nginx decodes `$uri`, and a
capture taken from it, before use), and header values built from input by a client that does not
reject CR/LF. Test on a local replica:
`curl --path-as-is -i 'http://127.0.0.1:<port>/%20HTTP/13.37%0d%0aX:%20x'`. Proof: the injected header
in the backend's log, or its `505` for the version, where `/` alone gives neither. Not it:
`$request_uri`, which stays encoded; CRLF into a *response* header is splitting. Live test and gates:
`skill_ref('web-injection-http', 'crlf-splitting')`.

## A language with no reference

Smart contracts, on-chain programs and circuits (`.sol`, `foundry.toml`, `Anchor.toml`, Circom) → `skill_load('web3-methodology')`.

Groovy and Jenkinsfiles, PowerShell, Perl, Elixir/Erlang, Lua and shell start from the nearest reference: Groovy sinks are the JVM's (`lang-java-jvm`) and pipeline trust is
`skill_ref('cicd-methodology', 'jenkins')`. The rest get an `rg` sweep of the language's eval,
process-spawn, file, deserialization and network primitives, the framework's route declarations for the
entry-point census, and a semgrep rule only after it fires on a seeded fixture
(`skill_ref('code-audit-methodology', 'model-packaging-calibration')`, the calibration harness). Say in the
write-up that no taint analysis covered them; a zero from an uncalibrated rule is not clean.

## Completion

Every language the census reports as first-party code has had its reference opened and its outcome recorded in
the map: the entry points found, the sink classes swept, and the analysers that ran or could not (`command -v`
result, with the prerequisite handed back). A language whose analyser did not run, or whose rule was never
calibrated on a seeded positive, is reported as covered by review only. Return to
`skill_load('code-audit-methodology')` for the next step of the audit order.
