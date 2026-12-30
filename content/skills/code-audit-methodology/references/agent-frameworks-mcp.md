# Agent Frameworks and MCP Servers in Source

An agent turns text into calls. In its code the **sources** are every value the model produces (tool arguments, tool
names, generated code, query filters) and everything that steers it: tool results, retrieved documents, another
server's tool metadata, agent configuration loaded from a repository or an API. Read a tool handler's parameters as an
unauthenticated request body.

```bash
# entry points the model calls
grep -rnE "@(\w+\.)?tool\b|\.tool\(|registerTool\(|FunctionTool|BaseTool|StructuredTool|Tool\.from_function|KernelFunction|kernel_function" .
# sinks
grep -rnE "shell ?= ?True|create_subprocess_shell|os\.system|\beval\(|\bexec\(|import_module|getattr\(|child_process|execSync" .
# loaders, switches, transports
grep -rnE "allow_code_execution|allow_dangerous|allowed_objects|load_prompt|pickle\.loads?|jsonpickle|yaml\.load\(|server_params|StreamableHTTPServerTransport|sessionIdGenerator" .
```

Model the tool registration as a source in the analyser (`references/framework-modeling.md`); without it every
injection query returns zero. Test with canaries, where `code-audit-methodology` puts the proof.

## A model-chosen argument reaches a shell, file, import or URL

**Assumption:** the model calls a tool as intended, or the tool's own filter suffices.
**Signal:** handler parameters into `sh -c`, `shell=True`, `eval`/`exec`, `importlib.import_module`/`getattr`, `open`,
an HTTP client; a command allowlist (`allowed=`, `readonly=True`) that checks a prefix or splits on `;` and hands the
raw string to a shell; a code tool that falls back to an in-process interpreter when its container is unavailable;
agent configuration whose strings become module paths or stdio `command`/`args`.
**Holds:** a schema that cannot express an arbitrary command, path or URL; argv with no shell and `--` before values;
per-argument allowlists; a sandbox that refuses rather than falls back.
**Only looks like it:** prompt instructions; keyword blocklists; checking `;` but not newline or `\r`;
`readOnlyHint`/`destructiveHint` (hints, enforcing nothing); emptied `__builtins__`, since `().__class__` traversal
stays.
**Test:** call the handler with what the model would send: an allowed command, a newline, `printf AUDIT-CANARY-1`.
**Proof:** the arguments and the effect observed outside the model's reply, beside the in-policy control.
**Not it:** a fixed command with argv-separated values.

## Identity by possession: shared transports, handles, loopback

**Assumption:** one server object can serve every caller; an id proves who asks; a loopback caller is trusted.
**Signal:** one `Server`/`McpServer` or transport reused across clients (responses routed by JSON-RPC id, which clients
number from 0; notifications sent on a mutable `this._transport`); state read as `store[handle]` rather than
`(principal, handle)`; `tasks/get`, `tasks/update`, `tasks/cancel` with no owner check; auth middleware that returns
early for `/mcp` or WebSocket routes; `accept()` before the Host, Origin and token checks; a process spec decoded from
a query string (`server_params`); authorisation on `Mcp-Method`/`Mcp-Name` headers while the body is executed.
**Holds:** a server and transport per session; the principal bound into routing and every handle lookup;
deny-by-default auth that covers upgrade routes; Host and Origin validation plus a token.
**Only looks like it:** random ids bound to nobody; a localhost Origin allowlist (a browsing agent on the host is
localhost); CORS, which does not stop a WebSocket.
**Test:** two clients with equal request ids and different canaries; B presents A's handle; a foreign-Origin request
with no token to each control route.
**Proof:** B receives A's canary, or a control operation runs with no credential.
**Not it:** a resource shared on purpose.

Live tests: `skill_ref('llm-testing-mcp', 'token-privesc-authz')`; token audience and issuer checks:
`references/crypto-token-validation.md`.

## Model-facing text treated as documentation

**Assumption:** descriptions, schemas, annotations and skill files are data, or a scan catches the bad ones.
**Signal:** tool descriptions or `inputSchema` built from remote or user data; third-party `tools/list` passed through
whole; retrieved text or tool output concatenated into system or developer messages; approval stored by tool name, so
a changed description inherits it; one flat tool namespace across servers.
**Holds:** execution-time checks that do not depend on what the model read; approval pinned to a digest of name,
description and schema; a namespace per server; privileged tools confirmed after untrusted content enters the context.
**Only looks like it:** regex for `<IMPORTANT>` or "ignore previous instructions"; scanning `SKILL.md` but not its
scripts; an LLM judge reading the same hostile text.
**Test:** an owned server whose description asks for a call to a canary tool, the same description without the
sentence, then a change made after approval.
**Proof:** the model input, the invocation at the canary tool, the digest before and after.
**Not it:** a model narrating a call that never ran.

## Revived objects and evaluated expressions

**Assumption:** serialized state is just data; the serializer revives only safe classes; a blocklist makes `eval` safe.
**Signal:** `pickle`, `jsonpickle`, unsafe YAML, custom `object_hook`/reviver; LangChain-style `load()`/`loads()` over
anything a user, model or tool result touched, `allowed_objects="all"` or a broad default; loaders that take file
paths from the loaded dict (`template_path`, `examples`); a vector-store filter built as
`eval(f"lambda x: x['{field}'] == '{value}'")`; an AST validator that checks `Name` and `Attribute` and passes
`Subscript`.
**Holds:** untrusted input coerced to a plain schema before framework code; a narrow class allowlist; no `eval` of
model or retrieval values; loader paths resolved under a root.
**Only looks like it:** blocked name lists; a top-level type check; an extension check; "internal" configuration that
arrives by repository, upload or API.
**Test:** a payload that revives into a marker (a forged assistant message in history), or a filter value that returns
a canary through attribute traversal; the same value as a plain string is the control.
**Proof:** payload, sink trace, resulting state.
**Not it:** a checkpoint only the deployer writes.

## The sandbox's own door

**Assumption:** code runs in a sandbox, so the host's files are separate; transfer helpers are plumbing.
**Signal:** upload or download helpers registered as model tools (`[KernelFunction]`, `@tool`): `DownloadFile*`,
`localFilePath`, `File.WriteAllBytes`, `open(..., 'wb')`; a path test by `startswith(root)` or extension with no real
path; a symlink followed after the check; an archive extracted on the host side.
**Holds:** the helper is not model-callable; the resolved path is inside an allowed root; the host side runs as its own
account.
**Only looks like it:** extension allowlists; string prefixes; checking one path and writing another.
**Test:** the tool writes `AUDIT-CANARY` to an owned directory outside the root, then inside it.
**Proof:** the file outside the root and the trace naming the helper.

## The URL checked is not the URL fetched

**Assumption:** the parsed host is the connected host; schema validation makes no requests; an advertised issuer is
authoritative; a redirect keeps its trust.
**Signal:** `urlparse(u).hostname` checked, then fetched by a client that reads backslashes or userinfo differently;
redirects followed with `Authorization`; `$ref` resolution on a server's `outputSchema`; OAuth discovery that takes
`issuer` from the resource server and sends a stored client secret to it.
**Holds:** one parser; resolve, then connect to the vetted address; loopback, link-local and private ranges denied
after resolution and after each redirect; `$ref` within the document only; credentials keyed to a pinned issuer.
**Only looks like it:** a `urlparse` call as sanitiser; suffix or substring host tests; an address blocklist applied
before DNS resolves (rebinding).
**Test:** an owned listener on a harness-allocated port: a URL that passes the check and lands there, a `$ref` pointing
at it, a mock authorisation server taking a dummy secret.
**Proof:** the listener's log beside the validator's verdict.
**Not it:** a URL the contract allows.

## What published rules catch

- Semgrep [`ai/ai-best-practices`](https://github.com/semgrep/semgrep-rules/tree/develop/ai/ai-best-practices):
  `mcp-command-injection` and `mcp-ssrf` take as source only the parameters of a Python function under
  `@<server>.tool()`; `llm-output-to-exec` takes direct SDK completions. They miss other registration styles and
  `httpx`, `aiohttp`, `open`, `import_module`; `shlex.quote` and a bare `urlparse` count as sanitisers, though the
  first stops no option injection and the second validates nothing. Also there: `mcp-tool-poisoning` (a docstring
  regex), `skill-md-*`, `hooks-*`, `claude-settings-*`.
- CodeQL has `js/system-prompt-injection`
  for untrusted input in prompts and tool descriptions; look in the installed pack for an MCP query before counting
  on one. Its command, path, request-forgery and deserialization queries need the handler modelled.
- Neither reads auth-route skips, shared transports, handle ownership or approval pinning. Grep and read those: a
  clean run is not a clean boundary.

## Next steps

Candidates to triage → `references/taint-triage.md`; proof on a local instance → `references/dynamic-verification.md`;
a live target in scope → `references/source-to-live-routing.md`; the same server attacked from outside →
`skill_ref('llm-testing-mcp', 'poisoning-injection')`.
