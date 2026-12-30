---
name: web-injection-ssti
description: "Test server-side template injection with engine identification, blind oracles, option injection and language-specific exploitation. OWASP WSTG Server-Side Template Injection testing (WSTG-INPV-18) — detecting template evaluation in plaintext vs code context, the engine-identification probe matrix, blind-SSTI oracles (error/timing/OOB), the compiled-template option-injection sub-class (EJS outputFunctionName, CVE-2022-29078), and per-engine RCE gadgets across Python (Jinja2/Mako/Tornado), Ruby (ERB/Slim), PHP (Twig/Smarty), Java/JVM (Freemarker/Velocity/Thymeleaf-SpringEL), .NET (Razor), Node (EJS/Handlebars/Pug/Nunjucks/lodash), and Go (the methods the app passes in decide the impact, from info-leak to a file-read chain). Covers the SSTI↔XSS, SSTI↔deserialization, and SSTI↔CSTI boundaries. Use whenever user input reaches a server-side template engine before rendering — distinct from reflected/DOM XSS and client-side template injection."
cwe: [CWE-1336]
---

# Web SSTI — Server-Side Template Injection

SSTI is user input embedded into a template **before rendering** — the input becomes part of the template *source/expression*, not just a value slot — so on most engines it reaches **code execution**, not merely markup injection. Confirm scope before RCE payloads: a template engine reaching `Runtime.exec`/`os.popen`/`Process.Start` is real command execution.

## What SSTI is *not* — the boundaries

- **XSS** (`web-xss`) — input reflected into *rendered output* is XSS; SSTI is input into the *template source before render*. Tell: `{{7*7}}` returning `49` means the **server** evaluated it (SSTI); the literal `{{7*7}}` surviving while an injected `<script>` fires is XSS. A **sandboxed or gadget-less SSTI frequently downgrades to reflected XSS** — if you confirm evaluation but can't reach a code-exec sink, pivot to XSS impact rather than logging a dead end.
- **Deserialization** (`web-injection-deserialization`) — the JVM/.NET SSTI gadgets here overlap gadget-chain deserialization (same "language object graph → RCE" root). If the template sink is closed but a serialized blob is reachable, that's a deser problem; a template engine that *deserializes* attacker data is itself a deser sink.
- **CSTI** (`web-client-side`) — Angular/Vue/Alpine template injection evaluates in the *browser*; it reaches DOM XSS, not server RCE.

## Using the references

Detect + identify the engine first (`detection-oracle.md`), then read **only** the language-family file for the engine you confirmed — the RCE gadget is engine-specific.

| When | Reference |
|---|---|
| `{{7*7}}` or `${7*7}` answers `49`, or the engine is unknown: plaintext vs code context, engine-ID probe matrix, **blind oracle** (error/timing/OOB), the application's own objects and methods in the context, compiled-template **option-injection** class (EJS `outputFunctionName`, CVE-2022-29078) | `references/detection-oracle.md` |
| Python — Jinja2, Mako, Tornado, Django (`{% debug %}`, `{% … %}` tags answer, `{{7*7}}` does not) | `references/python.md` |
| Ruby — ERB/Erubi, Slim | `references/ruby.md` |
| PHP — Twig, Smarty | `references/php.md` |
| Java/JVM — Freemarker, Velocity, Thymeleaf/SpringEL | `references/java.md` |
| .NET — Razor | `references/dotnet.md` |
| Node.js — EJS, Handlebars, Pug, Nunjucks, lodash.template | `references/nodejs.md` |
| Go — text/template, html/template (impact set by the methods the app passes in) | `references/go.md` |
| **Blind sink with no output** (error-channel / conditional-error oracle); engines outside the files above — Pebble, Jinjava, Groovy templates, Handlebars helpers, Elixir EEx; logic-less engines (Liquid, Mustache) that look injectable but are not | `references/error-channel-and-more-engines.md` |

## Method

1. **Confirm evaluation** — a math probe in the engine's syntax (`{{7*7}}`, `${7*7}`, `#set`, `<%= %>`,
   `@()`) returns the computed value, not the literal. Distinguish plaintext vs code context.
2. **Identify the engine** — differentiating probes (matrix in `detection-oracle.md`).
3. **Reach a sink, or record the ceiling** — walk the engine's object graph to a code-exec sink
   (language-family ref; on Go the sink is a method the app passed in: call its exported methods by name before
   recording a ceiling). On every engine, try what the app put in the context (`detection-oracle.md`, "Application
   objects in the context"). If sandboxed/no gadget, record the **XSS downgrade**, not a dead end.
4. **Blind?** build an oracle (error/timing/OOB) *before* concluding "not vulnerable" — a sink that
   executes with no visible output is not a negative.

## Tools

Tplmap / SSTImap (automated detection + exploitation across engines), Burp Backslash Powered Scanner.

**Operator-provisioned:** Tplmap / SSTImap. Check `command -v tplmap` and
`command -v sstimap`; if neither required tool is available, hand back the exact
prerequisite (Tplmap or SSTImap with a working executable on the pod's PATH).
Workers do not install them or replace them with an improvised scanner (`rules/core.md` §5).

## Next steps

The Jinja2 `__globals__`/`__subclasses__` pivot is shared with the Jinja2 chain in `skill_ref('llm-testing-supply-chain', 'deserialization')` § The chat template is code, and it speaks for the user
(same engine class, in an LLM-templated-prompt context). Prototype-pollution → template-option gadgets
that reach the same EJS/Pug/Handlebars RCE **without** template injection are in
`web-injection-prototype-pollution`. Classification/severity + report format: `web-methodology`.

- The chain reaches OS command execution on a host in scope (an engine object graph, or a secret it read that forges a payload the app executes) → `skill_ref('internal-methodology', 'c2-shells')` to hold a shell, then `skill_ref('linux-host-methodology', 'linux-privesc')` or `skill_ref('windows-host-methodology', 'windows-privesc')` for the OS found; inside a container `skill_ref('containers-methodology', 'docker-fingerprint')`. Name the skill in the hand-back's `next_skill` when the next stage is that host work.
- The input is a structured format (binary, positional, length-prefixed, signed) that validates and is later rendered, and the probes in its validated fields are inert → test the regions the validator does not own (trailing data with the size field adjusted, optional sections, free-form fields): `web-injection-other`, section "Structured inputs that validate".
