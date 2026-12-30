---
name: web-injection-prototype-pollution
description: "Test JavaScript prototype pollution sources, filters and gadgets for server-side RCE, client-side DOM XSS and authorization bypass. OWASP WSTG-consistent Prototype Pollution testing (no official WSTG ID — corpus extension) — attacker-controlled input reaching a recursive merge/clone/path-assignment that walks a special key (__proto__/constructor/prototype) up to Object.prototype, polluting every object in the runtime. Covers client-side detection (URL-fragment probes, DOM Invader) and server-side detection (Express json-spaces indicator, behavioral tells), parsing-source vectors (JSON body, qs/query string, urlencoded, YAML), filter bypasses (constructor.prototype, non-recursive key-strip __pro__proto__to__), and the gadget half — server-side RCE (child_process spawn gadgets, template-engine option gadgets → EJS/Pug/Handlebars/lodash), client-side DOM XSS (sanitizer-config + srcdoc/src gadgets), and cross-language class pollution (Python/Ruby). Use whenever user input reaches an object-merge/deep-assign; pollution alone is inert without a gadget."
cwe: [CWE-1321]
---

# Web Prototype Pollution

**Objective** — attacker-controlled input reaches a recursive merge / clone / path-assignment that
walks a special key (`__proto__`, `constructor`, `prototype`) up to `Object.prototype`. A property
planted there becomes silently visible on **every** object in the runtime. (Not HTTP Parameter Pollution.)

```javascript
// vulnerable: recursive merge with no key filtering
function merge(target, source) {
  for (const key in source) {
    if (typeof source[key] === "object" && typeof target[key] === "object") merge(target[key], source[key]);
    else target[key] = source[key];
  }
  return target;
}
merge({}, JSON.parse('{"__proto__": {"polluted": "yes"}}'));
({}).polluted;   // "yes" — Object.prototype polluted globally
```

**Pollution alone is inert — impact depends entirely on a gadget**: existing code that later reads the planted property and does something sensitive with it. Server-side (Node) gadgets have reached DoS, security-logic bypass, and **RCE** (e.g. CVE-2019-7609, Kibana). Client-side gadgets commonly reach **DOM XSS**. Detect the source first, then find the gadget.

## Using the references

| When | Reference |
|---|---|
| A JSON body, bracketed query string or `#` fragment is merged into an object: client-side and server-side detection, parsing sources, filter bypasses | `references/detection.md` |
| `({}).x` is polluted and needs an effect: server-side RCE gadgets, DOM-XSS gadgets, class pollution. Open at once for a Python or Ruby API that deep-merges nested JSON into objects | `references/exploitation-gadgets.md` |
| No gadget found, or DOM Invader absent: getter trap, bundle grep, Node option-bag search; client sources beyond `JSON.parse` (deparam, `$.extend(true)`, hash/`postMessage` state); library/CVE map with fixed versions | `references/sources-gadget-discovery-libraries.md` |

## Boundaries

- Template-engine option gadgets (polluting EJS `outputFunctionName`, Pug/Handlebars/lodash compile options → RCE) reach the same sink as the option-injection SSTI sub-class (`skill_ref('web-injection-ssti', 'detection-oracle')`); only the *source* differs.
- Client-side DOM-XSS gadgets sit next to DOM Clobbering and DOM XSS in `web-client-side`.

## Tools

Burp DOM Invader (client-side source+gadget discovery), `ppmap`/`ppfuzz` (server-side probing).

**Operator-provisioned:** `ppmap` and `ppfuzz`. Check `command -v ppmap` and
`command -v ppfuzz`; if the tool needed for the chosen workflow is missing, hand back
that exact prerequisite (the executable on the pod's PATH). Workers do not install it
or write a replacement (`rules/core.md` §5).

## Next steps

- Server-side gadget reaches command execution on a host in scope → `skill_ref('internal-methodology', 'c2-shells')` to hold a shell, then `skill_ref('linux-host-methodology', 'linux-privesc')` or `skill_ref('windows-host-methodology', 'windows-privesc')` for the OS found.
- Gadget confirmed in the browser (DOM-XSS) → `skill_ref('web-client-side', 'xss-html-css')` for the sink's XSS handling.
- Polluted property flips a role, flag or permission check → `skill_ref('web-authz', 'access-control')` for what the elevated context reaches.
- A merge/clone/path-assign library pinned to an exact version → the `cve` helper (`cve-research`), given by the handler with the product/version and where it was read; other roles hand the fingerprint back.
- Pollution confirmed but no gadget reached from those tried → record the source, the vector and the gadgets tried as a latent finding, not a gadget-backed one.
