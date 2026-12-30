# Prototype Pollution — Client Sources, Gadget Discovery Without Tools, Library Map

Extends `detection.md` and `exploitation-gadgets.md`. Use when (a) the client-side source is not a plain `JSON.parse`, (b) DOM Invader is unavailable or finds no gadget, (c) the finding must name a library and version.

## 1. Client-side source specifics

| Source shape | What to look for | Probe (own browser, inert marker) |
|---|---|---|
| **Query-string/`location.search` deparsers** (`deparam`, `jquery-deparam`, custom `split('&')`/`split('=')` with bracket parsing, older `query-string`, `qs`) | bracket/dot nesting that builds objects from keys | `?__proto__[mk1]=a`, `?__proto__.mk1=a`, `?constructor[prototype][mk1]=a`; then `({}).mk1` in the console |
| **`URLSearchParams`** | alone it yields flat strings, so it is safe until the loop that *assigns* with a dotted/bracket path (`obj = set(obj, key, value)` / `_.set`) or a `Object.fromEntries` result goes into a deep merge | read the code after `new URLSearchParams(...)`: iteration with `lodash.set`-style helpers is the sink |
| **Hash → state** (`location.hash` parsed as JSON/querystring, router state, "deep link" restore) | `#__proto__[mk1]=a`, `#{"__proto__":{"mk1":"a"}}` | fragments never reach the server, so the pollution is DOM-side only and reportable as client-side |
| **jQuery `$.extend(true, {}, obj)`** (deep) | jQuery < 3.4.0 (CVE-2019-11358) pollutes on `JSON.parse('{"__proto__":{"mk1":"a"}}')`; also plugins that wrap `$.extend` | grep `\$\.extend\(\s*true`; `$.fn.jquery` for the version |
| **`postMessage` data / `localStorage`/`sessionStorage` JSON / `window.name`** into a merge | any `Object.assign({}, JSON.parse(e.data))` is shallow (safe) while `merge(config, e.data)` is not | send a message with `{"__proto__":{"mk1":"a"}}` from a test page you control |
| **Framework option merging** (Vue/React/Angular/webpack runtime option bags, analytics/config SDKs reading `window.<config>`) | libraries that spread user-controlled options into defaults | inspect which keys the library reads after merge |

Proof marker: a property you can read as `({}).mk1`, and a **cleanup**: reload the page (client-side pollution does not persist); server-side pollution *persists in the Node process* until restart — use a unique, inert key name (`mk1`) and never override real keys on a shared server (`detection.md` server-side warning applies).

## 2. Finding gadgets without DOM Invader

A gadget is code that **reads a property it never set** (so it falls through to `Object.prototype`) and uses it in a sensitive sink.

1. **Runtime getter trap (own browser, own session)**. For a list of property names the page's scripts may read, define getters on `Object.prototype` that log the stack when the read happens, then use the application normally:
```js
['src','srcdoc','href','url','innerHTML','html','template','value','sourceURL','transport_url','onerror','data','host','path'].forEach(k=>{
  Object.defineProperty(Object.prototype,k,{configurable:true,get(){console.log('proto read:',k,new Error().stack);return undefined}});
});
```
   The log shows the code path and the sink that consumes the unset property; replace one property's getter with a value only after you have the call site. Reload to clear.
2. **Static grep over bundles/sourcemaps** for the read patterns: `\bconfig\.(\w+)`, `options\.(\w+)\s*\|\|`, `opts\.(\w+)`, `for \(var \w+ in `, `Object.assign\(`, `\.hasOwnProperty` absence next to option reads, `new Function(`, `.innerHTML =`, `script.src =`, `document.createElement('script')`, `setAttribute(` with a variable name. Cross-check candidates against the getter log.
3. **Known gadget shapes** to try once a source works: sanitizer config (`ALLOWED_ATTR`, `ALLOW_ARIA_ATTR` for DOMPurify), script/iframe loaders (`transport_url`, `srcdoc`, `src`), analytics tag loaders, jQuery `html`/`src` option bags, `sourceURL`/`variable`/`escape` in lodash template, Vue/webpack runtime (`__webpack_public_path__`-style). Exact property names depend on the library version, so verify against the loaded code rather than copying a list.
4. **Server-side (Node) gadget discovery**: look for `child_process` options objects (`shell`, `env`, `NODE_OPTIONS`, `argv0`, `cwd`, `execArgv`, `input`), template-engine compile options (EJS `outputFunctionName`/`escapeFunction`/`client`, Pug `compileDebug`/`self`, Handlebars `...`), `http`/`fetch` option bags (`headers`, `agent`, `host`), `fs` flags, `vm` contexts, and the framework's own reads (`express` `json spaces`, `trust proxy`, status codes). Tooling: GHunter (a gadget detector), `ppmap`/`ppfuzz` (probing) — check availability on the pod before relying on any of them (`command -v`) and hand back prerequisites if absent. A Node gadget search against a target you cannot read relies on **observable effects**: a changed status code, header, JSON formatting (`json spaces`), a parse error, or a delayed response caused by a planted inert key you chose.
5. **Stop rule**: a gadget is confirmed when the *planted* inert value changes behaviour at a sink (a logged read, an attribute, a status code) and an unplanted request does not. Only then pick the impact payload (`exploitation-gadgets.md`); RCE-grade payloads are gated.

## 3. Library and framework map (version-bound leads, confirm on target)

Match the pinned version of the library found (`package.json`, lockfile, bundle banners, `/node_modules` leaks, SBOM) to the advisory, then prove with the inert marker. Hand exact `component=<lib>@<ver>` pairs to `cve-research`.

| Library (function / option) | Advisory | Affected → fixed |
|---|---|---|
| `lodash` `merge`, `mergeWith`, `defaultsDeep`, `set`, `zipObjectDeep` | CVE-2018-16487 (merge-family), CVE-2019-10744 (`defaultsDeep`), CVE-2020-8203 (`zipObjectDeep`) | before 4.17.11 / 4.17.12 / 4.17.19 respectively |
| `jQuery` `$.extend(true, …)` | CVE-2019-11358 | before 3.4.0 |
| `qs` (Express query parsing) | CVE-2022-24999 (`__proto__` key via parse); the `allowPrototypes` option re-enables prototype-key assignment | fixed in 6.10.3 and backported to earlier lines — read the advisory for your exact line |
| `minimist` | CVE-2020-7598, CVE-2021-44906 | fixed in 1.2.2 and 1.2.6 respectively |
| `yargs-parser` | CVE-2020-7608 | see the advisory for the fixed release per major line |
| `json5` `parse` | CVE-2022-46175 | 1.0.2 / 2.2.2 and later |
| `deep-extend`, `mixin-deep`, `set-value`, `dot-prop`, `hoek`, `immer` | CVE-2018-3750, CVE-2019-10746, CVE-2019-10747, CVE-2020-8116, CVE-2018-3728, CVE-2021-23436 | per advisory |
| `express-fileupload` (`parseNested`) | CVE-2020-7699 (pollution reachable from multipart field names; used with template-option gadgets for RCE) | before 1.1.8 |

Not prototype pollution (do not conflate): `path-to-regexp` (CVE-2024-45296 is a ReDoS, see `skill_ref('web-injection-other', 'dos-misc')`), `lodash.template` command injection (CVE-2021-23337, option injection → `skill_ref('web-injection-ssti', 'detection-oracle')`).

Mitigations to note in the report: `Object.freeze(Object.prototype)`, `--disable-proto=delete|throw`, `Object.create(null)` maps, `Map`, schema validation, key deny-lists for `__proto__`/`constructor`/`prototype`, updated merge libraries.

## Completion

Per finding: source vector (file:line or request), the planted marker and its read, the confirmed gadget (read site + sink), library name and exact version with the advisory, the negative control (unpolluted request/page differs), and the cleanup note (client-side reload; server-side process-lifetime effect and whether a restart is needed).
