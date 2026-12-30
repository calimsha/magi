# GWT-RPC Testing

Google Web Toolkit compiles Java client code to obfuscated JavaScript; the server half is a `RemoteServiceServlet` receiving a pipe-delimited text payload. Recover the service/method inventory from the JS, rebuild valid requests, then run ordinary authorization tests per method. Confirm scope before running anything active.

**Tooling.** [`GWTMap`](https://github.com/FSecureLABS/GWTMap) is a Python script (`python3`, `requests`) — operator-provisioned. Check
`ls gwtmap.py` / `command -v gwtmap.py`; if missing, hand back the prerequisite (a copy
of `gwtmap.py` + `requests` on the pod). Workers do not write a replacement parser
(`rules/core.md` §5). The manual path below needs only `curl` and a proxy.

## 1. Fingerprint

Any one of these is enough; two is a confirmed GWT app:

| Signal | Where |
|---|---|
| `<module>/<module>.nocache.js` bootstrap, `<32-hex>.cache.js` permutation, `deferredjs/<hex>/N.cache.js` fragments | HTML `<script>` tags, proxy history |
| `Content-Type: text/x-gwt-rpc; charset=utf-8` on POST requests | API calls |
| `X-GWT-Permutation: <32-hex>` and `X-GWT-Module-Base: https://host/<module>/` request headers | API calls |
| Body starting `7|0|<n>|` (RPC version 7, flags 0, string-table size n) | POST body |
| Response starting `//OK[` or `//EX[` | API responses |
| `$gwt_version` / `$strongName` variables in the `.cache.js` | permutation JS |

## 2. Payload anatomy (read before editing)

```
7|0|8|http://h/app/|<STRONG_NAME>|com.x.client.StockPriceService|getPrices|[Ljava.lang.String;/2600011424|a|b|1|2|3|4|1|5|1|0|...
```
Layout (`7` version, `0` flags, `8` table size):

1. **String table** (1-indexed; `0` = null): module base URL, **strong name** (the
   serialization-policy hash), fully-qualified service interface, method name, then
   parameter type names (suffix `/<crc>` = type signature, must match the server build), then
   string literals used as values.
2. **Payload ints**: indices `1,2,3,4` re-reference base/strong-name/interface/method,
   then the parameter count, then one type index per parameter, then the values. Primitive
   values are inline (`I`, `D`, …); strings are table indices; objects are a type index
   followed by their fields in serialization order, with back-references for repeats.

Changing a string value means editing the table entry only. Adding or removing a table
string shifts every later index and the count at position 3 — keep them in sync or the
server answers `Too few tokens in RPC request` / `IncompatibleRemoteServiceException`.
Responses: `//OK[...]` success (reversed-index encoding), `//EX[...]` carries the exception
class and message — read these for stack traces and class names.

## 3. Recover the service inventory

```bash
# remote, from the bootstrap (picks a permutation); route via the proxy for evidence
python3 gwtmap.py -u https://<TARGET>/<module>/<module>.nocache.js -p http://127.0.0.1:8080 --backup
# list every service and method
python3 gwtmap.py -u https://<TARGET>/<module>/<module>.nocache.js --svc
# restrict to one service / method, emit ready-to-send RPC requests
python3 gwtmap.py -u https://<TARGET>/<module>/<module>.nocache.js -f AuthenticationService --rpc
# local copy of a permutation
python3 gwtmap.py -F ./<HEX>.cache.js -b https://<TARGET>/<module>/ --rpc
```
Flags:
`-u/--url`, `-F/--file`, `-b/--base`, `-p/--proxy`, `-c/--cookies` (modules behind a session cookie), `-f/--filter` (case-sensitive,
`Service.method`), `--rpc`, `--probe`, `--svc`, `--code`, `--backup [DIR]`, `-q`.

`--probe` **sends every generated request** with placeholder values. Treat it as a state-changing
scan: scope it to read-only services via `-f`, never run it unfiltered against an `update*`,
`delete*`, `create*` or payment method (`rules/core.md` gates). Generated payload values are
placeholders, so the response proves reachability, not authorization.

**Manual path** when GWTMap fails (new GWT versions, split fragments, heavy obfuscation):
1. Save every `.cache.js` and `deferredjs/**` fragment; permutations differ per browser, so fetch
   each `<hex>.cache.js` the app actually loaded in the proxy.
2. `grep -o` the service interface names: `grep -oE '[a-z][a-z0-9_.]*\.client\.[A-Za-z]+(Service|Async)' *.js | sort -u`
   and the endpoint path from `RemoteServiceRelativePath`/the `setServiceEntryPoint` string (a
   relative path such as `/<module>/<service>`).
3. Capture one real request per feature in the proxy and use its string table as the template —
   observed traffic beats reconstructed payloads for types you cannot decode.

Also fetch the serialization policy: `GET /<module>/<STRONG_NAME>.gwt.rpc` (strong name from the
request or `$strongName` in the JS). It enumerates every type the server will (de)serialize
and any `@ClientFields` line marks a class using binary Java serialization
(§6). Absence of a 200 is not a finding; policy files are often not web-exposed.

## 4. Per-method authorization (BFLA/BOLA)

Build a method table from §3: service, method, state-changing?, takes an object id?, role
that is supposed to reach it (from UI). Then for every row:

1. Replay a valid captured request unchanged with **no session**, then with `$TOKEN_LOW`
   (`curl` with the same `Content-Type`, `X-GWT-Permutation`, `X-GWT-Module-Base`). Send the
   body with `--data-binary @req.txt` to preserve pipes and avoid shell expansion.
2. Methods the UI never calls for your role (admin services) are in the JS anyway — call
   them with the low-priv session: this is BFLA, identical logic to
   `references/authorization.md`.
3. BOLA: two owned accounts, swap only the object-id value (numeric ids are inline ints;
   string ids are string-table entries — edit the table) while keeping your own cookie.
4. Servlet-level auth filters often cover one URL prefix while a sibling service servlet
   mapped elsewhere is unauthenticated; check each distinct endpoint path.

Interpretation: `//OK[` with data = reachable. `//EX[` with a business exception
(`NotAuthorized…`, `SecurityException`) = enforced. An `//EX[` complaining about types/tokens
means your payload is malformed — not a denial. **Negative control:** the same request with a
deliberately truncated string table must fail with a parse error; if it returns `//OK[`
you are looking at a cached/stub response, not the method. For each denial, repeat with the
admin session to prove the request was valid.

Evidence: request/response pair per method (redact session ids), the two principals used, and
which object belonged to whom. Completion: every method in the table has an unauthenticated,
low-privilege, and (where applicable) cross-object result recorded.

## 5. Other checks

- **Permutation/strong-name handling:** change `X-GWT-Permutation` or the strong name in the
  table to a different valid one from the app; a differing policy can accept types the
  default one rejects. Do not guess values — use ones observed in the JS.
- **Error disclosure:** `//EX[` bodies leak Java class names, SQL fragments, hostnames.
- **CSRF:** GWT-RPC with a custom `Content-Type: text/x-gwt-rpc` cannot be sent cross-site by a
  plain form, but servers that ignore the content type (check by sending
  `text/plain`) may be CSRF-able; GWT's `RpcRequestBuilder`/XSRF-token support
  (`XsrfProtectedService`) is the intended defense — test by omitting the token cookie-derived
  value.

## 6. Deserialization exposure classes

| Class | Fingerprint | Risk |
|---|---|---|
| Standard GWT types (String, int, DTOs) | readable values in the table | field-level validation/authz only |
| "Enhanced classes" carrying binary Java serialization | table value beginning `rO0`, a GWT-flavoured base64 (`+`→`$`, `/`→`_`); policy line `@ClientFields,<class>,…` | Java deserialization before the method runs, so before auth that lives in the handler |

GWT 2.10.1 and 2.11.0 disable binary Java serialization by default; older or
re-enabled builds are the exposed ones. No CVE applies: it is an unpatched design weakness.

Safe proof: decode the `rO0…` value with `base64 -d` after swapping
`$`→`+`, `_`→`/` to confirm `0xACED`; then an **out-of-band canary only** — a URLDNS payload
(resolves a DNS name, executes nothing) to an interactsh/Collaborator host, generated with
[ysoserial-bf](https://github.com/BishopFox/ysoserial-bf) `--gwt <fieldname> URLDNS <canary-url>`,
encoded as above. No command-execution gadgets, no shells. A DNS hit on the canary
with a unique per-request token is the proof; expect an `IncompatibleRemoteServiceException`/
`NoSuchFieldException` response either way. Negative control: the same request with a benign
`rO0` blob (unchanged original) must produce **no** callback. Test unauthenticated and with
the low-privilege session.
Listener ports, if needed beyond the OOB service, go through `listener_request`.

Cleanup: none server-side for URLDNS; record the canary token and timestamp.

## Next steps

Authorization framing: `references/authorization.md`; shared object-id logic: `web-authz`.
Gadget-chain assessment beyond the canary: `web-injection-deserialization`. Reading the
server servlets/policy instead of probing: `code-audit-methodology`.
