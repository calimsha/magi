# SOAP/WSDL Proxy Abuse, Nested and "Impossible" XXE, Blind XPath Extraction

Extends `xxe.md` (classic, blind, local-DTD, XInclude, exotic formats) and `xpath-xslt.md` (XPath auth bypass, one-line blind mention, XSLT). Gates as in the spine: entity bombs and file writes need approval; every proof below uses an owned canary or a harmless file.

## 1. SOAP and WSDL

### 1a. Testing a SOAP service (server side)
- Get the contract: `?wsdl`, `?WSDL`, `?singleWsdl`, `/service?xsd=1`, `.asmx?wsdl`, `.svc?wsdl`, `?disco`; list operations, input types and `soapAction` values. Import the WSDL into Burp (Wsdler/SOAP-aware editor) or SoapUI.
- Test each string input for **SOAP/XML injection** (an unescaped `</tag><tag>` closing the element), **XXE** (DOCTYPE in the envelope, `xxe.md`), **parameter-driven backend injection** (SQL/LDAP/command behind the operation; SOAP is only transport), and **WS-Security/auth handling** (operations reachable without the header, `SOAPAction` mismatch with the body element → routed to a different operation).
- Error leakage: `faultstring`/stack traces name the framework (Axis, CXF, WCF, ASMX) → version-specific advisories.

### 1b. SOAP **client** proxy abuse — "SOAPwn" (.NET Framework)

- **Mechanism**: .NET Framework client proxies derived from `HttpWebClientProtocol` (`SoapHttpClientProtocol`, `DiscoveryClientProtocol`, `HttpSimpleClientProtocol`) obtain their request with `WebRequest.Create(uri)` and **do not require an `HttpWebRequest`**; with a `file://` URL they run through `FileWebRequest`, so the proxy "sends" the SOAP POST to the **file system**: writing the SOAP XML to an attacker-chosen path (overwrites existing files), or to a **UNC path** (`file://<host>/share/x`) which makes the server authenticate to the host (NTLM challenge capture/relay).
- **Preconditions** (all): .NET **Framework** (not .NET Core/5+), the app lets an attacker choose the proxy's `Url` — directly (a "service endpoint" setting, an integration/webhook URL) or indirectly through an attacker-supplied **WSDL** that the app imports at runtime (`soap:address location="file://…"`) — and, for a file write with useful content, a SOAP method taking a string the attacker controls (the written file is SOAP XML; `<` is encoded, so a webshell needs a template format like Razor `.cshtml` that tolerates the surrounding XML). Affected vendor products, patched individually (Barracuda Service Center RMM CVE-2025-34392, Ivanti EPM CVE-2025-13659, Umbraco 8, PowerShell, SSIS).
- **Recognise**: .NET Framework app with a configurable SOAP/WSDL/"web service URL" field, `.asmx`/WCF-client behaviour, WSDL fetch from user-supplied URL, or decompiled/ source `: SoapHttpClientProtocol` classes whose `Url` is settable.
- **Safe proof (lab or approved; owned host)**: set the URL to `file:///<harmless owned path>/marker.xml` and confirm the marker file appears containing the SOAP envelope — a state change, so with a gate and `record_cleanup`; an error such as "Client found response content type of 'application/octet-stream', but expected 'text/xml'" **after** the write is the expected side effect, not a failure. For credential-exposure proof use an SMB listener on an allocated port only with explicit approval; relaying or cracking a captured hash is out of scope without it.
- **Negative control**: `file://` rejected with an "invalid scheme" error or the client created via a cast to `HttpWebRequest` (patched code), or .NET (Core) which throws for non-HTTP schemes.
- Report as: SSRF/arbitrary file write/NTLM disclosure through a client proxy; fix: validate the URL scheme (`http`/`https` only), use `HttpClient`, never import WSDLs from untrusted sources.

## 2. Nested and "impossible" XXE (the parser is not where you think)

Cases where the XML a parser sees is **derived** from input in a different format, or checks run between two parses:

1. **Format conversion**: JSON/form/CSV/YAML fields that the server converts to XML (REST→SOAP adapters, "export" and legacy backends). A nested field carrying `<!DOCTYPE …>` or entity references is parsed downstream. Example: **CVE-2024-34102** (Adobe Commerce/Magento, "CosmicSting"), unauthenticated XXE through a crafted JSON request converted to XML; it exposes the application's crypt key. Version-check, then prove with an owned-canary OOB hit, never a secret read, unless the engagement authorises reading config files.
2. **Deserialization-embedded XML**: SOAP/XMLEncoder/`XStream`/`DataContractSerializer`-style inputs that wrap XML → `skill_ref('web-injection-deserialization', 'java')` / `dotnet`.
3. **Two-pass parsers with a DOCTYPE check**: code parses user XML, re-serialises it, parses again with `LIBXML_DTDLOAD | LIBXML_NONET`, then rejects any `DOCTYPE` node. Bypass families:
   - **Parameter entities** (`%x;`) resolve while *loading*, before the `XML_DOCUMENT_TYPE_NODE` check runs.
   - **`LIBXML_NONET`** only blocks URLs starting with literal `http://` in the libxml2 default loader; PHP wrappers still resolve, so `php://filter/resource=http://<canary>/…` passes.
   - **Keeping the DTD reference across the first parse**: `<!DOCTYPE x SYSTEM "http://<canary>/e.dtd" []>` survives `saveXML()` and is fetched in the second, flagged parse.
   Version- and flag-dependent: confirm the exact flags from source or behaviour (canary hit, not file read) first.
4. **Other places to look**: SVG/Office parsers behind converters, SAML/XML-signature libraries, RSS/Atom importers, PDF/XFA, `Content-Type` swapping to `application/xml` on a JSON endpoint (`xxe.md`), and error-based exfiltration through a **local DTD** when outbound traffic is blocked (`xxe.md`).

## 3. Blind XPath injection — extraction method

Prerequisite: an injectable XPath predicate and a **boolean oracle** (login success vs failure, record shown vs absent, status/size). XPath 1.0 has no comments or regex, but `substring`, `string-length`, `count`, `name`, `starts-with`, `contains` and `translate` suffice.

1. **Control pair**: confirm the predicate: `' or '1'='1` (true) vs `' and '1'='2` (false), both through the same position; they must give different oracle results.
2. **Structure** (node by node, no data yet):
   - `count(/*)` and `count(/*[1]/*)`: number of children (`' or count(/*[1]/*)=3 or '`).
   - `string-length(name(/*[1]))=4`, then `substring(name(/*[1]),1,1)='u'`, one character at a time, to recover element names; descend with `/*[1]/*[2]`.
   - Position-independent: `contains(name(/*[1]/*[2]),'pass')`.
3. **Data**: `substring(//user[position()=1]/password,i,1)='a'`; to shorten the search, bisect with a character class via `contains('abcdefghijklmnopqrstuvwxyz0123456789',substring(x,i,1))` before testing individual characters; `string-length(x)=N` first to know when to stop.
4. **Bound the extraction**: pick **one** field of **one** record you are authorised to read (your own test user, or the schema names only). XPath injection frequently exposes the whole document, so a full dump is a data-protection event: stop at proof of read (a few characters or element names) unless scope says otherwise.
5. **XPath 2.0/3.x engines (Saxon, some Java stacks)** add `matches()`, `string-to-codepoints()` (binary search by codepoint), `doc('http://<canary>/')` / `unparsed-text()` for **out-of-band** and file reads, `error()` for error-based oracles; XPath 1.0 engines (libxml2, MSXML, Java's default) only support the boolean/time-bound path. Fingerprint with `lower-case('A')='a'` (2.0+) true/false.
6. **Automation**: `xcat` (`orf/xcat`) and `xxxpwn` implement boolean and OOB extraction; verify they are on the pod (`command -v xcat`); otherwise write a small script (≤ a few hundred requests, rate-limited, fixed oracle string) and keep it in the evidence folder. Do not run unbounded character brute force.
7. **Negative control**: the same predicates against an escaped/parameterised field (XPath variables, quote doubling) leave the oracle unchanged.

Combine with XSLT (`xpath-xslt.md`) when the sink is a stylesheet rather than a query.

## Completion

SOAP: contract inventory, operations tested, injection results, and for client-proxy abuse the owning framework (Framework vs Core), URL control point, scheme behaviour and any file written (with cleanup). XXE: the pipeline stage that parsed the XML, the canary hit, flags/filters bypassed, the file or secret exposure *not* performed unless authorised. XPath: oracle, control pair, structure recovered, request count, and the stopping point.
