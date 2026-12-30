# SOAP & WS-Security

SOAP services are XML envelopes over HTTP with their own authentication header (`<wsse:Security>`), routing headers (`WS-Addressing`), and a WSDL operation contract. Test them when the target answers `text/xml` (SOAP 1.1) or `application/soap+xml` (SOAP 1.2), when it publishes a WSDL, or when it exposes `/services`, `/ws`, `/soap`, `/axis`, `/axis2/services`, `/Service.asmx`, `/Service.svc`, `/Service.svc?singleWsdl`, `?wsdl` on legacy enterprise stacks. The general XML parser classes (XXE, XPath) live in `web-injection-xml`; this file covers SOAP identity, signatures and routing.

SOAP 1.1 uses `Content-Type: text/xml` and a `SOAPAction` header; SOAP 1.2 uses `application/soap+xml` and carries the action in the Content-Type `action` parameter. Test both: a service may honor only one.

## Discovery and WSDL

```bash
for p in "/services?wsdl" "/soap?wsdl" "/ws?wsdl" "/Service.asmx?wsdl" "/Service.svc?wsdl" "/api/v1?wsdl" "/mex"; do
  curl -sk -o /dev/null -w "%{http_code} %{content_type} $p\n" "https://<TARGET>$p"
done
```

A WSDL gives the service endpoint (`<wsdl:service>`/`<port>`), every operation and argument (`<wsdl:operation>`, schema types) and bindings. Fetch it to a file and read it offline; `xmllint --format` or Python's `xml.etree` list operations and their arguments without a SOAP client. Where the WSDL is absent, look for WS-MetadataExchange (`/mex`, `?singleWsdl`) or an older UDDI directory.

Stack hints from headers and faults: `.asmx` on IIS is legacy ASP.NET ASMX; `.svc` is WCF; Apache CXF and Axis2 identify themselves in faults or the `Server` header; Spring WS, BizTalk and Oracle Fusion SOA have distinct fault envelopes. A baseline call to one operation with safe arguments establishes the fault/response format before any envelope mutation.

## Attack matrix

### UsernameToken

`<wsse:UsernameToken>` carries a username and either `#PasswordText` (cleartext; over TLS only) or `#PasswordDigest`, `Base64(SHA-1(Nonce + Created + Password))`.
- **Online guessing**: one request per credential against a non-locking operation; remember the endpoint's lockout behavior and stay under it (`web-auth`).
- **Offline crack**: a captured digest plus its nonce and `Created` is checkable offline with a wordlist — `hashlib.sha1(base64.b64decode(nonce) + created.encode() + password.encode())`, compare base64 to the captured value. Only credentials you are authorized to test.
- **Replay and freshness**: resend a captured valid `UsernameToken`. If the service accepts it without a `<wsu:Timestamp>` (`Created`/`Expires`) or nonce/creation tracking, replay is a finding independent of the password. A service that checks the timestamp but not nonce uniqueness also allows in-window replay.
- A digest over HTTPS does not protect against an attacker who can send requests; the hash is not a signature of the body.

### XML Signature Wrapping (XSW)

Signature verification that resolves an element by `wsu:Id` and validates it, while the consumer parses the whole document and takes a different node with the same or a similar name, lets a signed document route an unsigned attacker body. Variants: the signed body copied into `<Header>` while a forged body sits in `<Body>`; the signed element hidden as a sibling of Header; two `<Body>` elements with the signed one hidden by structure; signature in Header referencing an ID outside; and combinations per parser quirk.

```xml
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Header>
    <wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">
      <ds:Signature><!-- SignedInfo references #body-original --></ds:Signature>
      <Body wsu:Id="body-original"><GetBalance accountId="123"/></Body>
    </wsse:Security>
  </soap:Header>
  <soap:Body><Transfer from="123" to="999" amount="1000000"/></soap:Body>
</soap:Envelope>
```

Probe one variant at a time against an operation where the legitimate call succeeds and compare with a control envelope whose signature is invalid: a variant that returns the operation's result instead of a signature fault proves the verifier and consumer disagree. Same family on SAML: `skill_ref('web-authz', 'saml')`.

### BinarySecurityToken injection

When the service verifies a signature against the `wsse:BinarySecurityToken` embedded in the message, supply your own certificate and key in the BST and sign with it. The signature is accepted unless the service pins the certificate or thumbprint to a CA it trusts. State the cert/thumbprint used in the report.

### WS-Addressing routing override

When client-supplied `wsa:To`, `wsa:ReplyTo`, `wsa:FaultTo` or `wsa:From` are trusted for downstream calls, the reply, fault or forwarded request goes where you point it — SSRF or data exposure. Send a harmless listener URL (`http://<your-listener>/wsaddr-<random>`) in `ReplyTo`/`To` and confirm the callback; do not point it at internal addresses outside scope. Do not assume an ignored header from one operation means all operations ignore it.

### SOAPAction and routing confusion

Some servers dispatch by the `SOAPAction` header, others by the body's first element. Send `SOAPAction: "OperationA"` with an `OperationB` body (and the reverse). A response from B when A was declared, or a response from B by an operation the caller is not authorized for, is a routing/auth gap. Try empty SOAPAction, quoted and unquoted forms, and a SOAP 1.2 `action` parameter.

### WS-Trust / WS-Federation handoff

When the SOAP service participates in WS-Federation or WS-Trust, `RequestSecurityToken` (RST) asks for a token and `RequestSecurityTokenResponse` (RSTR) issues one. Try asking for a bearer token where holder-of-key is expected, present an issued RSTR to a different audience (the SOAP analogue of JWT audience confusion), and enumerate what claims a token can carry. Cross-reference the SAML surface: `skill_ref('web-authz', 'saml')`.

### Hidden operations

Operations left out of the public WSDL may still be registered. Fuzz `SOAPAction` values derived from operation names with admin/internal/debug/delete/export prefixes against a known endpoint; a 200 with an operation result, or a fault naming the operation instead of "operation not found", identifies a live handler. Also try the binding's namespaced action with `?wsdl` variants.

### XML parser classes

The envelope is XML: DOCTYPE entity expansion, external entities and XInclude apply wherever the parser is not hardened, and WS-Security does not change that. Payloads, OOB and blind-channel proof: `skill_ref('web-injection-xml', 'xxe')`; SOAP nested blind XPath: `skill_ref('web-injection-xml', 'soap-nested-xxe-blind-xpath')`.

## Validation and false positives

Record the WSDL URL and operation, a legitimate baseline request and response, the mutated envelope, and the SOAP fault/response that differs from a malformed control. False positives to rule out:
- WSDL exposed but every operation enforces signature validation with namespace-aware ID resolution and rejects duplicate IDs → XSW immune.
- BST checked against a pinned CA or thumbprint you cannot forge.
- UsernameToken with digest, nonce and timestamp, and the server rejects reused nonces/expired timestamps.
- Server returns the same SOAP Fault for every malformed body regardless of variant.
- WS-Addressing fields echoed in the response but not used for routing; confirm with a callback before reporting.

On Windows/IIS, the .NET XML defaults (`XmlResolver`, DTD processing) and detailed-error exposure are covered from outside in `skill_ref('web-error-handling', 'stack-triage')` and from source in `skill_ref('code-audit-languages', 'lang-dotnet')`.

## Next steps

A confirmed WS-Security bypass or authenticated operation reached without credentials is an authentication/authorization finding; a SOAP parameter reaching SQLi/SSRF is tested with `skill_ref('web-injection-sqli', 'dbms-specific')` / `skill_ref('web-injection-ssrf', 'detection-vectors')`. Requests that write state (transfers, user changes) use a fixture and the `state-change` gate; stop after one proof and clean any resource created.
