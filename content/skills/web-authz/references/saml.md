# SAML Injection — Federated SSO

A SAML Response contains `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"`; intercept it in a proxy (Base64 in the `SAMLResponse` POST parameter, or Base64+deflate for HTTP-Redirect) to get a working copy.

**Invalid/self-signed signature** — if the SP doesn't validate the signing certificate against a real CA (just that *a* valid signature is present), clone the self-signed cert or swap in your own and re-sign the assertion yourself.

**Signature stripping** — some SPs skip signature verification entirely when the `<Signature>` element is absent from the response. Forge a well-formed assertion with an arbitrary `NameID`, omit the signature block, and submit it directly.

**XML Signature Wrapping (XSW1-8)** — SPs that validate a signature but read the *asserted identity* from a different, unsigned part of the document (not checking that signed and consumed elements match, or not rejecting multiple Assertions/Responses). Eight variants differ in where the forged copy sits relative to the signed one:

| Variant | Applies to | Technique |
|---|---|---|
| XSW1 | Response | cloned unsigned Response added *after* the signed one |
| XSW2 | Response | cloned unsigned Response added *before* the signed one |
| XSW3 | Assertion | cloned unsigned Assertion added *before* the existing one |
| XSW4 | Assertion | cloned unsigned Assertion added *inside* the existing one |
| XSW5 | Assertion | value changed in the signed copy; original (unsigned) copy appended at the end |
| XSW6 | Assertion | value changed in the signed copy; original (unsigned) copy inserted after the real signature |
| XSW7 | Assertion | cloned unsigned assertion added inside an `<Extensions>` block |
| XSW8 | Assertion | cloned unsigned assertion (sig removed) added inside an `<Object>` block |

An SP that verifies the signature over the legitimate assertion (the one its `Reference URI` names) but reads identity from whichever assertion comes first or last authenticates the forged one. Generate all eight variants from a captured response with SAMLRaider (Burp) or d0ge/XSW rather than hand-editing.

**Comment injection in NameID/attributes** — an XML comment breaks another user's identity string so the post-parse string (comment stripped) resolves to a different value than the signature covered:
```xml
<NameID>user@user.com<!--XMLCOMMENT-->.evil.com</NameID>
```
A SAML library or gateway pinned to an exact version goes to the `cve` helper (`cve-research`): a handler passes the product/version and its evidence; other roles hand the fingerprint back to the handler.

**XXE in SAML parsing** — an XML parser that resolves external entities may disclose
files or issue SSRF requests before signature validation rejects the document.
Canonical XML
replaces character and parsed entity references before digesting: the signature covers
the expanded content, not literal `&entity;` spellings. Changing the resulting identity
normally changes the digest and invalidates the signature.

Test parser-stage file disclosure/SSRF via `skill_ref('web-injection-xml', 'xxe')`;
signature rejection does not rule out a prior entity-resolution side effect. Report
identity forgery only if a specific discrepancy between the parser/signature-validation
view and the identity consumed by the SP is demonstrated with a valid-signature control.

**XSLT transform injection** — the `<ds:Transforms>` block inside the `<Signature>` can carry an XSLT stylesheet; if the SP's XML library executes it during signature verification, it's arbitrary file-read/SSRF via `unparsed-text()`.

## The checker and the reader see different XML

Try these when XSW and comment injection are rejected. Work with your own signed `SAMLResponse`, name a second account of yours as the forged identity, and send the clean response as the control. d0ge/XSW builds these variants; check which of them your SAMLRaider version has.

### Two parsers, or two lookups

**Assumption:** what the library verified is what the application reads.

**Signal:** an SP that verifies with one XML library and reads `NameID` and attributes with another (REXML beside Nokogiri in Ruby, libxml2-based stacks in PHP), or a patched library that still parses twice.

**Where:** `//ds:Signature` taking the first match, attributes looked up without their namespace, a document re-serialised and parsed again, `Extensions` and `StatusDetail`, an accepted DOCTYPE.

**Test:**
- `ID` beside `samlp:ID` with different values on the `Response`: the signature lookup and the ID comparison may each take another one.
- A second `Signature` in `Extensions` or `StatusDetail`, ahead of the real one.
- A namespace the parsers resolve differently: two conflicting `<!ATTLIST Signature xmlns …>` defaults in a DOCTYPE (REXML takes the second), or, with no DTD, `<Signature xml:xmlns="http://www.w3.org/2000/09/xmldsig#">`, which only REXML reads as a namespace.
- Round trip: a DOCTYPE `SYSTEM` literal in single quotes that contains double quotes. A serialiser that writes it back in double quotes turns the rest of the literal into markup on the second parse.

**Proof:** a session for the second account while the signed element still verifies.

**Not it:** a parser error or a rejection; a stripped signature.

### A nested signed element that vouches for the assertion around it

**Assumption:** a valid signature found inside an assertion proves that assertion. It proves the element it references,
which may be a child the IdP signed for something else.

**Signal:** the SP's library verifies "the XML of this element" and asks only whether some signature in it is good.
Net::SAML2 for Perl does so from 0.86 to 0.90, where the SP has a decryption key (`key_file`). In source: the
signature is searched with `//` or `.//ds:Signature`, and nothing compares its `Reference URI` with the `ID` of the
element that directly holds it.

**Where:** an SP that takes encrypted responses (its metadata has a `KeyDescriptor` for encryption). The library's check
before decryption refuses a signature that names the wrong element, and encryption hides it from that check.

**Test:**
1. Keep an element the IdP signed: the assertion of your own login, whole and unchanged, or its signed metadata.
2. Write a new assertion with an `ID` of its own that names your second account, and put the signed element in its
   `<saml:Advice>`.
3. Add a second `Signature`, of no value, whose `Reference URI` is the new assertion's `ID`.
4. Send it in clear first. Refused, encrypt the new assertion to the certificate of the SP's metadata, as an
   `EncryptedAssertion`, and send that. Check that your SAMLRaider encrypts; if it does not, hand back the prerequisite.

**Proof:** a session for the second account, while the same message without the element in `Advice` is refused.

**Not it:** the message without the nested element is accepted too: the SP does not require a signature on an encrypted
assertion (anyone holds its public certificate), a finding of its own; a digest mismatch, because the nested element was
re-serialised; a session for your first account.

### Canonicalisation that fails and is hashed anyway

**Assumption:** XML the library cannot canonicalise is refused.

**Signal:** as above; in source, a canonicaliser result used without an error or empty check.

**Test:** declare a relative namespace URI (`xmlns:ns="1"`) on the `Response` root. libxml2 then refuses to canonicalise, and a wrapper that ignores the error returns an empty string, whose SHA-256 digest is always `47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=`. This settles the digest only: combine it with a split lookup from the pattern above, the IdP's real `Signature` in `Extensions` for the signature check and the empty-string `DigestValue` in the forged assertion's own `Signature`. Check the SP's library on the document offline before sending it. A real IdP signature to build on can come from published `FederationMetadata.xml` or a signed error response.

**Proof:** the SP opens a session for your test identity on a response that carries the empty-string digest.

**Not it:** a canonicalisation error or a digest mismatch; a self-signed certificate accepted (its own finding, above).

**Tooling**: SAMLRaider (Burp; decodes, edits, generates XSW variants), d0ge/XSW (XSW-focused Burp extensions), ZAP's SAML Support add-on. Workflow: intercept the SSO flow, locate `SAMLResponse`, Base64-decode (inflate first for HTTP-Redirect), tamper, re-encode and replay against the SP's ACS URL.

## Replay, audience, recipient and binding checks (valid signature, wrong context)

The conditions an SP must enforce for a bearer assertion (saml-profiles-2.0-os §4.1.4 and §3.3): `Destination`/`Recipient` equal the ACS URL, `NotOnOrAfter` not passed, `AudienceRestriction` names this SP's entity ID, `InResponseTo` matches an outstanding request (when present), and the assertion `ID` is accepted once. These tests need **valid, unmodified** messages; work in your own tester accounts, and in lab IdP/SP pairs where you need two SPs.

| # | Test | How | Secure result |
|---|---|---|---|
| 1 | **Assertion replay** | capture the `SAMLResponse` of your login (proxy), complete the login, then POST the same value to the ACS URL from a fresh cookie jar, immediately and again after `NotOnOrAfter` | second use rejected (ID cache) and the expired one rejected; record the enforced lifetime |
| 2 | **Audience restriction** | with two SPs on one IdP (both yours), POST the response issued for SP1 to SP2's ACS | rejected: `Audience` is SP1's entity ID |
| 3 | **Recipient/Destination** | same cross-SP replay, or the response to an ACS on another path/host of the same SP (staging vs production) | rejected: `Recipient`/`Destination` mismatch |
| 4 | **InResponseTo / unsolicited response** | complete SP-initiated login but submit a response whose `InResponseTo` belongs to a different `AuthnRequest` (start two logins; swap), and an IdP-initiated response when only SP-initiated is configured | rejected where only SP-initiated is allowed; accepting unsolicited responses enables login CSRF (force a victim's browser into the attacker's account) |
| 5 | **Lifetime** | read `NotBefore`/`NotOnOrAfter` and `SessionNotOnOrAfter`; replay after expiry; compare against clock skew | rejected with a skew of minutes, not days; very long `NotOnOrAfter` is a hardening finding |
| 6 | **Which element is signed** | note whether the Response, the Assertion or both carry `<Signature>` and which element each `Reference URI` points at; a Response signature is enough when it covers the assertion actually consumed, so test the signature reference and the consumed subtree (XSW, above), not which element directly contains `<Signature>`; the finding is an SP that verifies a signature over one element while consuming identity from another | the consumed assertion lies inside a verified signature's reference |
| 7 | **Binding confusion** | POST-binding response sent to the Redirect/Artifact endpoint and vice versa; a Redirect-binding message with the `Signature`/`SigAlg` query parameters removed or altered | signature required and verified per binding (the Redirect binding signs the query string, not an XML signature) |
| 8 | **RelayState** | set `RelayState` (in the SP-initiated request or the IdP-initiated POST) to `https://attacker.example/`, `//attacker.example`, `javascript:` and a path on the SP, then log in with your tester account | redirect only to same-site paths; arbitrary external redirect is an open redirect that leaks nothing by itself but chains into phishing and token handoffs (see `web-client-side` redirect-navigation) |
| 9 | **Logout** | forge an unsigned `LogoutRequest`/`LogoutResponse` for your own session at the SP's SLO URL | rejected unless signed and from the IdP |

Evidence: the captured message ID, the accepted request, and the session it created (one authenticated read-back), with the control (original login) succeeded once. Rows 2-3 are the OIDC `aud` mismatch class (`skill_ref('web-authz', 'oidc')`); row 4 is the SAML counterpart of OAuth `state` binding in `oauth.md`.

**Completion.** Each row is recorded as rejected/accepted/not applicable (state why, e.g. "single SP only: rows 2-3 not testable"). Remediation to cite: validate `Audience`, `Recipient`, `Destination`, `InResponseTo`, `NotOnOrAfter` and keep a one-time ID cache with entries retained for the assertion lifetime; accept only configured bindings; restrict `RelayState` to an allowlist; use a maintained SAML library with these checks on by default.
