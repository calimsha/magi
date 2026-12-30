---
name: web-injection-deserialization
description: "Test server-side deserialization across Java, .NET, PHP, Python, Ruby and Node for gadget chains, object injection and ViewState forgery. OWASP WSTG-consistent Insecure Deserialization testing (no official WSTG ID — corpus extension) — detecting deserialization sinks via byte-signature/base64-header fingerprinting across Java/.NET/PHP/Python/Ruby/Node, then exploiting each by language — Java ysoserial gadget chains + Jackson polymorphic type-hint abuse + JSF ViewState forgery, .NET ysoserial.net/ysonet formatter+gadget pairing + ViewState forgery, PHP POP chains (phpggc) + type-juggling + Phar, Python pickle/PyYAML/jsonpickle __reduce__, and other languages (Ruby Marshal/YAML universal gadgets, Node node-serialize IIFE). Use whenever an opaque serialized blob (cookie, hidden field, JSON/XML body, ViewState) is reconstructed server-side into a live object."
cwe: [CWE-502]
---

# Web Insecure Deserialization

**Family boundary**: this skill covers deserialization reached through a *web request*: cookies, hidden form fields, JSON/XML API bodies, ViewState-style client-state parameters. The same Java/.NET gadget mechanics reached through a directly-exposed network service or RMI registry are `internal-methodology`'s (`skill_ref('internal-methodology', 'middleware')`; its Java & .NET Insecure Deserialization section covers JSF ViewState default secrets and RMI-delivered payloads). Other injection classes: `web-injection-other`; HTTP framing `web-injection-http`; XML `web-injection-xml`; SSRF `web-injection-ssrf`.

**SSTI overlap**: when a JVM/.NET template sink is closed but a serialized blob is reachable (or a template engine *deserializes* attacker input), see `web-injection-ssti`.

## Insecure Deserialization (no official WSTG ID — corpus extension)

Objective: get the app to reconstruct an attacker-supplied byte stream into a live object graph; the deserializer is the code-execution primitive, via "magic" methods (constructors/destructors/wakeup hooks) or callable references that fire during reconstruction.

## Fingerprint the format first, then route

The gadget chain is **language- and formatter-specific**: identify the format before crafting a payload, then read the matching reference.

**Where it surfaces in HTTP traffic** — opaque base64/hex blobs in any of these, matched against the
signatures below:
```
Cookie: session=rO0ABXNyAB4...
<input type="hidden" name="__VIEWSTATE" value="/wEPDwUKLTY...">
{"token":"YToyOntpOjA7czo0OiJYVldB..."}
?data=gASVDAAAAAAAAACMCG9zLnN5c3RlbQ==
```

**Detection signatures** (byte/string, in a captured cookie/field/body):

| Language / format | Header (hex) | Header (base64/text) |
|---|---|---|
| Java serialized object | `AC ED 00 05` | `rO0` |
| Java, gzip-wrapped | — | `H4sIAAAAAAAAAJ` |
| .NET `BinaryFormatter` | `00 01 00 00 00 FF FF FF FF 01` | `AAEAAAD` |
| .NET ViewState | `FF 01` | `/w` |
| PHP serialized | `4F 3A` (`O:`) | `Tz` — also raw `a:`/`s:`/`i:`/`b:` prefixes visible unencoded |
| Python pickle (protocol 4) | `80 04 95` | `gASV` |
| Ruby Marshal | `04 08` | `BAgK` |

Also fingerprint via `Content-Type: application/x-java-serialized-object`, and via **error-message
oracles** — a stack trace naming `ObjectInputStream`, `unserialize()`, `pickle`, `BinaryFormatter`, or
`Marshal.load` on malformed input confirms both the sink and the language before you've sent a single
crafted payload.

**Cross-language tooling**: Burp **Freddy** flags likely deserialization in requests/responses across
Java/.NET/PHP/Python/Ruby/Node; **GadgetProbe** brute-forces a remote Java classpath; per-language
exploit tools (ysoserial, ysoserial.net/Blacklist3r, phpggc, marshalsec) are named in each reference.

**Out-of-band canary before RCE (all languages).** Every gadget in the references below is a live command-execution
primitive the instant the target deserializes it — not a passive probe. Before sending an RCE chain,
confirm the sink actually processes your stream with a **no-RCE out-of-band canary** (a DNS/HTTP
callback: Java `URLDNS`, a PHP/Python object touching a URL, etc.). A callback proves the sink exists
and the delivery encoding is right, at zero risk to the target.

## The object's own fields, before any gadget

**Assumption:** the client returns the object as the server issued it.
**Signal:** the decoded blob reads as the app's own data: `admin`, `role`, a user id, a username, a file path.
**Test:** in your own session, change one value and re-encode it the same way: `s:5:"admin";b:0;` → `b:1`.
- In PHP a changed string needs its `s:<length>:` in bytes, an added property the object's count; a private or
  protected name holds NUL bytes (`\0User\0role`, `\0*\0role`), so edit the decoded bytes, not copied text.
- A path a feature acts on (an avatar or export file opened on display, unlinked on account deletion) is pointed at a
  canary file you created, using a throwaway account (gate: `destructive` where the feature deletes).

**Proof:** the changed right or identity takes effect; the canary is returned or gone.
**Not it:** a signature or MAC refuses any change: look for the key.

## Using the references

Fingerprint (above), then read only the language that matched:

| Language / format | Reference |
|---|---|
| Java — raw serialization (ysoserial inventory, JRMP, JEP 290 filters, the app's own serializable classes), Jackson/FastJSON typing, JSF ViewState | `references/java.md` |
| .NET — `BinaryFormatter`/`LosFormatter`/etc via ysoserial.net/ysonet (gadget inventory, `--fullhelp`, formatter status incl. .NET 9), ViewState forgery | `references/dotnet.md` |
| PHP — POP chains (phpggc version fit), type-juggling, Phar (PHP < 8.0 implicit trigger), `allowed_classes` | `references/php.md` |
| Python — pickle (restricted unpicklers, ML/cookie sinks), PyYAML, jsonpickle | `references/python.md` |
| Other languages — Ruby (Marshal/YAML version windows, 3.4, safe loaders), Node.js (node-serialize) | `references/other.md` |
| React Server Components / Next.js Server Actions (`Next-Action`, `text/x-component`) — React2Shell CVE-2025-55182 versions and detection ladder, action-endpoint testing | `references/rsc-modern-frameworks.md` |

## Noise / risk

Confirm scope before sending — use the OOB canary above to verify the sink first, and prefer
`id`/`whoami`/`sleep N` over anything that writes or deletes on first contact. A deserialization RCE
fires server-side automatically, so there is no "safe" exploratory payload once you go past the canary.

## Next steps

`web-methodology` covers the overall WSTG framework and report structure.

- A signed or length-prefixed blob validates and the probes in its fixed fields are inert → find which bytes its signature or checksum covers, then test the bytes it does not (trailing data with the length adjusted, optional sections) for the decoder: `web-injection-other`, section "Structured inputs that validate".
