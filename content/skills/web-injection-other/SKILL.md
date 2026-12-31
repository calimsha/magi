---
name: web-injection-other
description: "Test non-SQL web injection in commands, code, LDAP, JNDI, mail, files, CSV, object binding and other parsers. OWASP WSTG non-SQL/XSS injection testing (WSTG-INPV-04/06/08/10-14/20-21) — HTTP Parameter Pollution, LDAP injection, SSI injection, IMAP/SMTP injection, code injection, JNDI/Log4Shell (${jndi:} → LDAP/RMI class load, CVE-2021-44228), LFI/RFI (PHP wrappers), OS command injection (filter-bypass catalogue, time/DNS exfil, polyglots), format string, ReDoS, mass assignment/autobinding, and CSV/formula injection. SSTI → web-injection-ssti; prototype pollution → web-injection-prototype-pollution; XML/XPath/XSLT → web-injection-xml; response splitting/smuggling/Host header → web-injection-http; SSRF → web-injection-ssrf; deserialization → web-injection-deserialization. Use whenever user input reaches a parser, interpreter, external service call, or autobinder that isn't a SQL query, XML processor, SSRF fetch, deserializer, template engine, or raw HTML/JS sink."
cwe: [CWE-77, CWE-78, CWE-88, CWE-90, CWE-93, CWE-94, CWE-97, CWE-98, CWE-134, CWE-235, CWE-470, CWE-915, CWE-917, CWE-1236, CWE-1333]
---

# Web Injection (Other) — Non-SQL/XSS Injection Classes

Confirm scope before running anything active — command injection, file write primitives (SSI `exec`, LFI-to-RCE chains), and ReDoS all risk service disruption. WSTG-INPV-03 (verb tampering) lives in `web-config`.

**Routing**: XML/XPath/XSLT → `web-injection-xml`; CRLF/response splitting/smuggling/Host header → `web-injection-http`; SSRF → `web-injection-ssrf`; deserialization → `web-injection-deserialization`; SSTI → `web-injection-ssti`; prototype pollution → `web-injection-prototype-pollution`.

## Using the references

Read the reference matching the sink you've found:

| Injection classes | Reference |
|---|---|
| Duplicate parameters read differently (HPP, INPV-04); an odd character answered "invalid" or by an upstream error (your value reaches the server's own API call); a directory lookup (LDAP, INPV-06) or webmail (IMAP/SMTP, INPV-10) | `references/parser-injection.md` |
| An LDAP filter injected with nothing shown (blind/error extraction); a quote or `7*7` that changes a formula, rule or expression field: code sinks per runtime (PHP/Node/Python/Ruby/Java/VBScript), inert proofs | `references/ldap-code-sinks.md` |
| `.shtml` or `<!--#` taking effect (SSI, INPV-08), input reaching `eval` (INPV-11), a Java service that logs your value (`${jndi:}`, Log4Shell CVE-2021-44228) | `references/code-ssi-jndi.md` |
| JNDI callback fires but classes do not load — JDK restriction table, local-gadget factories (BeanFactory, `MemoryUserDatabaseFactory`), `javaSerializedData`, Log4j 1.x/2.x variants, tool command shapes | `references/jndi-modern.md` |
| A parameter the app includes as a file (LFI/RFI) or hands to a tool such as ping, a converter or a package manager (INPV-12), a `/cgi-bin/` script on an old host: filter-bypass catalogue, argument injection, Windows batch-file arguments | `references/file-command-injection.md` |
| LFI confirmed in PHP and you need the escalation — sink classification, iconv filter chains and their libc/iconv conditions, session/log/proc/pearcmd sources, safe marker proof | `references/php-lfi-chains.md` |
| A contact, invite or share form that sends mail, a domain allow-list on addresses: header/envelope injection, `mail()` 5th-parameter, address parser differentials, SMTP smuggling (lab-only) | `references/email-smtp.md` |
| A WAF, validator or character blocklist is all that stops a payload: Unicode normalisation, best-fit/WorstFit, code points truncated to a byte, charset (GBK/UTF-7/EBCDIC), double-decode, NUL, with inert probes | `references/unicode-parser-differentials.md` |
| Live classic-ASP site (`.asp`, `ASPSESSIONID`): does request data choose the COM ProgID? harmless-construction proof (source audit: `skill_ref('code-audit-languages', 'classic-asp-vbscript')`) | `references/classic-asp-com.md` |
| ASP.NET on IIS (`.aspx`, `X-AspNet-Version`), a log with `/.../` or `(X(A))` paths: does the URL path reach the page compiler? three-dot alias, marker proof | `references/aspnet-path-compilation.md` |
| A create or update body that takes an extra field such as `role` (mass assignment, INPV-20); your text exported to CSV or Excel (formula injection) | `references/object-data-injection.md` |
| SSTI (INPV-18) → `web-injection-ssti` · Prototype pollution (no official WSTG ID) → `web-injection-prototype-pollution` | *(own skills)* |
| An upload, thumbnail or convert feature: engine fingerprint first, then ImageMagick, Ghostscript | `references/document-media-fingerprint-image.md` |
| Photo metadata shown, office-to-PDF (a spreadsheet's data source that loads with links and macros off), video preview, "export to PDF": ExifTool, LibreOffice, ffmpeg, LaTeX, HTML-to-PDF | `references/document-media-exiftool-office-pdf.md` |
| `%x` in input printing memory (format string, INPV-13), time that grows with input length (ReDoS), a payload stored now that fires elsewhere (INPV-14) | `references/dos-misc.md` |

## Structured inputs that validate

When a binary, positional, signed or length-prefixed input (a ticket/pass/barcode format, a fixed-field protocol message, an encoded blob) finally validates, what the validator owns is an open question, not the fixed fields. First establish the boundaries: which bytes it parses, which it authenticates (a signature, a MAC, a checksum over what range), and which it ignores. Keep a valid control that provokes no parse error, then test the regions a mutation does not invalidate:

- **Length, count and size fields** must match what you append; adjust them, and recompute ordinary checksums, so the parser still accepts the longer input.
- **Signed or MAC'd content:** appending past the authenticated range can still reach a sink; changing bytes inside the authenticated range just breaks the signature unless you have a legitimate re-signing path (a real key, a format that omits the check when a field says so). Test beyond the coverage, not inside it.
- **Trailing data** after the last parsed field, optional and repeating sections, extension or vendor-reserved areas, and free-form text or identifier fields.
- **Downstream consumers** of each region: what the DB, template engine, shell or interpreter, URL fetcher, object decoder, log or second endpoint does with the stored or echoed value.

If every region is authenticated end to end, that is the boundary to report, not a blocker.

## Next steps

Mass assignment and IDOR (`web-authz`) are often the same root cause on different endpoints. WSTG overall framework and report structure: `web-methodology`.

- An uploaded file is what an LFI/inclusion or command-injection route needs (polyglot, `zip://`/`phar://` carrier, SVG/ImageMagick processing) or the injection sink is a file-processing pipeline → `skill_ref('web-business-logic', 'file-upload')` for upload-validation bypasses; the inclusion side stays in `references/php-lfi-chains.md` and `references/file-command-injection.md`.
- Server-side converter fed by an upload or URL (ImageMagick, Ghostscript, ExifTool, LibreOffice, ffmpeg, LaTeX, wkhtmltopdf/Chrome/WeasyPrint): fingerprint the engine, then per-engine file-read/SSRF/RCE-class proofs → `skill_ref('web-injection-other', 'document-media-fingerprint-image')` (fingerprint first) then `document-media-exiftool-office-pdf`.
