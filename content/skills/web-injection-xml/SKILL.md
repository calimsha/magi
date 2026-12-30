---
name: web-injection-xml
description: "Test XML parsers, XPath and XSLT for XXE, blind disclosure, SSRF, query injection and transform-based file access or execution. OWASP WSTG XML-processing injection testing (WSTG-INPV-07/09) — XML metacharacter discovery, tag injection, CDATA-to-XSS, classic XXE file-read/SSRF, XXE DoS (billion laughs), error-based blind XXE via redefined DTD entities (incl. local-DTD-only), OOB blind XXE with PHP-filter base64 exfil, WAF-bypass encoding, XInclude XXE without DOCTYPE, XXE on JSON endpoints via Content-Type juggling, XXE via exotic formats (SVG/SOAP/DOCX/XLSX), XPath injection (incl. blind), and XSLT injection (document() file-read/SSRF, EXSLT file-write, RCE via PHP-wrapper/Java/.NET transforms). Use whenever user input reaches an XML parser, XPath query, or XSLT transform."
cwe: [CWE-91, CWE-611, CWE-643, CWE-776]
---

# Web XML Processing Injection — XXE, XPath, XSLT

**Routing**: this skill holds every XML-processing-pipeline attack (parsing, path-querying, transforming). Other non-SQL/XSS injection classes stay in `web-injection-other`; HTTP-framing/header injection is `web-injection-http`, SSRF is `web-injection-ssrf`, insecure deserialization is `web-injection-deserialization`. Confirm scope before running the DoS payloads in `references/xxe.md` — entity-expansion bombs are a real availability risk, not just a probe.

## Using the references

| Class | Reference |
|---|---|
| XML, SVG, DOCX or XLSX the server parses, JSON also taken as `application/xml` (XXE, WSTG-INPV-07) | `references/xxe.md` |
| A login or lookup over XML broken by `'` (XPath, WSTG-INPV-09), a stylesheet you influence (XSLT) | `references/xpath-xslt.md` |
| A WSDL service, a .NET client given your WSDL URL (SOAPwn, `file://`), JSON or fields turned into XML (Magento CVE-2024-34102), PHP that checks before a second parse, **blind XPath** extraction (1.0/2.0) | `references/soap-nested-xxe-blind-xpath.md` |

## Next steps

XXE via file-upload/format-conversion overlaps `web-business-logic`'s Malicious File Contents section. XXE and SSRF are the same "server issues an attacker-directed request" primitive from different entry points — see `web-injection-ssrf` for the SSRF filter-bypass catalogue once an XXE-driven outbound request is confirmed. WSTG overall framework and report structure: `web-methodology`.

- An XXE-driven fetch of an internal address whose response shows a cloud metadata service answering (instance-identity or credential-path content, not just a listener hit) → `skill_ref('web-injection-ssrf', 'metadata-endpoints')` for that provider's request shapes and its stop-and-route rule; it names the provider skill that matches the service that answered.
