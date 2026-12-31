# Unicode, Encoding and Parser Differentials (cross-cutting)

One check ("is this input safe?") runs at layer A (WAF, validator, allow-list, regex, sanitizer); the dangerous interpretation runs at layer B (database, shell, path resolver, HTML parser, mailer, URL fetcher). If A and B decode, normalise, case-fold or charset-convert differently, a string A approves is something else at B. Sink payload shapes stay in their skills (SQL `dbms-specific.md`, XSS `context-payloads.md`, SSRF `filter-bypass.md`, paths `web-authz`).

## Step 1 — Map the layers and the transform at each

For one parameter, write the chain (client → CDN/WAF → proxy → framework → validator → business code → sink) and ask per hop: URL-decode (how many times)? JSON `\uXXXX` unescape? charset decode (`Content-Type; charset=`, `<meta>`, DB connection charset)? Unicode normalisation (NFC/NFKC/NFKD) or case mapping? Windows ANSI/OEM code-page conversion? Truncation or null handling? Then place your probe where **A checks the raw form and B sees the transformed form**.

## Step 2 — Differential probes with an inert marker

Never start with an attack payload. Send a marker whose transformed form is visible and harmless, and see which layer echoes which form (response, error page, log, DB value, mail header):

| Transform class | Inert probe | What the echo tells you |
|---|---|---|
| Double URL decode | `%2541` | `%41`→ decoded once; `A` → twice |
| JSON unicode escape | `{"q":"\u0041"}` vs `A` | does the WAF match the raw JSON text or the parsed value |
| Compatibility normalisation (NFKC) | `ＡＢＣ` (fullwidth), `ǆ`, `ﬁ` (U+FB01), `K` (Kelvin sign U+212A), `ſ` (U+017F) | a layer folding these to ASCII `ABC`, `dž`, `fi`, `K`, `S` after the check |
| Case mapping | `ı` (dotless i, U+0131), `ß` upper→`SS` | length/identity changes after upper/lower-casing (allow-list on lowercase vs lookup on uppercase) |
| Best-fit ANSI (Windows) | `U+FF02` (fullwidth `"`), `U+FF07` (`'`), `U+00A5` (`¥`), `U+00AD` (soft hyphen) | ANSI (`*A`) API calls map unmappable code points to ASCII look-alikes: quotes, backslashes, `-` |
| Charset reinterpretation | `%bf%27` (GBK/BIG5/Shift-JIS lead byte swallowing the `\` that escaping added), `%81%5c` | lead byte + backslash becomes one character, leaving the quote bare (needs a multibyte connection charset together with byte-wise escaping) |
| Overlong / invalid UTF-8 | `%c0%af`, `%e0%80%af`, lone surrogates | legacy decoders (older IIS/Java/URL libraries) reading `/` where the filter saw bytes |
| Encoding by `Content-Type` charset | `application/x-www-form-urlencoded; charset=ibm500` or `utf-7` bodies | WAF reads raw bytes, backend decodes by the declared charset; supported charsets vary |
| IDNA/punycode, homoglyphs | `xn--…`, Cyrillic `а` for Latin `a` | hostname validation vs. resolution/ownership, mail domains |
| NUL / control / whitespace | `%00`, `%0a`, `\u00a0`, `\u2028` | C-string truncation vs length-prefixed strings; `$` regex anchors vs trailing `\n`; NBSP/`\x1c`–`\x1f` as whitespace in SQL, JS and header parsers |

## Step 3 — Escalate only the confirmed differential

1. **Prove the transform** with the inert probe (echo shows ASCII where you sent non-ASCII).
2. **Place the sink payload** using the sink skill, encoded so layer A does not match and layer B reconstructs it. Prove with that skill's safest marker.
3. **Negative control**: the plain ASCII version is blocked by A (shows A is the control), and the non-ASCII version with the transformable character replaced by a non-mapping character is *not* reconstructed.

## Named examples (match to the stack before trying)

- **Windows Best-Fit / "WorstFit"**: ANSI APIs convert UTF-16 to a code page, replacing unmappable characters with best-fit ASCII (path traversal, argument injection, command injection in Windows executables and CGI wrappers). Case: **CVE-2024-4577** (PHP-CGI on Windows, soft hyphen `0xAD` becoming `-`, turning query data into PHP command-line options; fixed in 8.1.29 / 8.2.20 / 8.3.8); Windows + PHP-CGI in affected locales only; version-check first and do not execute arbitrary options on a real target.
- **GBK/Shift-JIS escaping bypass**: `addslashes()`/`mysql_real_escape_string` without charset awareness plus `SET NAMES gbk` → quote re-exposed; prove with a `%bf%27` error difference, not data extraction.
- **Unicode normalisation after authorization** (account/tenant identifiers): `ǅ`, `ß`, dotless-i collisions between two identifiers that normalise to the same canonical form (account takeover via email/username collision) → `skill_ref('web-auth', 'reset-recovery')`.
- **Email as principal and delivery address**: an address is often both the lookup key for the account and the destination the token/mail goes to. Map the full chain: submitted address → app normalisation/IDNA → database comparison/collation → selected principal → token/session/invite binding → recipient. Test recovery, magic-link, invite, registration-uniqueness and OAuth account-linking flows with a variant set derived from the observed stack (case/accent-insensitive collation, NFC/NFKC, IDNA U-label/A-label, trailing dot, provider plus-address canonicalisation). The risky shape is a fuzzy lookup that selects one principal while delivery goes to the submitted address (attacker receives the protected user's token); as a negative control, look the address up exactly and send to the canonical address on record. In black-box testing report only the observed equivalence and routing; name a collation or normalizer only when source/config/version evidence supports it. Use an authorized test mailbox/domain, never spray recipients. A generic "email sent" reply proves nothing: demonstrate that the variant resolves to the protected principal, that the token or link it issues arrives in a mailbox the tester controls, and that redeeming it yields that principal's access; where you cannot observe either the delivery or the redemption, treat it as a follow-up and not a confirmed finding.
- **HTTP-layer differentials**: header-name/chunk/parser quirks are `skill_ref('web-injection-http', 'desync-parsing-quirks')`; JSON duplicate keys and comment/Unicode handling across two parsers (gateway vs service) are tested as parameter pollution (`parser-injection.md`) and, for API schemas, `skill_ref('web-api', 'authorization')`.
- **Email**: `skill_ref('web-injection-other', 'email-smtp')` (address parsers).
- **A file name in generated VB source** (ASP.NET on .NET Framework): curly quotes and U+2028 pass a check for `"` and line ends and act as both in the compiler → `references/aspnet-path-compilation.md`.

## Best-fit: which values cross an ANSI call, and on which code page

It applies to any value a Windows program reads through a narrow API: arguments, environment variables (`PATH_INFO`
included), current directory, file names; old PHP, Perl, Python and IIS components are the usual readers. The mapping
follows the host's ANSI code page: `¥` becomes `\` on 932, `₩` becomes `\` on 949, a soft hyphen (`%AD`) becomes `-` on
932/936/950, `à` becomes `a` on 1250. A UTF-8 code page, or wide APIs on both sides, ends it.

Probe where a check reads the wide form: `/cgi.pl/%E0dmin` against a rule on `/admin`; `..¥..¥` in a path; an upload
named `x．php` (fullwidth dot) against an extension list; fullwidth `＂` or `？` in an argument (these three fold on 1250
and 1252; 932, 949 and 950 have characters of their own for them). Proof: the ASCII form is
refused and the look-alike produces the ASCII effect on a file or argument you own.

## Code points cut to one byte

**Assumption:** a blocklist that did not see a character means the backend will not get it. A layer that stores a code
point in one byte keeps it modulo 256 (`String.fromCharCode` likewise wraps above `0xFFFF`), so a harmless-looking
character becomes the forbidden one.

**Signal:** `<`, quotes, `%`, CR/LF or a word is rejected, and the backend is Java, old, or writes your value into a byte
protocol (headers, mail, logs).

**Test:** first the inert form: `%C5%81` (U+0141) arriving as `A`. Then the byte you need: `%C4%BC` for `<`, `%C4%A2`
for `"`, `%C4%A7` for `'`, `%C4%8D%C4%8A` for CR LF (in your own request only, value `X-Probe: <marker>` after it).

**Proof:** the echo, log or received header shows the ASCII byte while the request held none, and the literal character
is refused.

**Not it:** browser re-encoding; entity decoding in HTML; a double URL decode.

**Siblings:** normalisation and best-fit, above; e-mail address parsers.

## Completion

Per tested parameter: the layer map, the inert-probe results table (sent vs echoed), the confirmed transform, the sink proof with the matching skill's marker, and the negative control. A WAF "block" without a confirmed transform is recorded as a negative, not retried with random encodings.
