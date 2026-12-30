# Email Attack Surface — Header Injection, Address-Parser Differentials, SMTP Smuggling

Extends the IMAP/SMTP section of `parser-injection.md` (webmail command injection). Covers the three other mail-related classes: (1) **header/envelope injection** in forms that send mail, (2) **email-address parser differentials** that defeat domain allow-lists and verification, (3) **SMTP smuggling** at the MTA layer. Host-header-driven reset-link poisoning is `skill_ref('web-injection-http', 'host-header')` / `skill_ref('web-auth', 'reset-recovery')`.

**Safety rules for every test here**: send only to mailboxes you own or an approved capture sink (a lab Mailpit/MailHog, an engagement-provided inbox); never to third-party or real-user addresses; one message per probe, no loops; mail you cause to be sent is an outbound side effect of the target, so name the volume in your approval when probing production. Spoofed-sender tests (3) are lab-only unless the engagement explicitly authorizes spoofing a domain you control.

## 1. Header and envelope injection in send-mail features

Features: contact/feedback, "email a friend", invite, report-abuse, newsletter sign-up, reset/verification, order confirmation with user-supplied name/subject/reply-to.

1. **Map which fields reach headers or the envelope**: `To`, `From`, `Reply-To`, `Subject`, display name, `Cc/Bcc`, custom headers, the SMTP `MAIL FROM`/`RCPT TO`.
2. **CRLF probe (inert)**: put `x%0d%0aX-Probe: <marker>` (and `%0a`, `%0d`, `\r\n`, `%E5%98%8A%E5%98%8D` (Unicode that some stacks map to CR/LF after charset conversion)) in the field and look at the **received message source** in your owned inbox: a new header `X-Probe` = injection. Display-only reflection is not proof.
3. **Impact tiers** (prove with your own addresses): add `Bcc: <your owned address>` → copy delivered (relay abuse / spam / data exposure); `Content-Type`/MIME boundary injection → body control (phishing content from the target's trusted domain); `Subject` newline → new header; `To` with multiple recipients (`a@x,b@y`, `;`) where only one is allowed.
4. **Library facts**: modern mailers reject CR/LF in header values (PHPMailer, Nodemailer, Python `email` policies raise); raw string-built headers and PHP `mail()` additional headers do not. In PHP `mail()`, the **5th parameter** (`additional_parameters`) goes to the sendmail command line: user input there allows sendmail option injection (`-X<file>` log-to-file writes, `-C<config>`), which is a file-write/RCE-class issue: look for `-f` envelope sender built from user input (`mail($to,$s,$m,$h,"-f".$_POST['email'])`); prove only with a benign option (e.g. an invalid `-f` value producing an error difference) and treat file-write options as gated.
5. **Negative control**: same field with the CRLF removed produces a normal message; a stack that strips CR/LF shows the header text merged into the value.

## 2. Email-address parser differentials (allow-list / ownership bypass)

Applies where the app **parses** an address to decide something — domain allow-list (`@company.com` only), SSO tenant mapping, invitation/“verify you own the domain”, rate limiting, routing — and a second component (the MTA, an IdP, the mailer library, a database collation) parses it again.

Probe families (always with a domain **you control** as the intended destination, and an owned catch-all to see where mail lands):

| Family | Shape | What disagrees |
|---|---|---|
| Quoted local part | `"a@target.com"@attacker.example` · `"a b"@attacker.example` | validator sees `@target.com` before the quote ends; MTA routes to the real domain after the quoted atom |
| Comments / parentheses | `a(@target.com)@attacker.example` · `a@attacker.example(target.com)` | parser strips comments in one component only |
| Encoded words (RFC 2047) | `=?utf-7?q?…?=@attacker.example` · `=?iso-8859-1?q?=41?=@x` · `=?us-ascii?q?…?=` | an email library decodes `=?charset?…?=` in the local part, the validator does not |
| Multiple `@`, source routes, `%`, `!` | `a@target.com@attacker.example` · `a%target.com@attacker.example` · `a@target.com,b@attacker.example` | where the split happens; legacy `%`-hack routing |
| IDN/Unicode | punycode `xn--` domains, fullwidth `＠`/`．` after NFKC | normalisation applied after the check → `skill_ref('web-injection-other', 'unicode-parser-differentials')` |
| Whitespace/control | `a@attacker.example\x00.target.com`, trailing `\n` | `$`-anchored regex vs C-string handling |

Exact shapes, `allowed.example` being the domain the check wants and `you.example` yours:

- `=?x?q?collab=40you.example=3e=00?=x@allowed.example`: an encoded word in an unknown charset decodes to
  `collab@you.example>` and a NUL, ending the recipient early. Some systems refuse an unknown charset: repeat with
  `utf-8` and `iso-8859-1` for `x`. Also try `b` for `q`, `utf-7` as the charset, `_` as space.
- `collab%you.example(@allowed.example` (Postfix source route; the `(` opens a comment over the rest).
- `you.example!collab\@allowed.example` (Sendmail UUCP form).
- Malformed punycode such as `x@xn--0049.example`, which a defective IDN library decodes to `,` (`xn--0117` to `@`)
  after the check has passed.

Try them on registration, e-mail change, invitation, SSO domain allow-lists and support desks. The proof is the
`RCPT TO` your own mail listener receives against the domain the application recorded; a display name or a plus address
is not a differential.

Method: (1) learn what the app *accepts and echoes*; (2) learn what the **mail layer** sends to (owned catch-all/log); (3) a family is a finding only when the app's decision uses one parse (allowed domain) and delivery/identity uses another (your domain). Prove with a verification mail or domain-ownership flow on **your own** tenant; never register a victim's domain.

## 3. SMTP smuggling (MTA-layer end-of-data confusion)

Applies to **mail infrastructure the engagement owns or has scoped**, not to web forms: an outbound MTA/relay (A) that forwards a non-standard end-of-DATA sequence verbatim to a receiving MTA (B) that treats it as the real terminator, letting trailing bytes be parsed as new SMTP commands (a second, spoofed message). CVEs: Postfix CVE-2023-51764, Sendmail CVE-2023-51765, Exim CVE-2023-51766.

- The non-standard terminators are `<LF>.<LF>` and `<LF>.<CR><LF>` (further variants exist) versus the standard `<CR><LF>.<CR><LF>`. The spoofed mail passes SPF-based DMARC when the MAIL FROM domain is hosted at relay A and B accepts A's IP.
- **Applicability test (read-only first)**: fingerprint A and B (banner/EHLO, version), whether B enforces strict line endings (Postfix `smtpd_forbid_bare_newline`, `smtpd_forbid_unauth_pipelining`; Exim/Sendmail fixed versions), and whether A normalises or rejects bare LF in DATA.
- **Proof is lab-only or against an MTA pair you own**: send one message containing a non-standard terminator followed by `MAIL FROM`/`RCPT TO`/`DATA` for an address in an owned domain; success = two messages received by B from one transaction. Do not craft mail spoofing a third-party domain or a real user. Report the pair, versions and config deltas, not a spoofed mail to a victim.
- Scanner verdicts for smuggling can be false positives; confirm with a received-message differential.

## Completion

Per class: the field/parse path tested, the owned-inbox/message-source evidence (headers shown raw), the negative control, the volume of mail sent, and remediation (reject CR/LF in header values at the mailer API, build headers with a library, validate then **use the parsed canonical address** consistently, strict SMTP line endings and patched MTAs).
