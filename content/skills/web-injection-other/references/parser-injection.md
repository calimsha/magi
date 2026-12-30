# Parser & Protocol Injection — HPP, LDAP, IMAP/SMTP

## HTTP Parameter Pollution (WSTG-INPV-04)

Exploit inconsistent handling of duplicate same-named parameters to bypass filters or hijack a value a security check didn't see. Every stack differs:

| Backend | Behavior on `?color=red&color=blue` |
|---|---|
| ASP.NET/IIS, .NET Core/Kestrel | Concatenated: `red,blue` |
| PHP/Apache, IBM Lotus Domino | Last occurrence: `blue` |
| JSP/Tomcat, Jetty, Node/Express, mod_perl, mod_wsgi | First occurrence: `red` |
| Python/Zope | List: `['red','blue']` |

**Impact shapes**: WAF bypass (`?page=select 1&page=2,3 from table`: each piece passes the filter, the app concatenates them) and auth bypass (the check reads the *first* `blogID` while the operation uses the *second*: `blogID=attackerblogid&blogID=victimblogid`).

Test methodology (manual, not scanners): baseline three requests per parameter — (1) normal value, (2) tampered value, (3) both combined (`par1=val1&par1=TAMPERED`) — and diff all three responses. If (3) differs from *both* (1) and (2), an impedance mismatch exists (different backend components read different occurrences).
```
https://example.com/?mode=guest&search_string=kittens&num_results=100&search_string=puppies
```
For JSON bodies, duplicate the key directly:
```json
{"search_string": "kittens", "search_string": "puppies"}
```

**Client-side HPP**: pollute a parameter with `%26HPP_TEST` and look for *url-decoded* occurrences (`&HPP_TEST`) reflected into `data`/`src`/`href` attributes or form actions — hijacks client-side resource loading even when server-side handling is fine.

## Server-side parameter pollution (your value inside the server's own API call)

**Assumption:** a value placed into a server-built URL, path or JSON document stays data. An encoded `#`, `&`, `=`, `/`
or a quote changes the internal request while the outer one looks ordinary.

**Signal:** search, profile or settings features in front of an internal service; an odd character answers with
"unchanged", "invalid" or an upstream error.

**Where:** query values, REST path segments, and body fields the server re-serializes (`PATCH /users/{id}` assembled by
string joining).

**Test** (your own accounts, harmless values; each against the same value double-encoded as control):
- Truncate: `name=<you>%23foo`. An error naming a parameter you never sent (`Field not specified`) is one the internal
  call appends after your value: supply it, `name=<you>%26field=x%23`, then try values (names from the client's script
  and forms) once the error turns to an invalid value
- Add: `name=<you>%26email=foo`
- Override: `name=<you>%26name=<your-second-account>`
- Path: `name=<you>%2f..%2f<your-second-account>`; `.%2f<you>` answered by the same record says the value sits in the
  path, and a route error on `<you>%23` or `<you>%3f` that segments follow it. Climb with `..%2f%23`, one more `..%2f` at
  a time, until the error changes, then ask for the API's definition at that depth
  (`..%2f..%2f..%2f..%2fopenapi.json%23`): its route templates give the other segments and versions to call the same way
  (`..%2f..%2fv1%2fusers%2f<you>%2ffield%2f<field>%23`)
- JSON: `{"name":"<you>\",\"access_level\":\"<your-current-level>"}`; in a form body,
  `name=<you>","access_level":"<your-current-level>`

**Proof:** the internal request visibly changes: a different record, an injected parameter taking effect, a field the
form never offered accepted upstream. A reset token or password field that reads back is proven on your second
account only. An identical response can still differ in time: `skill_ref('web-methodology',
'tooling-and-fuzzing')`, "Timing oracles".

**Not it:** the front end itself reading the duplicate (HPP above); the value echoed in an error; a backend that ignores
the extra parameter.

## LDAP Injection (WSTG-INPV-06)

Inject LDAP search-filter metacharacters to bypass auth or dump directory contents. LDAP filters use Polish (prefix) notation: `find("(&(cn=John)(userPassword=mypass))")`.

Metacharacters: `&` AND, `|` OR, `!` NOT, `=` equals, `~=` approx, `>=`/
`<=` comparison, `*` wildcard, `()` grouping.

**Wildcard enumeration**:
```
searchfilter="(cn="+user+")"
?user=*   →  (cn=*)   matches every object
```

**Auth bypass** — same always-true logic as SQLi:
```
searchlogin = "(&(uid="+user+")(userPassword={MD5}"+md5(pass)+"))"
user = *)(uid=*))(|(uid=*
pass = password
→ (&(uid=*)(uid=*))(|(uid=*)(userPassword={MD5}...))
```
Result: logs in as the *first* entry in the LDAP tree, credentials irrelevant.

## IMAP/SMTP Injection (WSTG-INPV-10)

Inject raw IMAP/SMTP protocol commands through a webmail front-end that doesn't sanitize input before passing it to the backend mail server.

Identify vulnerable parameters by fuzzing standard values: null the
parameter, substitute a random value, append extra tokens, inject special
chars (`\ ' " @ # ! |`), or remove it entirely — then classify the
response: **S1** (explicit error/malformed-request message) or **S2**
(silently fails to perform the operation) both indicate injection; S3
(succeeds normally) doesn't.
```
https://<webmail>/src/view_header.php?mailbox=INBOX%22&passed_id=46105
→ "ERROR: Bad or malformed request. Query: SELECT "INBOX""..."
```
Error messages that echo the underlying IMAP command/params reveal exactly what to inject around. Injection structure is always **header** (end of the expected command) + **body** (your injected command, CRLF-terminated) + **footer** (start of the next expected command); commands must be separated by CRLF (`%0d%0a`):
```
https://<webmail>/read_email.php?message_id=4791 BODY[HEADER]%0d%0aV100 CAPABILITY%0d%0aV101 FETCH 4791
```
Unauthenticated injection is typically limited to `CAPABILITY`, `NOOP`,
`AUTHENTICATE`, `LOGIN`, `LOGOUT` — full command access usually requires
an authenticated context first.

Blind LDAP extraction → `ldap-code-sinks.md`. Mail-sending forms (CRLF header injection, `mail()` options), address-parser differentials and SMTP smuggling → `email-smtp.md`. Encoding/normalisation bypass of any filter → `unicode-parser-differentials.md`.
