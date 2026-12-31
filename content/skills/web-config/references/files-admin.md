# Sensitive Files, Admin Interfaces & Permissions

## Sensitive File Extensions & Unreferenced Files (WSTG-CONF-03; v4.2 split it into CONF-03 extensions and CONF-04 backups)

Objective: find files the web server serves that it shouldn't — leftover source, backups, or config that leak credentials/logic.

**Never-serve extensions**: `.asa`, `.inc`, `.config`. **Check-before-serving**: archives (`.zip`/`.tar`/`.gz`/`.rar`), `.java`, `.txt`, `.pdf`, Office formats, backup markers (`.bak`, `.old`, `~`).

```bash
# Direct request against a suspected leftover file
curl -s https://<TARGET>/connection.inc
# e.g. reveals: mysql_connect("127.0.0.1", "root", "password")
```

**Backup/unreferenced file discovery** — infer from naming (`viewuser.asp` found → try `edituser.asp`/`adduser.asp`/`deleteuser.asp`; `/app/user` → `/app/admin`/`/app/manager`), clues in published content (HTML comments naming hidden pages, JS with conditionally-rendered admin links, disabled-submit forms posting to a live endpoint), and `robots.txt` `Disallow` entries.

```bash
# Use the installed fuzzer over one explicit in-scope host, not a shell wordlist loop.
ffuf -w wordlist.txt -u 'https://<TARGET>/FUZZ' -t 1 -rate 1 \
  -mc 200,301,302,401,403,500 -of json -o results.json
# Stay within the engagement's rate limit; obtain any required noise approval first.
```
Guess more by appending known extensions (`~`, `bak`, `txt`, `src`, `dev`, `old`, `inc`, `orig`, `copy`, `tmp`, `swp`) before/after/instead of the real extension of every enumerated filename; `login.asp.old` is served as plaintext, disclosing the source of `login.asp`.

**Windows 8.3 short-filename quirk** — a file blocked under its long name may resolve under a short one (`file.phtml` → `FILE~1.PHT`); test when an access rule blocks the long name but the handler mapping may catch the short form. Also defeats deny-list filters that ignore OS filename expansion: `C:\Program Files` → `C:\PROGRA~1`.

Tools: Nessus, Nikto2, wget/curl for mirroring, Burp/ZAP, Screaming Frog.

## Admin Interface Enumeration (WSTG-CONF-04)

Objective: find privileged interfaces that aren't meant to be publicly discoverable.

```bash
# Common guesses
curl -s -o /dev/null -w "%{http_code}\n" https://<TARGET>/admin
curl -s -o /dev/null -w "%{http_code}\n" https://<TARGET>/administrator
```
Vectors: directory/file guessing (`/admin`, `/administrator`, Google dorks), comments/links in client-side code, default install documentation, publicly known default paths (WordPress etc.), an alternate port (Tomcat admin often on 8080), and parameter/cookie tampering (`<input type="hidden" name="admin" value="no">`, a cookie like `useradmin=0`).

**Management and debug surfaces** (Spring Boot `/actuator/*`, Symfony `/_profiler` and `/_fragment`, Laravel `/_ignition/*`, Werkzeug `/console`, Django `DEBUG` pages, GraphQL IDEs such as `/graphiql`, `/playground`, `/altair`, config files `/.env` and `/config.json`): the read-only probe table, version prerequisites and the secret-to-code-execution or forgery chains are in `references/framework-debug-php-java.md`/`references/framework-debug-python-ndays.md`. A `/.env` or `/config.json` hit is reported by key *names* and location; do not paste the secret values into evidence.

Framework-specific default paths worth a direct check:
```
PHP:      /phpinfo /phpmyadmin/ /mysqladmin/ /dbadmin /xmlrpc.php
WordPress: wp-admin/ wp-admin/admin-ajax.php
Joomla:   /administrator/index.php?option=com_login
Tomcat:   /manager/html /host-manager/html /manager/text /tomcat-users.xml
Apache:   /server-status /httpd.conf
Nginx:    /nginx_status /nginx.conf
```
Once found: try the parameter-tampering/comment-derived bypasses first (a URL that names a page and a service or action: `skill_ref('code-audit-methodology', 'authz-mechanism-mapping')` § A second selector names another handler); only fall back to brute-forcing credentials if those fail, and watch for account lockout on the admin account specifically.

Tools: ZAP Forced Browse, THC-Hydra (form-based brute force), FuzzDB
predictable-filepath lists, CIRT default password list.

## File Permissions (WSTG-CONF-07)

```bash
ls -la /path/to/check/
namei -l /path/to/check/    # recursive permission listing
```
Check web/config/sensitive-data/log/executable/database/temp/upload directories. World-readable config files holding API tokens or DB creds are a common finding after any foothold. Windows: AccessEnum, AccessChk.

Rate an exposed file or admin surface by what it hands over: `skill_ref('web-recon', 'metafiles-content')`,
"Severity of an information exposure". A reachable admin interface with default or no credentials is its own
finding, rated by what the access lets you do.
