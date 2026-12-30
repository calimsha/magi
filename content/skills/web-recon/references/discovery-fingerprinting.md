# Discovery & Fingerprinting

## Search Engine Discovery & OSINT (WSTG-INFO-01)

Find sensitive design/config info exposed directly (org's own site) or indirectly (third-party services, forums, code hosting).

Use several search engines — Google, Bing, DuckDuckGo, Baidu — plus infrastructure-focused engines **Shodan** and **Censys** (internet-connected devices/services/certs), and archival services — **Internet Archive Wayback Machine** (`https://web.archive.org/web/*/<target>` for a full snapshot calendar), **archive.ph**.

Search operators (form: `operator:query`): `site:` limits to a domain,
`inurl:` matches URL text, `intitle:` matches page title, `intext:`/
`inbody:` matches page body, `filetype:` matches a file extension.
```
site:owasp.org
site:example.com filetype:pdf
site:example.com inurl:admin
```
**Google hacking / dorking** chains operators to find sensitive content classes (files with usernames/passwords, sensitive directories, error messages, vulnerable files/servers). Starting dork list: [Google Hacking Database](https://www.exploit-db.com/google-hacking-database).

What to look for: network diagrams/configs, archived posts/emails from
admins or staff, logon procedures and username formats, leaked
usernames/passwords/private keys, third-party/cloud config files, revealing
error messages, and non-public environments (dev/test/UAT/staging).

**OSINT correlation**: Maltego maps relationships between domains, IPs, emails, and orgs.

## Web Server Fingerprinting (WSTG-INFO-02)

Identify web server type/version to target version-specific known vulnerabilities. An exact product and version goes to the `cve` helper (`cve-research`) with the evidence it came from — via the handler (see `web-recon`'s Next steps).

On a port a run reached, the server header and the technologies are on your row's map: read them there. The recipes below are for a port no run reached, or one whose product it did not name.

**Banner grabbing** — send a request, read the `Server` header and its field ordering:
```bash
curl -s -I http://<TARGET>/
# or manually:
printf 'HEAD / HTTP/1.0\r\n\r\n' | nc <TARGET> 80
```
Apache/Nginx/lighttpd have characteristic header field order even when the
`Server` string itself is obscured/removed — compare the *order* of
`Date`/`Server`/`Last-Modified`/`ETag`/etc. across a known-server sample set
to guess an obscured server's identity.

**Malformed requests** — default/error responses often leak server identity
even with headers stripped:
```bash
printf 'GET / SANTA CLAUS/1.1\r\n\r\n' | nc <TARGET> 80
```
Compare the resulting error page structure (Apache/Nginx/lighttpd default
400/404 pages all differ) against known signatures.

**Automated tools**: Nikto, Nmap (`-sV`), Netcraft (online).

Remediation: strip/obscure `Server` header (e.g. Apache `mod_headers`), front with a hardened reverse proxy, keep patched.

## Web Application Framework Fingerprinting (WSTG-INFO-08)

Identify the underlying framework/CMS to scope known-vuln research and understand expected file/folder conventions.

**HTTP headers** — `X-Powered-By`, and don't stop at the first match; a response can carry multiple framework-revealing headers simultaneously (e.g. `X-Powered-By: PHP/5.4.16` *and* `X-Generator: Swiftlet` naming the application framework separately from the language runtime):
```bash
curl -s -I https://<TARGET>/
```

**Cookies** — framework-default session cookie names are a stronger signal than headers:
| Framework | Cookie |
|---|---|
| WordPress | `wp-settings` |
| Laravel | `laravel_session` |
| CakePHP | `cakephp` |
| phpBB | `phpbb3_` |
| Django CMS | `django` |
| TYPO3 | `fe_typo_user` |
| DotNetNuke | `DotNetNukeAnonymous` |

**HTML source markers**:
```
WordPress: <meta name="generator" content="WordPress 3.9.2" />
Joomla:    <meta name="generator" content="Joomla! - ..." />
Drupal:    <meta name="Generator" content="Drupal 7 (https://drupal.org)" />
phpBB:     <body id="phpbb"
ASP.NET:   __VIEWSTATE
```

**Forced browsing / dirbusting** for framework-specific paths — look for them
in `inputs.tsv` first (`artifact_query`, `q="path=/wp-"`): its run tried
`common.txt` and read `robots.txt`. Request by hand what it does not hold:
response codes across `/wp-includes/`, `/wp-admin/`, `/wp-content/`
(403/302→login/200 pattern) confirm WordPress; a plugin's `CHANGELOG` file
discloses an exact, often outdated, version.

**Which list, by hand.** Wordlists grow with what the last pass found. `common.txt` (~4.7k words, SecLists
`Discovery/Web-Content/`) is the run's; start with it only where no run made that pass. Yours is `big.txt` (~20k) with
the extensions the stack calls for, on the hosts and directories the inputs table shows and where the first pass found
almost nothing, when your assignment asks for depth. `raft-medium-*` (30-60k) and the `DirBuster-2007_directory-list-*`
lists (87k and up) are for an assignment that asks for a deep pass. Recursion is bounded (`--depth 2`) and goes only
into directories a pass showed are real.

**File extensions** (`.php`, `.aspx`, `.jsp`) and **error messages**
(stack traces revealing `wp-content`/`functions.php` etc.) round out
identification.

Tools: **WhatWeb** (signature-based, string/regex/MD5/GHDB matching, Kali
default), **Wappalyzer** (browser extension, passive).

Hiding these markers slows scanning but is not a fix; remediation is patching.
