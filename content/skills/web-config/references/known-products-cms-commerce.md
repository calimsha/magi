# Known Web Products — Fingerprint, Version, Advisory, Safe Proof

Work every product in the same order; stop at the proof grade you are cleared for (`skill_ref('web-methodology', 'effect-proofs')`).

1. **Fingerprint** read-only (table per product). Record the evidence (path, header, hash).
2. **Version**: the most specific source wins; a version found only in a stale file or asset query string is a lower-confidence guess.
3. **Advisory lookup**: hand product + exact version + evidence to the cve helper (`skill_load('cve-research')`, craft in `skill_ref('cve-research', 'sources')`). The helper reads NVD/KEV/vendor records and returns the CVE facts; do not match ranges from memory. The CVEs named below are triage hints, all in the CISA KEV catalog unless marked *not KEV*. Version ranges appear only where the vendor advisory states them; otherwise take the range from the helper.
4. **Misconfig classes** first: they apply to every version and need no exploit.
5. **N-day proof**: version-and-prerequisite check, then at most a harmless marker (arithmetic result, `/etc/hostname`, version string). Anything that executes code, writes a file, changes state or pulls credentials/data is `state-change`/`capability`: behind its gate, on an owned or authorised target only. Never ship a shell, dump data or drop a webshell as proof. Out-of-band canary only through interactsh/Collaborator.

Completion criterion: per product, one row of (evidence, version, confidence, CVE list from the helper, proof grade reached, cleanup done).

## Generic scanners (detect-only)

| Tool | Syntax | Notes |
|---|---|---|
| httpx | `httpx -u URL -td -title -server -sc -json` | tech-detect (Wappalyzer-style); `-td` is the flag |
| WhatWeb | `/usr/local/rvm/gems/ruby-3.2.2@whatweb/wrappers/ruby /opt/tools/WhatWeb/whatweb -a 1 URL` | `-a 1` stealthy single request; `-a 3` aggressive |
| nuclei | `nuclei -u URL -tags tech,detect -severity info` | detection class only; exploit-class templates need the gate. Tag names vary per template: check `nuclei -tl` / `-tgl` before relying on a tag |

## WordPress

| Fingerprint | Detail |
|---|---|
| Paths | `/wp-login.php`, `/wp-admin/` (302 to login), `/wp-content/`, `/wp-includes/`, `/xmlrpc.php` (GET answers "XML-RPC server accepts POST requests only"), `/wp-json/` |
| Version | `<meta name="generator" content="WordPress x.y.z">`; `/feed/` `<generator>` URL; `/readme.html`; `?ver=` on `/wp-includes/` assets (core), on `/wp-content/plugins/<slug>/` assets (that plugin's version, often stale) |
| Plugin/theme version | `/wp-content/plugins/<slug>/readme.txt` (`Stable tag:` is the latest release, the header may differ), `/wp-content/themes/<slug>/style.css` (`Version:`) |

**WPScan** (wpscan.com, `wpscan --help`): `/usr/local/rvm/gems/ruby-3.2.2@wpscan/wrappers/ruby /usr/local/rvm/gems/ruby-3.2.2@wpscan/bin/wpscan --url URL --user-agent "$UA" --enumerate vp,vt,u,cb,dbe --plugins-detection mixed --api-token $TOKEN -o recon/wpscan.json -f json`.
- `-e` values: `vp` vulnerable plugins, `ap` all plugins, `p` popular plugins, `vt`/`at`/`t` themes, `tt` timthumbs, `cb` config backups, `dbe` DB exports, `u` users (id range, `u1-20`), `m` media. `--plugins-detection passive|mixed|aggressive`; `aggressive` requests every known slug (noisy, rate-limit risk).
- **API token**: without `--api-token` WPScan lists versions and enumerates but shows *no* vulnerability data. The token is the operator's credential (free tier is daily-request-limited, check the plan on wpscan.com); take it from the harness secret store, never paste it in notes or evidence. No token: enumerate with WPScan, then send plugin/theme slugs + versions to the cve helper.
- `--throttle <ms>`, `--disable-tls-checks` as scope and noise require. Password attack (`--passwords`, `-U`) is credential guessing: gate, lockout check first.

**Misconfig classes**
- **User enumeration (read-only)**: `GET /wp-json/wp/v2/users` (JSON `slug` = login name; blocked on some hardened sites), `GET /?author=1` follows a redirect to `/author/<login>/`, login error wording differs between bad user and bad password. Negative control: a nonexistent id (`/?author=99999`) returns 404/home, not a redirect.
- **xmlrpc.php**: `POST` with `<methodCall><methodName>system.listMethods</methodName></methodCall>` lists methods. Finding grade: `wp.getUsersBlogs`/`system.multicall` enabled (password-guess amplification, brute-force is gated), `pingback.ping` enabled (SSRF/port-probe primitive; prove only with an interactsh canary URL). Negative control: 403/404/disabled response is not a finding.
- **Backups and leaks**: `wp-config.php.bak|.old|.save|.orig|.txt|~|.swp`, `wp-config.php` served as text, `/wp-content/debug.log` (`WP_DEBUG_LOG`), `/wp-content/uploads/*.sql|*.zip`, `/.git/`, `/wp-content/backup-db/`, `/wp-content/ai1wm-backups/`. False positive: a 200 with the normal HTML shell (soft 404): compare body length/hash against a random name. Hit = record the file *name and DB_NAME/DB_HOST presence only*; the secrets are evidence, redact them (`skill_ref('web-config', 'files-admin')`).
- `/wp-admin/install.php` showing the installer on a configured site = reinstall takeover class (report; do not run).
- Plugin n-days dominate real findings; core is rarely the issue. Always enumerate plugins before judging.

## Drupal

| Fingerprint | Detail |
|---|---|
| Headers/meta | `X-Generator: Drupal 9 (https://www.drupal.org)` (major only), `X-Drupal-Cache`, `X-Drupal-Dynamic-Cache`, `<meta name="Generator" content="Drupal 7 (http://drupal.org)">` |
| Paths | `/user/login`, `/core/` (8+), `/misc/drupal.js` (7), `/sites/default/`, `/core/CHANGELOG.txt` (8+) or `/CHANGELOG.txt` (7; top entry is the exact version), `/core/install.php` |
| Version | `CHANGELOG.txt` first heading; `/core/misc/drupal.js?v=<ver>` query on 8+; droopescan's file-hash matching |

**droopescan**: `droopescan scan drupal -u URL` (add `-e a`/`--enumerate` options per `droopescan scan drupal --help`). It lists a version *range* and plugins/themes, so state the version as a range with lower confidence. [github.com/SamJoan/droopescan](https://github.com/SamJoan/droopescan) (verify install syntax locally with `--help`).

**Drupalgeddon classes (version check only until gated)**: CVE-2014-3704 (SQLi in Drupal 7, *not KEV*), CVE-2018-7600 (SA-CORE-2018-002, form-API RCE), CVE-2018-7602 (follow-up, authenticated), CVE-2019-6340 (REST/serialization RCE, needs a REST resource with PATCH/POST enabled). 7600, 7602, 6340 are KEV. Procedure: exact version → helper → compare with Drupal security advisories. Prerequisite check for 6340: `GET /node/1?_format=hal_json` answering JSON shows the REST/HAL module is on. Execution proofs run code: gate; if cleared, use only a marker-printing payload from the helper's vetted quarantine copy.

**Misconfigs**: `/CHANGELOG.txt` and `/core/install.php` exposed, `/user/register` open, `/node/<n>` and `/user/<n>` enumeration (user-name disclosure), JSON:API `/jsonapi/` exposing unpublished/user data, `settings.php.bak|~|.save` and `/sites/default/files/` backups, `/admin/reports/status` reachable unauthenticated (should be 403).

## Joomla

| Fingerprint | Detail |
|---|---|
| Paths | `/administrator/` (login), `/administrator/manifests/files/joomla.xml` (`<version>`), `/language/en-GB/en-GB.xml` (`<version>`), `/media/system/js/`, `/configuration.php` (blank body on GET if correct) |
| Meta | `<meta name="generator" content="Joomla! - Open Source Content Management">` (no version in 3.x+) |

**joomscan** ([github.com/OWASP/joomscan](https://github.com/OWASP/joomscan)): `perl /opt/tools/joomscan/joomscan.pl -u URL` (`--enumerate-components`/`-ec` for component enumeration; `--help` for the rest). Its vulnerability DB is stale: treat output as fingerprint, run the helper for advisories.

**CVE-2023-23752** (improper access check on web-service endpoints; KEV; affects Joomla 4.0.0 through 4.2.7, fixed 4.2.8). Safe check, read-only: `GET /api/index.php/v1/config/application?public=true` and `/api/index.php/v1/users?public=true`. JSON returning `data[].attributes` (config has `db`, `password`, `user`, `host`) confirms it. Record presence and keys only; redact the DB password and mail credentials and treat them as loot under the harness secret rules. Negative control: a fixed version answers 404/401 with an error JSON. Reusing the disclosed DB credentials against a database is a separate gated step.

**Misconfigs**: `configuration.php.bak|~|.old|.txt`, `/administrator/` without IP allowlist, `/installation/` left in place, `/tmp/`, `/logs/` and `/administrator/logs/` listings, open user registration, `/api/` reachable on 4.x.

## Magento / Adobe Commerce

| Fingerprint | Detail |
|---|---|
| Paths | `/static/version<digits>/` and `/media/`, `/pub/`, `/customer/account/login/`, `/checkout/cart/`, `/rest/V1/` and `/graphql`, `/js/mage/`, `/skin/frontend/` (Magento 1), `/downloader/` (M1) |
| Version | `GET /magento_version` returns `Magento/2.x (Community|Enterprise)` on some releases (often blocked); `/RELEASE_NOTES.txt` or `/CHANGELOG.md` if exposed; `composer.json`/`composer.lock` leaks; asset URL `version<timestamp>` is a deploy id, not the release |
| Admin path | Default `/admin`; custom frontName is set in `app/etc/env.php` (`backend.frontName`). Find it from leaked `env.php`/backup, JS or sitemap references, 302 redirects from `/admin`, or a wordlist of common values via `ffuf`; the install default on 2.x is random-ish but frequently `admin`, `backend`, `admin_<x>` |

Scanner: [MageScan](https://github.com/steverobbins/magescan) `php magescan.phar scan:all URL` (Magento 1 oriented; confirm with `--help`). Nuclei `-tags magento` templates exist; list with `nuclei -tl` first.

**N-day classes** (affected versions/patch levels from the Adobe security bulletin for the exact CVE, via the helper):
- **CosmicSting**: CVE-2024-34102 (XXE in the REST/`/rest/V1/` JSON deserialization to XML conversion, Adobe bulletin APSB24-40, KEV). Impact grows when chained with CVE-2024-2961 (glibc iconv overflow, *not KEV*) and when the crypt key is readable (JWT forgery). Version/patch check: compare with the APSB24-40 table, then check for the isolated-patch state. Proof: OOB canary only (external entity DTD request to an interactsh host) after gate; never entity-read `app/etc/env.php` (crypt key and DB credentials) as proof.
- **SessionReaper**: CVE-2025-54236 (KEV, Adobe bulletin APSB25-88): improper input validation in the REST API session handling. Version/patch check only unless gated.
- Unauthenticated REST/GraphQL data exposure: `GET /rest/V1/store/storeConfigs`, `/rest/V1/directory/countries`, GraphQL introspection: report as info; `/rest/V1/customers/search` answering 401 is the control.

**Misconfigs**: `/app/etc/env.php` and `config.php` served (should be 403/404), `/var/log/`, `/var/report/` (stack traces), `/dev/`, `/phpinfo.php`, `/pub/errors/local.xml`, `/downloader/`, `/admin` default path with no 2FA, `/rest/V1/` write methods open.

Companion references: `skill_ref('web-config', 'known-products-collab-enterprise')`, `skill_ref('web-config', 'known-products-java-infra')`.
