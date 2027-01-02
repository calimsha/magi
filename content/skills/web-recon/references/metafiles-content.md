# Metafiles, Content Leakage & Source Management

When a page, its headers or its error body name the product that serves it, record it with `record_map` as a `webapp` fact, with its version when shown.

## Webserver Metafiles Review (WSTG-INFO-03)

Mine metadata files for hidden paths, functionality, and OSINT.

A run of `app-inputs` read `robots.txt` and `sitemap.xml`, and their paths are lines of `inputs.tsv` (`artifact_query`): the first two requests are for a port no run answered. The other two are yours.

```bash
curl -s https://<TARGET>/robots.txt
curl -s https://<TARGET>/sitemap.xml
curl -s https://<TARGET>/.well-known/security.txt
curl -s https://<TARGET>/humans.txt
```
- **robots.txt** — `Disallow` entries reveal paths the owner doesn't want crawled; advisory only.
- **META robots tags** — `<META NAME="ROBOTS" content="NOINDEX,NOFOLLOW">`
  in page `<head>` can apply per-page where `robots.txt` doesn't reach; grep
  page source for `<META NAME="ROBOTS"` and cross-reference against
  `robots.txt`.
- **sitemap.xml** — maps the site's own declared page/asset structure;
  sitemap indexes can nest into per-section sitemaps.
- **security.txt** (RFC 9116, at `/security.txt` or
  `/.well-known/security.txt`) — contact info and disclosure policy; useful
  for OSINT (security contact identities) and confirming a bug bounty
  scope/policy exists.
- **humans.txt** — contributor names/roles for OSINT.
- Other `.well-known/` paths are standardized per various RFCs — worth
  fuzzing against an IANA well-known-URI list.

Tools: browser devtools/view-source, `curl`/`wget`, Burp/ZAP (parse these
automatically during spidering).

## Web Page Content Review for Information Leakage (WSTG-INFO-05)

Find secrets/internal info leaked in HTML comments, inline/external JS, source maps, redirect bodies, and generated-file metadata.

What the scripts ask and hold is in `inputs.tsv` (`q="seen=script"`, `q="seen=string"`), and the scripts themselves are files of the run (`references/input-tables.md`): read those, and fetch none again but one that was cut. Comments, inline scripts, source maps, redirect bodies and file metadata are read by hand, as below.

**A `leaked secret` fact of the host** names a kind of key (AWS, GCP, GitHub, Firebase) and the script that holds it; the run records no value. For each: write the value to a file of its own under `loot/` without printing it (`jsluice secrets <script> | jq -c .data > loot/<name>.json`), read the script around it for whose key it is and what it reaches, and record it as below. A Firebase configuration is public by design: what its rules let anyone read is the question.

**Each secret found,** in a script, a comment, a source map or a file: `record_cred` by the file that holds it, with where it may work in `suspected_on`, and a lead of the topic `credential`. A key made to be public is no secret (the table below).

**HTML comments** — grep rendered source for `<!--`:
```bash
curl -s https://<TARGET>/ | grep -oP '<!--.*?-->'
```
Leaks SQL fragments, test credentials, internal IPs, debug notes.

**JavaScript secrets** — check both inline `<script>` blocks and every
external `.js` file for hardcoded API keys, connection strings, internal
IPs, or sensitive route names:
```bash
curl -s https://<TARGET>/ | grep -oP '<script.*?</script>' -o
grep -rnoEi '(api[_-]?key|secret|passw).{0,80}' /workspace/pipelines/<run>/scripts/
```
What a hit is worth: "A repository name, a token setting or a vendor key in a front-end bundle", below.

**Source maps** — a `.js` file frequently has a matching `.js.map`:
```bash
curl -s https://<TARGET>/static/js/main.chunk.js.map
```
A leaked source map reveals original source and internal file paths.

**Redirect response bodies** — a 3xx response isn't guaranteed to be empty;
inspect the actual body via a proxy (ZAP/Burp/Fiddler), especially on
auth/authz-triggered redirects, which sometimes echo content the browser
never renders.

**Generated file metadata** (PDFs, DOCX/XLSX exports, invoices, reports) —
producer/library fields disclose backend tooling + version, which then
narrows CVE research:
```bash
exiftool file.pdf
pdfinfo file.pdf
strings file.pdf | grep -i producer
exiftool file.docx
```

Tools: browser view-source/devtools, `curl`/`wget`, Burp/ZAP,
[waybackurls](https://github.com/tomnomnom/waybackurls) (historical URLs
worth re-checking for leftover leaks), `exiftool`.

### A repository name, a token setting or a vendor key in a front-end bundle

**Assumption:** each key-like string or repository name in a production bundle is a leaked secret.
**Signal:** `github.com/<org>/<repo>`, a setting such as `GITHUB_TOKEN` or `VITE_<NAME>_TOKEN`, or a vendor's SDK or licence
key, in a script, a source map or an inline configuration.
**Test:** list the names alone, so that no value is printed, then read the code around each for whose it is and where it
is sent:

```bash
grep -rhoE '\b(GITHUB_TOKEN|(NEXT_PUBLIC|VITE|REACT_APP)_[A-Z0-9_]+)' /workspace/pipelines/<run>/scripts/ | sort | uniq -c
grep -rhoE 'github\.com[/:][A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+' /workspace/pipelines/<run>/scripts/ | sort | uniq -c   # most are libraries': keep the owner's own
```

| What the bundle holds | What it is | What would prove more |
|---|---|---|
| A repository's name | a lead for the source review; it grants nothing | the repository opens with no login and was not meant to: `curl -s https://api.github.com/repos/<org>/<repo>`, where the scope reaches GitHub; a `404` is a private repository or none |
| A setting's name with no value, or a placeholder | the code reads a setting; no secret is there | the value itself, in another chunk, an older build or the source map |
| A value under a client prefix (`NEXT_PUBLIC_`, `VITE_`) | the build put it there for every visitor to read | that it is a server's secret: a configuration finding, rated by what it opens |
| A Firebase `apiKey` | names the project; its rules decide who reads | `skill_ref('cloud-gcp-methodology', 'firebase-dataml')` |
| Another `AIza…` key (Maps, Gemini) | limited by website, address or application and by API, or by nothing | an answer from outside those limits: a Maps key with none bills its owner, and a key that the Gemini API accepts is never meant to be public (`skill_ref('cloud-gcp-methodology', 'identity-oauth')`) |
| A vendor's client key (Stripe `pk_`, a Mapbox public token) | made to be public | its secret counterpart (`sk_`, `rk_`, a Mapbox token with secret scopes) in the same place |
| A component's licence key | read by code that runs in the visitor's browser | the vendor's documentation says that it opens an account or an API, and one read there succeeds |

**Proof:** one harmless read that the key should not allow, sent after the `cred-use` gate from an address and with a
`Referer` that are not the application's; choose a request that bills nothing. A key accepted only with the application's
own `Referer` is restricted by website, a header that any client can send: say so.
**Not it:** the string alone, however secret its name sounds; a public key that works as its vendor means it to.

## Insecure Source Code Management

Version-control metadata left in a web root reconstructs source, commit history, and anything a developer committed and later "removed".

A recon may have asked this host for `/.git/HEAD`, `/.git/config`, `/.svn/entries`, `/.svn/wc.db` and `/.hg/hgrc` already: each
one served is a `nuclei:` fact of the host, and `skill_ref('external-methodology', 'exposure')`, "Files the recon asked for",
says how to tell which were asked. Ask for none of them again. On a client's or a program's host the tree is
not fetched: the two replies are the proof, and reconstructing it waits for the operator's word
(`gate_request(kind="operator")`).

**Exposed `.git`** — check for the directory directly, then
reconstruct:
```bash
curl -s https://<TARGET>/.git/HEAD
curl -s https://<TARGET>/.git/config
```
A `200` on `.git/HEAD` returning `ref: refs/heads/...` confirms a live,
web-servable `.git` directory. Reconstruct the full repository (working
tree plus history) with a purpose-built tool rather than hand-fetching
objects. The dump is the target's code (rules/core.md §3): its `config` can name a program that any `git` command
runs, and git-dumper ends with a `git checkout`. Fetch with a `git` that does nothing, move the dump, then check it out
in a command of its own, which runs apart:
```bash
mkdir -p tmp/nogit taken/<TARGET> && ln -sfn /usr/bin/true tmp/nogit/git
PATH="/workspace/tmp/nogit:$PATH" git-dumper https://<TARGET>/.git/ tmp/dumped-repo
mv tmp/dumped-repo taken/<TARGET>/
git -C taken/<TARGET>/dumped-repo checkout .
```
Once reconstructed, `git log -p` and `git log --all --diff-filter=D` surface secrets committed and later deleted.

**A reconstructed repo is server-side source.** Check every later hypothesis against the code instead of inferring from responses. Pin the commit and read `code-audit-methodology` first (entry-point inventory with declared auth levels, whether your analyser models this framework, calibrating a rule set before trusting its zeros); grepping for dangerous function names is not that method. The engagement type does not change.

**Exposed `.svn`** — Subversion's working-copy metadata (`.svn/`) is
directory-based in older working-copy formats and a single SQLite
database (`.svn/wc.db`) in newer ones:
```bash
curl -s https://<TARGET>/.svn/wc.db
curl -s https://<TARGET>/.svn/entries    # older SVN working-copy format
```
`wc.db` is a standard SQLite file — pull it and query directly
(`sqlite3 wc.db "select local_relpath from nodes"`) to enumerate every
tracked file, then fetch each from the corresponding `.svn/pristine/`
object path.

**Exposed `.hg`** (Mercurial) and **`.bzr`** (Bazaar) — same principle,
different store layout:
```bash
curl -s https://<TARGET>/.hg/store/00manifest.i
curl -s https://<TARGET>/.bzr/branch/branch.conf
```
Less common than `.git`/`.svn` but worth a quick check when the primary VCS isn't yet known — a 200 on any of these paths justifies pulling the full tree for offline reconstruction and secret-hunting as in the Git case above.

## Severity of an information exposure

Rate by what the exposed thing hands over, not by the file type or the endpoint
(`skill_ref('web-methodology', 'severity')`). A version in a CVE's range with no reachable path is low until a
path is shown.

Credentials, tokens and secrets follow the shared impact rule (`skill_ref('web-methodology', 'severity')`): rate
them by what they grant, whichever file or endpoint exposed them — critical for tier-0, control-plane or signing
credentials, or an admin token reaching production or every tenant; high for a credential that opens a new
administrative or production boundary; medium for an ordinary-user credential or a narrowly scoped token; no
finding when it grants only access the principal already holds (`info` only for a separate genuine hardening issue).

- **Critical:** a credential, hash or token whose capability reaches tier-0, a control plane, signing authority or
  production across the estate; a signed URL granting the protected dataset; full configuration or JVM/Go heap/core
  dumps exposing such material.
- **High:** exact library versions that map to exploitable CVEs, another tenant's data exposed through a shared cache, or source maps
  revealing hidden admin endpoints, a reachable `.git/` exposing internal source; any secret found in repository
  files is rated by what it grants under the capability rule above, not by its presence there.
- **Medium:** internal hostnames or IP ranges that enable an LFI or SSRF pivot, debug pages on a staging
  surface, an OpenAPI document exposing privileged operations.
- **Low:** a demonstrated small consequence from the exposure, such as a version or path detail that makes a
  concrete follow-on attack easier.
- **Info:** a real hardening observation, such as an avoidable banner or debug header, with no consequence path.
- **No finding:** intentionally public documentation and owner-only metadata that crosses no identity or tenant
  boundary; expected access is not a defect.
