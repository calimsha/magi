# Exposure — A Host as an Internet Attacker Without an Account Sees It

Scope/ROE: the host of your row, worked from outside, whether a promotion from the inventory made it a target or the
scope declared it. Each question below is answered with the least intrusive evidence that settles it, at the ROE rate
and with no account: no login with a guessed, default or found credential, no upload, no account created, no payload
sent to an input. A step past that is a gate of its own (`rules/core.md` §2) or a lead. Where the census read this host,
the ports, map facts and detections in your brief come first, each confirmed by one request of your own before a finding
cites it; a host with no census evidence in your brief starts each question from your own read-only requests. Of those
facts, a `reply:` one names pages to open first, `scripts` counts what the host's own scripts ask of it, and
`default-login <endpoint>` says that the product there ships a default login, and whether the harness's check tried it (`none
tried`, `tried once`). None of them is a finding, and the login is not yours to try.

## The questions, in order

A known-exploited version on an exposed host outranks everything else.

| Question | Read-only check | A finding when | Depth |
|---|---|---|---|
| 1. Software and versions against advisories, KEV first | Product and exact build from banners, headers, static asset paths, the login and error pages; each candidate advisory checked against CISA KEV, then NVD and the vendor | A version an advisory names, its prerequisite met or unknown; a KEV listing raises it | `references/edge-appliance-assessment.md`; `skill_ref('web-config', 'known-products-cms-commerce')`, `skill_ref('web-config', 'known-products-collab-enterprise')`, `skill_ref('web-config', 'known-products-java-infra')`; the CVE helper (`roles/handler.md` "Helpers") |
| 2. Administration and management surfaces | One unauthenticated GET of each admin, console, actuator or management path the census or the product's documentation names | Reachable from the Internet; answering without credentials is severe | `skill_ref('web-config', 'files-admin')`, `references/perimeter-services.md` |
| 3. Exposed files, backups, VCS and debug endpoints | What the recon asked is answered: read it first ("Files the recon asked for"). Then the framework debug consoles and the paths this host's product gives, one request each | The path returns its content, not a soft 404 | `skill_ref('web-recon', 'metafiles-content')`, `skill_ref('web-config', 'framework-debug-php-java')`, `skill_ref('web-config', 'framework-debug-python-ndays')` |
| 4. The authentication surface up to the login | What the login, registration, reset and MFA pages show and answer to a visitor with no account | As its reference states | `skill_ref('web-auth', 'pre-login')`; a business product, `references/product-front-doors.md` |
| 5. TLS, headers and cookies | `sslyze`; the headers and `Set-Cookie` of the root and the login page | A legacy protocol or weak cipher, a mismatched or expired certificate; no HSTS on a host with a login; a session cookie without `Secure`, `HttpOnly` or `SameSite` | `skill_ref('web-crypto', 'transport')`, `skill_ref('web-config', 'methods-headers')`, `skill_ref('web-session', 'cookies-fixation')` |
| 6. An origin reachable around its CDN | Origin candidates from history and certificates, validated as the reference says | The origin serves the host's site directly | `references/origin-and-cdn.md` |
| 7. A takeover of its name | The name's CNAME and NS chain, and the provider's answer for a dangling one | A record points at a resource the provider would let anyone claim | `skill_ref('web-config', 'takeover-cloud')` |

Content discovery beyond a curated list, any fuzzing and every injection payload are no exposure work: a wordlist run
is a `noise` gate, and an input that looks injectable is a lead.

## Files the recon asked for

`ext-exposed` asked each endpoint of a recon that answered for some thirty files and pages: version control, `.env` and
credential files, configuration, backups and dumps at the root, status pages. `grep -lE '//<host>(:[0-9]+)?$'
/workspace/pipelines/ext-exposed-*/left.txt /workspace/pipelines/ext-exposed-*/ruled.txt` names the run that asked this host, on
the endpoints that file lists, and `listed.tsv` beside it holds the pages, a row a template. Each file found is a `nuclei:` fact with its address, which the
one request of your proof confirms. A page with no fact did not serve the file, so do not ask for it again. What was not
asked is yours to ask, once each: every page where no run names the host or its job did not end with exit 0
(`grep -l <run> /workspace/jobs/*.sh` names the job, `<id>.exit` its code), since a run cut short leaves a
`/workspace/recon/<run>/nuclei.jsonl` too; a row whose template its `logins.txt` names; and of the rows of
`appsettings.json` and `.svn/wc.db`, whose scan stops at the first file found, the second page.

A host an `unseen.txt` beside it names was kept from the list: a firewall refused such a name there or on a host behind the same
address or CDN (`status 403` on `/.env`, a fact of the host that was asked). Ask it for none of the list: each refusal may
close the host to your address for everything, and says nothing of the file. The question's answer there is "refused by a
firewall, not seen", never "nothing found".

An endpoint in `ruled.txt` was asked the list but the pages of `dot-names.txt` beside it: its server refuses every name that
begins with a dot, a made-up one too. Ask it for none of these: the answer there is "refused by the server's own rule, not
seen".

A repository is proven by its `/.git/HEAD` or `/.git/config` and not downloaded, nor is an archive or a dump: the first
bytes are the proof (`curl -r 0-511`). What it would give is put to the operator, `gate_request(kind="operator")`.

## Proof

The tiers of `references/safe-proof.md` hold: an exposure finding is mostly tier 0 to 2 (the asset answers, a version
and its advisory, a benign detection). One request per check, the request line printed before the response and the
output saved under `evidence/`. A file that holds secrets is saved there and named by its reference, never quoted
(`rules/core.md` §8); a credential in it is recorded with `record_cred` and not used. An exposed admin surface is
proven by its login page or its version reply, never by logging in.

## Leads, not detours

What none of the seven questions covers is a lead: `record_lead` with what you saw and where, as a reflected
parameter, an error that suggests SQL, an API that answers without a session, a CI console or a readable bucket. The
lead gets a row of its own. Do not work it here.

**Completion**: each of the seven questions has its answer and the evidence file that shows it, or the reason it does
not apply to this host (no login page, no CDN, no CNAME); each finding names its tier; each lead handed over is named
in the hand-back.
