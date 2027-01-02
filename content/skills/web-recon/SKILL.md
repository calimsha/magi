---
name: web-recon
description: "Map web attack surfaces, entry points, virtual hosts and frameworks; discover exposed source, metadata, JavaScript secrets and repositories. OWASP WSTG Information Gathering (WSTG-INFO-01 through 09 in the pinned master numbering; v4.2's separate application-fingerprint item is folded into INFO-08 and v4.2's INFO-10 architecture is now INFO-09) — search engine/OSINT recon, web server fingerprinting, robots/sitemap/security.txt metafile review, attack surface identification (DNS enumeration, virtual hosts, non-standard ports, Certificate Transparency), page content leakage (HTML comments, JS secrets, source maps, generated-file metadata), insecure source code management (exposed .git/.svn/.hg/.bzr directory detection and full-repository reconstruction via git-dumper, SVN wc.db extraction, deleted-secret mining from commit history), application entry point mapping, execution path/spidering, framework fingerprinting, and application architecture mapping (PaaS/serverless/microservices/CDN/WAF detection). Use at the start of a web app pentest to map the target before any active exploitation."
cwe: [CWE-200, CWE-527, CWE-540]
---

# Web Recon — Information Gathering

Confirm the scope and the rules of engagement before running anything active: subdomain brute forcing, zone transfer attempts and dirbusting generate target-visible traffic, unlike passive OSINT.

## Using the references

| Area | Reference |
|---|---|
| New target, unknown stack: search engines/OSINT (INFO-01), server (INFO-02) and framework (INFO-08) fingerprint | `references/discovery-fingerprinting.md` |
| `robots.txt` (INFO-03), comments, JavaScript, source maps (INFO-05), `/.git/` or `.svn` answering | `references/metafiles-content.md` |
| One IP with several names or odd ports (INFO-04), parameters to list (INFO-06), execution paths (INFO-07), architecture (INFO-09), virtual-host fuzzing, API and storage hosts | `references/attack-surface-mapping.md` |
| An account administers the application: what the role can do, and which of it is a lead | `references/admin-reach.md` |
| The columns and words of `inputs.tsv`, `reactions.tsv`, `access.tsv` and a `known endpoints` table, judging a `differs`, what an input carries, a script that was cut, the signs of a forged request, framing and a cross-origin read | `references/input-tables.md` |

## Next steps

Mapping phase only. The harness's runs close `inputs-listed`, `inputs-probed`, `not-found` and, where no line of `vhosts.tsv` is `differs`, `vhosts`, and the port scan `tls-names`; `self-published`, `inputs`, `as-account`, `admin-reach` and what a run left open are the handler's.

The inputs of a web port and their answers to one value a class are two tables your brief names, `inputs.tsv` and `reactions.tsv`; read one with `artifact_query(artifact=<table>, q="state=differs")`, a column and the text it holds, then `state=echoed`. The `seen=baseline` line of `inputs.tsv` is how an origin answers for a path that does not exist. A `known endpoints` table lists what a document, the source code or a description the port serves names, which the probes send too. The `inputs` step reads them, marks what each input carries and records the leads. A `differs` line is a reaction to judge, not a finding; an `echoed` line, a value given back with its markup whole, is a lead of the topic `echoed`; a `same` line says only that these values drew none. Not in them: lines reading `not probed`, `blocked` or `logged out`, other values, identifiers nothing listed, virtual hosts, routes only a browser renders, what is behind a login no run as an account holds.

What a lead asks is its `topic`, from the list `record_lead` gives, and the lead's session gets that topic's pages. A `differs` line that carries nothing else is of the topic its `class` names: `quote` is `query`, `traversal` `file-name`, `template` `template`, `number` `error`, `callback` `address`, and `mixed` the one of the character it breaks on (`references/input-tables.md`). What a type of business object lets its users do is asked by the type's own step (`object`), whatever its inputs answered. A cloud key or token found in a script waits for the `cred-use` gate before anything is sent with it.

A detected WAF/CDN → evasion planning for later phases. Report structure: `web-methodology`. A remote-desktop/VNC or web-VNC console (RDP, VNC, Citrix, noVNC/Guacamole) is not a web surface: record the port and route it to `internal-methodology`'s remote-access reference (`skill_ref('internal-methodology', 'remote-access')`).

- An ERP, service desk, SSO server, file-transfer, remote-support or mail-gateway product → what it answers before login: `skill_ref('external-methodology', 'product-front-doors')`.
- SAP (`Server: SAP NetWeaver Application Server`, `/sap/`, `/irj/`), a PBX console, or a TN3270/TN5250 port → `skill_load('enterprise-applications-methodology')`.
- A CMS, framework or web server pinned to an exact product and version → its CVEs are the `cve` helper's work (`cve-research`). A handler gives that helper the exact product/version and the evidence it was read from (banner, footer, changelog, file hash); any other role records the component fact and hands the fingerprint back to its handler. On a row held to the checklists this is the `cve-research/advisory-lookup` step, which the coordinator books once the product and version are in the map.
- On a bug bounty the program's scope table and exclusions bound the mapping, and an impact-first ranking orders what follows it: `bugbounty-methodology` (`skill_ref('bugbounty-methodology', 'program-scope')`, `skill_ref('bugbounty-methodology', 'impact-first-prioritisation')`).
