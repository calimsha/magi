---
name: external-methodology
description: "Internet perimeter: assets, CDN origins, VPN and edge appliances, and business products before login (Oracle EBS, ServiceNow, Odoo, CAS, Keycloak, MOVEit). Use when scope names domains, CIDRs or gateways reached from the Internet, or a product's front door answers; safe proof only."
cwe: [CWE-94, CWE-200, CWE-284, CWE-287, CWE-306, CWE-326, CWE-1336, CWE-1395]
---

# External Methodology — Perimeter Inventory, Origins, Edge Appliances

Large ranges are a funnel: the harness runs every **pipeline** a seed's steps name, and a scout starts them only on a
row with no such step (`pipeline_start`, `job_wait`); the harness triages, the planner promotes, handlers prove.
Scouts type no sweep commands; rates, tags and resolvers come from `roe.scan` and the type.

| Stage (order) | Pipelines |
|---|---|
| Discovery (before the seed's first scout) | `ext-passive`, `ext-archive`, `ext-tenant`, `ext-dork` and `ext-leaks` (keyed third-party sources: `references/asm-inventory.md`), `ext-brute` (while the scan policy lets it) |
| Census | `ext-resolve`, `ext-ports`, `ext-web`, `ext-tls`, `ext-js`, `ext-archive-check`, `ext-mail`, `ext-mail-probe`, `ext-auth-surface` (sign-in documents, and portals by the pages most of them share) |
| Detection | `ext-detect` (detection-class templates only, none that sends a login of its own; a product that ships a default login is recorded as `default-login <endpoint>`, `none tried, product <product>`, and `to-try` those a check may ask), `ext-takeover` (names another could take over, on every external seed), then `ext-exposed` (thirty files and pages that should not be served, asked of each endpoint that answers); after `ext-detect`, once the operator approved its gate, `ext-default-login`: each web endpoint of a product to try is sent that product's default logins, once, no account more than twice |

Detection results are observations. What the runs recorded of a host stands on the map for its handler's brief and the
scouts: each `nuclei:` match with the template's class and tags, which say its family (a file `ext-exposed` found is one, by its
address), the stored replies and scripts
`ext-js` read, and the default logins, `none tried` or `tried once`. `ext-detect` picks an endpoint's templates from the runs' records
alone, so a session's `record_map` of a product or a technology sends none. A missing tool is a stop-and-surface
(`rules/core.md` §5).

**Routing**: this skill owns the Internet-visible surface as assets and edge devices: what exists, who owns it,
what it exposes, which edge products run at which version, whether any is provably weak. Boundaries:

- The web application behind a host → `web-methodology` family (`skill_ref('web-recon', 'attack-surface-mapping')`
  for the application map). A cloud-hosted asset (bucket, function, managed DB) → `skill_load('cloud-methodology')`.
- A foothold on or behind an appliance → `internal-methodology`; the post-access harvest, the LDAP-bind-account
  AD pivot and remote-admin tools are `skill_ref('internal-methodology', 'edge-appliances')` — its CVE table is an
  anchor list: confirm each id in CISA KEV / NVD before quoting it in a report.
- An OSINT engagement (work `osint`, the subject's infrastructure must not be contacted) →
  `skill_load('osint-methodology')`; this skill's active steps do not run there.
- A switch/router/firewall *management plane* assessment → `skill_load('network-infrastructure-methodology')`.
- Mail-domain authentication (SPF/DKIM/DMARC) → `skill_load('phishing-methodology')`.
- `Server: SAP NetWeaver Application Server` or 3299 (SAProuter), SIP on 5060, a TN3270 or TN5250 screen →
  `skill_ref('enterprise-applications-methodology', 'sap-netweaver')` / `'voip-sip-pbx'` / `'mainframe-zos'` / `'ibm-i'`.

## Scope model (read before the first packet)

Each discovered asset lands in exactly one class, and the class decides what you may do (`rules/core.md` §1, §2):

| Class | Evidence | Handling |
|---|---|---|
| In scope | Under a scoped domain/CIDR/URL item | Work it: its own coverage row |
| Client-owned, not listed | Strong ownership evidence (see `references/asm-inventory.md`) | `record_inventory` (`cls` `owned`), then `gate_request(kind="new-host", host=…)`; never probed before approval |
| Third party | CDN edge, SaaS, mail/DNS provider, shared hosting neighbour | `record_inventory` (`cls` `third-party`) only; touching it is a `scope` gate, one per destination |
| Unknown ownership | Weak evidence (same hosting IP, shared certificate name) | `record_inventory` (`cls` `unknown`); ask the operator, never scan |

## Method

1. **Seeds and ROE** — list the scoped domains, CIDRs, ASNs and URLs; read the ROE for scan windows, rate caps
   and whether exploitation of edge devices is allowed (it normally is not). Done when every seed has an
   in-scope line and the rate/window constraints are written in your notes.
2. **Passive inventory first** (`references/asm-inventory.md`, stage 1): certificate transparency, passive DNS,
   ASN/prefix registries, the client's own DNS records, recorded with `record_inventory`. Done when each asset has
   a source.
3. **Resolve, classify, place** (`references/asm-inventory.md`, stage 2; `references/origin-and-cdn.md`):
   addresses, ASN/org, CDN/WAF fronting, hosting provider. Done when each entry is classed per the table above
   with its evidence and each CDN-fronted in-scope host has an origin verdict (`origin-confirmed`,
   `origin-unknown`, `origin-locked`).
4. **Bounded census** (`references/asm-inventory.md`, stage 3): the pipelines the seed's steps name, which the harness
   runs over the in-scope addresses at the `roe.scan` rate, `ext-js` on every external seed, `ext-resolve`, and the
   discovery ones on the hosts the scope names; on a domain these ran before step 2. A full-range sweep or UDP breadth
   is a `noise` item. Under `admission: inventory`, steps 2 to 4 are three sessions of a range or wildcard seed, each
   handing back the next. The hosts of every seed are then read in parts, several sessions at once
   (`references/reading-the-scans.md`).
5. **Exposure triage** (`references/perimeter-services.md`): the harness puts the hosts in one list, by what the runs
   recorded of each (a flaw seen before a sign of one, and that before what only orders), and groups those that look
   alike into clusters; weak encryption and missing headers are reported and raise no host. A host with
   none of these stands by the best answer it gave: a page, a port with no web, a redirect elsewhere, an error, or a refusal of every page
   (403, 429, 451, 503), where what is behind was not seen. A name in no entry of the scope is listed as found on the way and asked nothing. Scouts order nothing, and
   the planner asks for what stands first within the run's target budget. A promoted row is worked from outside first:
   `references/exposure.md`. A promoted host whose
   responses name its edge (Akamai, Envoy) or that serves storage objects also gets that edge's debug headers and
   response overrides, one request each: `skill_ref('web-config', 'infra-proxy')`.
6. **Edge-appliance assessment** (`references/edge-appliance-assessment.md`): product + exact version with
   evidence → advisory/KEV mapping with prerequisites → configuration review → vendor-documented indicator
   checks. Done when each candidate CVE has a verdict.
7. **Safe proof** (`references/safe-proof.md`): the proof tier each finding earns and what is never run.
   Done when every finding states what its evidence shows and no more.
8. **Reconcile** — diff the inventory against the client's asset register when one exists (`bucket` on each
   entry); assets nobody can account for are the "unmanaged exposure" finding. Hand each surface to its owning skill via `next_skill`/`next_refs`.

## Using the references

| Area | Reference |
|---|---|
| Owned-asset inventory as `record_inventory` entries, in three stages: passive sources, resolve and class, bounded census with the register diff | `references/asm-inventory.md` |
| The runs of a list or a range are over and their records are to be read: what the scans keep and where, the order, what is compared with what | `references/reading-the-scans.md` |
| A promoted host, worked first as an attacker with no account sees it | `references/exposure.md` |
| A CDN or WAF answers for an in-scope host: origin candidates, direct-connect validation, origin-lock finding | `references/origin-and-cdn.md` |
| An admin, database, mail, DNS or DevOps service, or a TLS or IKE endpoint, answers from the Internet | `references/perimeter-services.md` |
| What a business product answers before login; open when a fingerprint or path names an ERP (`/OA_HTML/`, Odoo), a ServiceNow portal, CAS or Keycloak sign-in, file transfer, remote support or a mail gateway | `references/product-front-doors.md` |
| A VPN portal or firewall login page: fingerprint → version → advisory/KEV → config → indicator checks | `references/edge-appliance-assessment.md` |
| Proof tiers, benign detections, negative controls, token/leak handling, completion | `references/safe-proof.md` |
| The leads of a host the operator picked are settled by looking: what settles each kind of claim, the control, the three ends | `references/settle-by-looking.md` |

## Gate discipline

| Action | Gate (`rules/core.md` §2) | Why |
|---|---|---|
| Passive sources (CT logs, registries, passive-DNS datasets, vendor advisories) | none; never asked about a name that counts as internal | third-party data, no contact with the client, but the source learns the name |
| DNS lookups for in-scope names; one request per in-scope URL; banner and TLS reads | none (read-only) | ordinary client traffic |
| `ext-brute` | none: the scan policy decides (`roe.scan.brute_force`) | DNS queries to public resolvers, or to the pod's own for internal names, at the policy's `dns_qps` |
| Full-port or UDP-breadth sweeps | `noise` | high rate against the client's edge |
| Any CDN edge, SaaS or provider host, and any address outside the scoped CIDRs (origin candidates included) | `scope` / `new-host` | not yours until approved |
| IKE aggressive-mode PSK hash capture, offline cracking | `crack` for the cracking; the capture is `noise` | operator's decision in every mode, taken in advance for a word list the rules of engagement name |
| Exploit or PoC against an edge device | `state-change` (`destructive` when the vetting says it crashes or writes) plus an ROE line naming the device | edge devices run at the perimeter; a failed exploit can take down remote access for everyone |
| Replaying a leaked session token or harvested credential | `cred-use` | third-party sessions are out of ROE unless named |

## Tools

Pipelines carry the sweep tools; do not retype them. By hand: `dig` (single lookups), `whois` and RDAP (`rdap.arin.net`, not
rdap.org) for ASN/prefix ownership, `jq` and `curl` for the CISA KEV JSON, NVD API, certificate-transparency
JSON; `sslyze` for TLS depth; `ike-scan` for IKE.
A scout asks a host with `request`, which takes the request as data and shows the certificate, and a resolver with `lookup`.
Under `roe.depth: recon` it types at a name or an address of the scope only what `roles/scout.md` lists.
A scout settles a doubt about a product, or a flaw `ext-detect` had no reason to look for on a host, with `run_check` where
nuclei ships a template of it that only fetches: `grep -rl 'tags:.*<product>' ~/nuclei-templates/http` lists the files, each
named for its id. On a picked host a template that sends a body runs once the operator said yes.
Known-format tool output goes under `recon/` (`rules/core.md` §7).
The CVE helper (`roles/handler.md` "Helpers"; `skill_ref('cve-research', 'sources')`) takes product, exact version and evidence and returns CVE facts and vetted quarantine copies; the handler runs nothing from quarantine ahead of its gate.

## Cluster rows and brute force

`references/asm-inventory.md`, "Funnel rules"; brute force is `ext-brute` only.

## Next steps

Fingerprinted known web product (CMS, Atlassian, GitLab, SharePoint, Struts, Grafana, Tomcat and similar) →
`skill_ref('web-config', 'known-products-collab-enterprise')`. ERP, service desk, SSO, file transfer, remote support
or mail gateway → `references/product-front-doors.md`.

Web application on an in-scope host → `skill_load('web-methodology')`. Cloud asset or dangling cloud CNAME →
`skill_ref('web-config', 'takeover-cloud')` and the cloud skills. Appliance foothold, directory credentials or an
RMM tool → `skill_ref('internal-methodology', 'edge-appliances')`, then `skill_load('ad-methodology')` for the
directory. Exposed IKE/VPN is assessed here; the tunnel's far side is `internal-methodology`.
