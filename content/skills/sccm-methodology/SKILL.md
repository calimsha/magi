---
name: sccm-methodology
description: "SCCM/MECM, MDT, WSUS and SCOM servers: Network Access Account, PXE boot media and distribution-point loot, deployment to clients, site takeover by relay. Also site/role recon, secret-policy extraction, CMPivot and the Misconfiguration Manager technique mapping. Routing spine with fleet-wide blast-radius sign-off gates and per-topic references under `references/`."
cwe: [CWE-269, CWE-294, CWE-306, CWE-522, CWE-611]
---

# SCCM/MDT/WSUS/SCOM Methodology — Routing Spine & Engagement Guidance

Deployment and management infra (SCCM/MECM, MDT, WSUS, SCOM) exists to push
software, scripts and config to many endpoints on command — its blast radius
is closer to a DC than a single host. This spine routes to the per-topic
references under `references/`; the general AD judgment rules (tier-0
awareness, sign-off list, severity framing, recon-first order) live in
`skill_load('ad-methodology')`.

## Reference Index

| Reference | Covers |
|---|---|
| `references/sccm-overview.md` | Scope/ROE, blast-radius boundary rule, Misconfiguration Manager technique mapping (TAKEOVER/ELEVATE/CREDS ids) |
| `references/discovery.md` | Read-only: which servers run the site and which roles each holds, from LDAP, SMB and a client |
| `references/sccm-recon-creds.md` | A site server, an enrolled client, a PXE answer or a readable distribution point: Network Access Account & secret policies, cached DPAPI secrets, site-DB decryption, PXE boot media, DP/content-library looting |
| `references/sccm-takeover-elevate.md` | Client push in use, an SCCM admin role, or a site system you can coerce: push relay, application/script deployment & CMPivot, AdminService API, site & hierarchy takeover |
| `references/sccm-client-persistence.md` | Local admin on a client, or a writable `ccmcache`: CcmExec session hijack, package replacement (ELEVATE-6), exposed HTTP surface |
| `references/mdt.md` | A `DeploymentShare$` share, an `intellimirrorSCP` object or ports 9800/9801: share credentials (Bootstrap/CustomSettings), boot image over TFTP, monitoring-service XXE |
| `references/scom-wsus.md` | A SCOM server or agent, or a WSUS server you hold: RunAs account recovery (DB/registry/policy file/rogue agent), signed-patch push |

## Gates & Sign-Off (deployment abuse specific)

- **Any action that pushes to endpoints** — malicious app deployment, patch
  approval, PXE/boot-media change, collection-variable write — can touch every
  machine in a collection at once and "undo" means chasing a rollout across a
  fleet. Per the `ad-methodology` sign-off list this needs a specific,
  time-boxed written yes, and a defined blast-radius boundary: a specific
  collection, never "all systems".
- Read-only enum and credential *extraction* (NAA, site-DB, PXE, DP loot,
  SCOM recovery) still need scope confirmation on the management plane, but
  not the deployment sign-off.
- Always follow the tool's cleanup step (`record_cleanup`); CcmExec hijacks and
  backdoored packages are persistence — see
  `references/sccm-client-persistence.md`.

## Suggested Testing Order

1. `references/sccm-overview.md` — confirm the management infra exists and
   which product (SCCM vs MDT vs WSUS vs SCOM), read the Misconfiguration
   Manager mapping for the technique ids.
2. `references/discovery.md` — which servers hold which role.
3. `references/sccm-recon-creds.md` — extract credentials
   (NAA/secret policy, cached secrets, site DB, PXE, DP loot) — cheapest
   domain-wide wins first.
4. `references/sccm-takeover-elevate.md` — deployment abuse, AdminService,
   site/hierarchy takeover — only within the signed-off blast-radius boundary.
5. `references/mdt.md` / `references/scom-wsus.md` — the other deployment
   lanes when present.

| What is seen | The lead's question | Open |
|---|---|---|
| A site system that gives policy secrets | which accounts are in them | `references/sccm-recon-creds.md` |
| A distribution or PXE point | what does it give with no account | `references/sccm-recon-creds.md` |
| A role that takes a relay or a push | what would a takeover reach, within the signed boundary | `references/sccm-takeover-elevate.md` |
| A deployment share, a WSUS or SCOM server you hold | which accounts or clients does it reach | `references/mdt.md`, `references/scom-wsus.md` |

## Cross-Links

- Coercion primitives, NTLM relay mechanics and listener ports behind the
  site-takeover/client-push relays:
  `skill_ref('ad-methodology', 'relay-lateral-movement')`,
  `skill_ref('ad-methodology', 'relay-ntlm')`.
- Extracted secrets feed credential handling:
  `skill_ref('ad-methodology', 'credential-access')`.
- MachineAccountQuota for registering approved SCCM devices:
  `skill_ref('ad-methodology', 'recon-objects')`.
- ESC17→WSUS TLS-MITM chain and certificate client-auth on hardened
  management points: `skill_load('adcs-methodology')`.
- Multi-domain/forest hierarchies across a trust:
  `skill_ref('ad-methodology', 'trusts')`.
- Intune-managed estate (the cloud deployment lane):
  `skill_ref('cloud-azure-methodology', 'ca-device-bypass')`.
- An Intune certificate connector or NDES server on-premises (cloud-issued AD CS certificates):
  `skill_ref('adcs-methodology', 'adcs-machine-enrollee')`.
- An in-house signed deployment portal + engine (not SCCM/MDT/WSUS) that installs MSIs as SYSTEM on endpoints: `skill_ref('windows-host-methodology', 'signed-deployment')`.
- Exec-safe pod invocations (sccmhunter, SCCMSecrets, sccmwtf, cmloot,
  pxethief, wtftp, …): `skill_ref('ad-methodology', 'tooling')`.
