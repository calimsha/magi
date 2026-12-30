# Known Web Products — Confluence, Jira, GitLab, SharePoint, Sitecore

Same per-product order as `known-products-cms-commerce` (fingerprint, version, advisory via cve helper, misconfig classes, n-day proof); read its header for the procedure and completion criterion.

Companion references: `skill_ref('web-config', 'known-products-cms-commerce')`, `skill_ref('web-config', 'known-products-java-infra')`.

## Atlassian Confluence

| Fingerprint | Detail |
|---|---|
| Paths | `/login.action`, `/dologin.action`, `/rest/applinks/1.0/manifest`, `/status` (`{"state":"RUNNING"}`), `/rest/api/` |
| Version | `/login.action` footer "Powered by Atlassian Confluence x.y.z"; `<meta name="ajs-version-number" content="x.y.z">`; `/rest/applinks/1.0/manifest` `<version>`; Data Center vs Server vs Cloud: Cloud (`*.atlassian.net`) is not affected by server n-days |

Atlassian advisories are not machine-reachable by the helper in some setups (see `skill_ref('cve-research', 'sources')` hand-back list): request the vendor security bulletins from the operator if the helper hands back.

**OGNL/template classes** (all KEV; affected ranges per the Atlassian bulletin the helper returns):
- CVE-2021-26084 (OGNL injection, unauthenticated in some configs, webwork parameter).
- CVE-2022-26134 (unauthenticated OGNL via URI; the Confluence-version floor is 1.3.0).
- CVE-2023-22515 (broken access control; creates an admin via `/setup/setupadministrator.action`; Data Center/Server 8.0.0 to 8.5.1 (verify)).
- CVE-2023-22518 (improper authorisation, data reset via `/json/setup-restore.action`).
- CVE-2023-22527 (template injection, 8.0.x to 8.5.3, endpoint `/template/aui/text-inline.vm`).
- Safe proof ladder: (1) exact version ⊂ advisory range; (2) the vulnerable endpoint exists (`GET` returns the Confluence error/redirect vs 404); (3) only if gated, arithmetic marker (`${6*7}` rendered where the advisory describes it). CVE-2023-22515/22518 proofs change instance state (admin creation, data wipe): do not run on production; `state-change` gate, owned instance only.

**Misconfigs**: anonymous access to spaces (`/rest/api/space`, `/rest/api/content?type=page` with no auth), `/rest/api/user?username=` enumeration, public `/plugins/servlet/` endpoints, `/pages/viewpage.action?pageId=<n>` sequential id access, JIRA application links with default shared secrets. Sensitive loot in pages (creds in wiki) is evidence: redact.

## Atlassian Jira

| Fingerprint | Detail |
|---|---|
| Paths | `/login.jsp`, `/secure/Dashboard.jspa`, `/rest/api/2/serverInfo` (unauthenticated on some configs: `version`, `buildNumber`, `deploymentType`), `/rest/api/latest/serverInfo`, `/secure/ContactAdministrators!default.jspa` |
| Version | `serverInfo.version`; `<meta name="ajs-version-number">`; footer "Atlassian Jira Project Management Software (vX)" |

**Classes**: CVE-2019-11581 (template injection in the contact-administrators/SMTP feature, KEV; applies only when an SMTP server is configured and the contact form enabled, ranges per Atlassian). CVE-2020-14179 (unauthenticated information disclosure via `/secure/QueryComponent!Default.jspa`, *not KEV*): safe read-only check = that URL answers with custom field and group names. Related: `/rest/api/2/user/picker?query=a` and `/rest/api/2/groupuserpicker?query=a` leak users when "browse users" is anonymous; `/rest/api/2/dashboard` and `/rest/api/2/filter/popular`/`/rest/api/2/project` when anonymous browse is on. Negative control: 401/403 or an empty list on those endpoints.

## GitLab (self-managed)

| Fingerprint | Detail |
|---|---|
| Paths | `/users/sign_in` (page title "Sign in · GitLab"), `/explore`, `/api/v4/version` (needs auth on current releases: 401 JSON confirms the API), `/-/manifest.json`, `/help` (version shown only when signed in), `/assets/webpack/` |
| Version | Signed-in `/help` page or `/api/v4/version`; unauthenticated: hash of `/assets/` files vs GitLab release tags (the helper or a locally cloned release can map the hash), or `/-/manifest.json`. Without a map, report "GitLab, version unknown", never a guessed one |

**Classes**: CVE-2023-7028 (account takeover via password reset email array, KEV; affected 16.1.0 to 16.1.5, 16.2.0 to 16.2.8, 16.3.0 to 16.3.6, 16.4.0 to 16.4.4, 16.5.0 to 16.5.5, 16.6.0 to 16.6.3, 16.7.0 to 16.7.1). Version check first. The live test (`user[email][]=owned@x&user[email][]=victim@x` to `/users/password`) sends reset mail: owned test account on an owned instance only, `state-change` gate, never a real user. CVE-2021-22205 (ExifTool image-upload RCE, KEV, unauthenticated on older versions; version check, then gated).

**Exposure (read-only)**: sign-up open at `/users/sign_up` (note domain restrictions, approval requirement), `GET /api/v4/projects?visibility=public&per_page=100`, `/explore/projects`, `/api/v4/snippets/public`, `/explore/snippets`, `/api/v4/groups`, `/api/v4/users?username=<x>` (enumeration), `/<group>/<proj>/-/raw/<branch>/<file>`, public CI job logs and artifacts (`/-/jobs/<id>/raw`). Anything public is in scope of the question "does this leak secrets": scan with `trufflehog`/`gitleaks` against cloned public repos, record file+rule not the secret (`skill_ref('cicd-methodology', 'jenkins')` for the CI side).

## Microsoft SharePoint (on-premises)

Scope: SharePoint Server 2016, 2019, Subscription Edition only; SharePoint Online is not affected. **Detection is version/patch and configuration only**: send no payloads to `ToolPane.aspx`, drop no `.aspx`, and run no IoC-hunting file reads on the target (that is IR work).

| Fingerprint | Detail |
|---|---|
| Headers | `MicrosoftSharePointTeamServices: 16.0.0.<build>` (build maps to patch level), `SPRequestGuid`, `X-SharePointHealthScore`, `SPIisLatency` |
| Paths | `/_layouts/15/start.aspx`, `/_vti_bin/`, `/_api/web` (401/302 for anon), `/_layouts/15/init.js?rev=<build>` |

**ToolShell** (CVE-2025-53770 deserialization RCE, KEV; CVE-2025-53771 path-traversal/spoofing variant, *not KEV*; successors of CVE-2025-49704/49706 from the July 2025 patch cycle). Procedure: (1) read the header build; (2) compare against the MSRC update guide per-product security update and its build number (do not rely on a number written here); (3) in-scope owned farm, ask the operator for `(Get-SPFarm).BuildVersion` / Central Administration "Servers in Farm" for the authoritative build; (4) mitigation state from the operator: AMSI integration enabled in Full Mode, machine-key rotation done and IIS restarted, Defender for Endpoint in place. Finding grade: "build below the fixed build" or "mitigation absent", medium-high confidence from the header, high from the farm. Completion: build + fixed-build comparison + mitigation status recorded; no exploit sent.

## Sitecore

| Fingerprint | Detail |
|---|---|
| Paths | `/sitecore/login`, `/sitecore/shell/`, `/sitecore/service/keepalive.aspx`, `/sitecore/admin/` (should need auth), `/sitecore/shell/sitecore.version.xml` (version, usually blocked), `/sitecore modules/`, cookie `SC_ANALYTICS_GLOBAL_COOKIE`, `ASP.NET_SessionId` + `sc_*` headers |
| Version | Login page footer; `/sitecore/shell/sitecore.version.xml`; `/sitecore/shell/Applications/...` asset paths; otherwise "Sitecore, version unknown" |

**Classes**: CVE-2021-42237 (Report.ashx deserialization, KEV; XP 7.5 to 8.2 and related, ranges per the Sitecore advisory SC2021-003-499266 (verify)). CVE-2025-53690 (ViewState deserialization using the sample ASP.NET machine keys published in old deployment guides; KEV; Sitecore advisory SC2025-005). Version/config check: whether the deployment still uses the published sample `machineKey` (operator/config review; do not test a forged ViewState without the gate). Misconfig: `/sitecore/admin/*` tools and `/sitecore/shell/` reachable on the public (content-delivery) role, default `admin/b`, which is credential guessing: gate and lockout check.
