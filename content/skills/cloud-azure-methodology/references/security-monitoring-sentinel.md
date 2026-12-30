# Cloud Azure — Monitor, Sentinel, Defender & Monitor-Based Phishing

Key Vault → `references/security-keyvault.md`.

> [!CAUTION]
> **Do not blind a client's SOC.** Reducing coverage (disabling a diagnostic setting, removing a
> Sentinel connector, turning off a Defender plan, narrowing an Activity Log
> scope) removes the client's visibility into everything — including unrelated
> incidents — while it stays off. **Only reduce coverage with clear, specific
> written authorization** — check the rules of engagement first.

## Monitor, Sentinel & Defender

### Azure Monitor — what it captures

Three Entra ID log types:

- **Sign-in logs** — every authentication attempt (success/failure),
  IP, location, device, applied conditional access policies.
- **Audit logs** — every change made in the Entra ID environment
  (users, groups, roles, policies).
- **Provisioning logs** — identity sync activity from third-party
  provisioning sources (on-prem directories, SaaS apps).

> [!IMPORTANT]
> Retention is fixed by license tier: **7 days** on the free tier,
> **30 days** on P1/P2, plus **60 additional days** for risky-sign-in
> security signals. Not even a Global Admin can modify or delete these
> logs early.

**Diagnostic Settings** are the configuration mechanism controlling
what gets streamed where: each setting specifies platform log/metric
categories from a resource and one or more destinations — a **Log
Analytics workspace** (for KQL investigation and alerting), a
**storage account** (static analysis/backup), an **Event Hub** (stream
to external SIEMs), or **Monitor partner solutions**. A resource with
no diagnostic setting configured for a given log category simply isn't
captured anywhere beyond whatever short-lived platform default exists —
check for this coverage gap during recon.

Azure Monitor's other core features: **Activity Logs** (subscription-
level management-operation events — cannot be modified or deleted, same
tamper-resistance property as the Entra ID logs above), **Change
Analysis** (auto-detects/visualizes resource configuration drift),
**Alerts** (automated notifications on threshold/condition matches —
see the phishing technique below for how these can be abused),
**Workbooks** (interactive dashboards), **Investigator** (drill-down
analysis), and **Insights** (Application/VM Insights-style analytics).
**Log Analytics workspaces** are the central repository behind most of
this — KQL query interface, integrates with Monitor/Sentinel/App
Insights, and is where a resource's diagnostic settings typically point.

**Graph-vs-ARM logging visibility gap** (a
blind spot offensively, something to confirm closed defensively):

- **Microsoft Graph Activity Logs are not enabled by default.** They
  must be explicitly enabled and exported (Event Hub/Log
  Analytics/SIEM) to see Graph read calls at all. Tooling that
  enumerates via Graph (e.g. AzureHound's preflight `GET
  /v1.0/organization`, default user-agent `azurehound/v2.x.x`) is
  invisible here unless this has been turned on.
- **Entra ID non-interactive sign-in logs** do record the identity
  platform authentication (`login.microsoftonline.<tld>`) used by
  scripts/tools/service principals — this is on by default and is a
  reliable correlation point.
- **ARM control-plane read/list (HTTP GET) operations are generally
  not written to Activity Logs.** Visibility into *reads* comes only
  from a resource's own Diagnostic Settings on **data-plane**
  endpoints (`*.blob.core.windows.net`, `*.vault.azure.net`, etc.) —
  calls to the **management-plane** endpoint
  (`management.azure.com`) itself go unlogged by Activity Logs
  regardless. This means bulk enumeration/read activity performed
  purely through ARM management-plane calls can be substantially
  quieter than equivalent data-plane activity; this is not a
  misconfiguration.
- **Microsoft Defender XDR Advanced Hunting's `GraphApiAuditEvents`**
  (preview) can expose Graph calls and token identifiers but may omit
  `UserAgent` and has limited default retention.

When hunting for this class of tooling, correlate Entra sign-in logs
with Graph Activity Logs on session ID, IP, and user/object IDs, and
look for bursts of Graph requests alongside ARM management calls that
have no corresponding Activity Log entries.

### Microsoft Sentinel — what it captures

Sentinel is Azure's cloud-native SIEM + SOAR, built on top of a Log
Analytics workspace (for storage/KQL query) and Logic Apps (for
automated playbooks). Its
coverage is entirely a function of what's been wired into it:

- **Enable on a workspace** — Sentinel is deployed onto an existing or
  new Log Analytics workspace; it captures nothing on its own until
  this step happens.
- **Data Connectors** — pre-built connectors (Entra ID, Office 365,
  firewalls, third-party) bring logs/alerts in, commonly by creating
  diagnostic settings pointed at the Sentinel workspace. **A data
  source with no connector configured is invisible to Sentinel**,
  independent of whether Sentinel itself is healthy.
- **Analytics Rules** — scheduled (or near-real-time) KQL queries that
  generate alerts; built-in templates via the **Content Hub** or fully
  custom. Because most rules run **on a schedule rather than
  continuously**, detection latency for a given technique is a direct
  function of that rule's configured interval — a fast, noisy action
  can complete before the next scheduled evaluation even runs.
- **Automation Rules** — govern incident handling/response workflows;
  incidents without automation wired up simply queue for manual triage.

Other features: **Incidents**
(alert grouping/case management with an investigation graph), **Entity
Behavior** (UEBA — baselines normal per-user/device/IP activity and
flags deviations, relevant to "blend in" tradecraft), **Hunting**
(proactive MITRE ATT&CK-aligned queries against historical/real-time
data — can surface activity that never triggered a scheduled analytics
rule), **Threat Intelligence** (correlates external indicator feeds),
**MITRE ATT&CK** mapping (shows which tactics/techniques have
detection coverage and which don't — directly useful for confirming
defensive coverage during an assessment), **Watchlists** (external data
for correlation), **Notebooks** (Jupyter-based deep-dive analysis), and
**Repositories** (version-controls analytics rules/playbooks/workbooks
as code via GitHub/Azure DevOps — a source-controlled record of what
detection content is actually deployed, useful for a hardening review).

### Microsoft Defender for Cloud & Defender EASM — what they capture

Defender for Cloud is a CNAPP combining **CSPM** (posture/misconfiguration
management) and **CWPP** (workload threat protection) across Azure,
on-prem (via Azure Arc), AWS, GCP, and other SaaS.

Confirm during an assessment:

- **Workload Protections ("Defender for X") are enabled per resource
  type, individually** — Defender for Servers, Storage, Key Vault,
  Containers, etc. are separate plans; a resource type with its plan
  not enabled has no Defender-specific threat detection regardless of
  how well-configured the rest of the environment is.
- **Security Alerts are individually documented** at Microsoft's public
  alerts-reference (`learn.microsoft.com/azure/defender-for-cloud/alerts-reference`)
  — check in advance whether a planned action trips a specific alert.
- **Attack Path Analysis** and **Cloud Security Explorer** surface
  chained/relationship-based risk (how misconfigurations connect into
  an exploitable path) rather than single-resource findings — useful
  recon signal for where the platform itself has already identified a
  viable attack chain.
- **Regulatory Compliance** scores resources against named benchmarks
  (PCI DSS, ISO 27001, etc.) — shows what the client's own tooling already
  flags as unresolved.

**Defender EASM** (External Attack Surface Management) continuously
crawls from discovery seeds to map an organization's internet-facing
domains/subdomains/IPs/web apps, including shadow IT the org may not
know about, flags risky configurations (exposed admin interfaces,
public storage, CVE-vulnerable services), and diffs scan results over
time to surface newly-exposed infrastructure — check it early in recon; it
may already show what would otherwise need discovering from scratch.

## Monitor-based phishing

Azure Monitor **Action Groups** can send convincing phishing email from
`azure-monitor@microsoft.com` with full DMARC validation, bypassing the
notification a target would otherwise get when added to a monitoring group.
Create Entra ID
users in an attacker-controlled tenant with the `Email` contact-info
field set to each real target address, grant them **Monitoring Reader**
at the subscription scope (role-assignment propagation can take up to
~24 hours), then build an Action Group with notification type **Email
Azure Resource Manager** targeting the Monitoring Reader role (leaving
Common Alert Schema disabled keeps the customizable fields more
prominent and the email more convincing). An Alert Rule's **name**
lands in the subject/near the top of the email and its **description**
is fully attacker-controlled body content — e.g. an OAuth-app-phishing
link — with the trigger condition set to something the attacker can
fire on demand (such as an API-hit metric on a resource they can touch,
like `az keyvault show`). The subscription ID is unavoidably visible in
the resulting email and is reversible to tenant ID/domain, so this is
not a technique that hides the sender's own tenant. Verify current
behavior before relying on it.

## Next steps

- Entra ID identity/role enum + abuse; Sign-in/Audit logs, Monitoring Reader → `references/entraid-enumeration.md`, `references/entraid-enumeration-tokens.md`
- App Service/Function/VM managed identities that consume Key Vault secrets → `references/compute-vms.md`, `references/apps.md`
- Broader data-service access alongside Key Vault → `references/storage-blob.md`
- On-prem/hybrid sync feeding Provisioning logs → `references/hybrid-sync-auth-paths.md`

**Every coverage-reducing state change actually made** must be recorded with
`record_cleanup(what, where, cleanup_kind="state-change", removal)`: name the
control, when it changed, and the restoration procedure. Update the returned cleanup
ID to `status="resolved"` only after reverting and verifying. Summarize residual
monitoring gaps and their evidence references in `handback.summary` (`roles/handler.md` "Hand-back").
