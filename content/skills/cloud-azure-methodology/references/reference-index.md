# Cloud Azure Reference Index & Gaps

Full per-reference coverage for the `cloud-azure-methodology` corpus.

## Reference Index

| Reference | Covers |
|---|---|
| `references/entraid-enumeration.md` | **Always first.** Read-only: Entra ID directory enum (users/groups/SPs/apps/managed identities/devices/AUs), Azure RBAC vs directory roles |
| `references/entraid-enumeration-tokens.md` | OAuth/OIDC token mechanics + public-client abuse (ROPC, FOCI, NAA/BroCI, sign-in-log bypass), the writes the enumeration opens (group members, app role grants, app credentials) |
| `references/entraid-privesc.md` | Entra ID directory-role + Azure RBAC privesc |
| `references/entraid-persistence-pim.md` | Auth-method persistence (TAP/FIDO2/phone), rogue root CA in certificate sign-in, PIM eligible-role activation, mgmt-group/subscription/RG enum |
| `references/m365.md` | M365 workloads — Exchange Online mail (Graph + EXO V3 PowerShell), SharePoint/OneDrive, Teams, Microsoft Search, Purview eDiscovery/audit, consent scopes, Power Platform/Dataverse, evidence minimisation |
| `references/ca-device-bypass.md` | Conditional Access + MFA bypass (excluded resources), dynamic-group abuse, Application Proxy, device registration/Intune |
| `references/initial-access.md` | Unauthenticated initial access — device-code, authorization-code and consent phishing, user and password oracles, spraying |
| `references/endpoint-tokens-prt.md` | **Open with a foothold on a joined endpoint, a portal cookie or a device-code grant.** PRT theft and device registration, Windows Hello keys, deviceless macOS PRT, cookies and the portal token broker, P2P certificates, cached tokens (incl. macOS Keychain) |
| `references/hybrid-sync-auth-paths.md` | Connect/Cloud Sync credential extraction, PTA agent abuse, Seamless SSO, Cloud Kerberos Trust |
| `references/hybrid-tokens-exchange-arc.md` | ADFS (brief; full via `skill_ref('ad-methodology', 'trusts')`), Exchange Hybrid actor-token impersonation, Entra Domain Services, Azure Arc GPO exposure + Arc extension/run-command execution |
| `references/compute-vms.md` | VMs (IMDS credential theft, Run Command/extension/VM-application execution, persistence) |
| `references/compute-containers.md` | ACI/ACA/Container Apps Jobs, ACR supply-chain |
| `references/apps.md` | App/Function/Logic Apps — Kudu/SCM, deployment hijack, managed-identity execution |
| `references/automation-accounts.md` | Automation Accounts — Runbook privesc, Hybrid Worker pivot, RunAs/managed-identity abuse |
| `references/platform-services.md` | APIM, Static Web Apps, Azure Virtual Desktop, AI Foundry, ARM templates, Front Door |
| `references/storage-blob.md` | Storage/Blob (public exposure, Shared Key/SAS) |
| `references/messaging-events.md` | Table/Queue/Service Bus/Event Grid (event forging + rogue-subscription exfil) |
| `references/databases-files.md` | SQL/MySQL/PostgreSQL/CosmosDB, Azure Files |
| `references/security-keyvault.md` | Key Vault (access-policy vs RBAC, data-plane perms, network ACLs) |
| `references/security-monitoring-sentinel.md` | Azure Monitor (sign-in/audit logs, Diagnostic Settings, Graph-Activity-Log-vs-ARM gap), Sentinel, Defender for Cloud/EASM, Action-Group phishing. **Consult before anything noisy.** |

**Gaps.** No dedicated AKS content — `references/compute-containers.md` covers ACI/ACA/ACR and
cross-references `skill_ref('kubernetes-methodology', 'rbac-privesc')` for
in-cluster AKS detail. M365/SaaS post-exploitation (Exchange
Online, SharePoint/OneDrive, Teams, Purview eDiscovery) lives in `references/m365.md`;
reach it from another skill with `skill_ref('cloud-azure-methodology', 'm365')`. Exchange
Hybrid ACS actor-token impersonation stays in `references/hybrid-tokens-exchange-arc.md`.
