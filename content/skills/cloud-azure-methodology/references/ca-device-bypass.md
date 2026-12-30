
# Cloud Azure Conditional Access, MFA Bypass, Dynamic Groups & Device/Intune

Scope/ROE and severity caveats: see `cloud-azure-methodology`. File-specific:
role assignments, app credentials, group memberships, and CA changes are
durable/disruptive if reverted incorrectly — note rollback.
Device-code and OAuth consent-grant phishing require interacting with a
real/simulated user and must be explicitly authorized as social engineering.
Password spraying is loud and lockout-risking — flag even in scope.

## Conditional Access & MFA Bypass

Conditional Access defines who can access what, from where, and how (e.g.
require MFA, block sign-in). Several condition types are evaluated from
client-supplied or spoofable signals.

```bash
# Azure AD Graph (graph.windows.net) is fully retired — general shutdown completed
# 2025-07-01, direct calls fail outright. Use Microsoft Graph only:
# https://techcommunity.microsoft.com/blog/AzureToolsBlog/azure-ad-graph-api-retirement-action-required-for-older-versions-of-azure-cli-an/4562225

# Needs Policy.Read.ConditionalAccess or Policy.Read.All
az rest --method get --uri "https://graph.microsoft.com/beta/identity/conditionalAccess/policies"
```

Bypass surface by condition type:

- **Network (IP/geo)** — use a VPN/proxy exiting in an allowed country or
  IP range.
- **Device platform** — evaluated from **user-agent**, not real device
  fingerprinting. Even with every listed platform forced to MFA, an
  unrecognized user-agent (e.g. an obscure mobile browser string) skips
  the condition entirely — trivial to spoof via browser devtools or a
  user-agent-switcher extension.
- **Client apps** — try login flows outside the selected set (browser vs.
  mobile/desktop client vs. ActiveSync vs. "other clients").
- **Cloud apps scope** — if the policy targets specific apps rather than
  "all cloud apps," authenticate through an app it doesn't cover.
  [`AzureAppsSweep`](https://github.com/carlospolop/AzureAppsSweep) has
  dozens of app IDs hardcoded and reports which ones let you in
  (optionally handing back the resulting token). "All resources" with an
  exclusion is a gap of its own (below).
- **Authentication flows (device code / auth transfer)** — only relevant
  if you're already abusing those flows for phishing (see `references/initial-access.md` § Device Code Authentication Phishing).

### "All resources" with one excluded app

**Assumption:** all resources minus one app still puts MFA and device controls on directory
reads.
**Signal:** a policy with `includeApplications: All` and any `excludeApplications`.
**Where:** under legacy enforcement the low-privilege scopes (`User.Read`, `email`, `profile`,
`openid`, `People.Read`) are then issued without that policy, and some first-party clients hold hidden
permissions the backend honours.
**Test:** as a test account, ask for only those scopes with a first-party public client such as
Microsoft Bing Search, then make one read each of `/v1.0/users`, `/groups`, `/servicePrincipals`,
`/devices`:

```bash
roadtx interactiveauth -c cf36b471-5b44-428c-9ce7-313bf84528de \
  -s 'https://graph.microsoft.com/User.Read email profile openid'
```

Where the tenant applied the "protect directory information" mitigation, repeat asking for `openid`
alone. `roadtx` is on the pod's `PATH`, but `interactiveauth` drives a browser window: where the pod
has no display, hand the sign-in back to the operator.
**Proof:** the token's `scp` names no directory read, yet Graph returns directory objects with no MFA.
**Not it:** an account whose own role or consented scopes allow the read.
**Platform change:** Microsoft began moving tenants off the legacy behaviour on 2026-06-15 (opt in:
`https://aka.ms/BaselineScopesSettingsUX`). Establish which one the tenant has first.
**Siblings:** excluded nested groups and named locations; service principals that can write policies.

### Ring-tone call MFA

A phone-call MFA method asks the user to press `#`. If an attacker can
compromise the target's **voicemail** and set the greeting to play the
`#` DTMF tone, then keep the victim's line busy (calling it) at MFA time,
the Azure MFA call redirects to voicemail and self-satisfies.

### Compliant-device + PRT bypass

Policies that accept "compliant device OR MFA" can be satisfied by
registering an attacker-controlled compliant device in Intune, then
minting a Primary Refresh Token from it:
```powershell
$prtKeys = Get-AADIntUserPRTKeys -PfxFileName .\<uuid>.pfx -Credentials $credentials
$prtToken = New-AADIntUserPRTToken -Settings $prtKeys -GetNonce
# mint a Microsoft Graph token from the PRT (the legacy AAD Graph resource is dead —
# Azure AD Graph was fully retired 2025-07-01); e.g. roadtx prt-init / MSAL with
# resource https://graph.microsoft.com
```
See `references/endpoint-tokens-prt.md` for the full PRT mechanics.

### Tooling

| Tool | Use |
|---|---|
| [`AzureAppsSweep`](https://github.com/carlospolop/AzureAppsSweep) | Brute-tries hardcoded app IDs for MFA-free logins |
| [`roadrecon`](https://github.com/dirkjanm/ROADtools) (`roadrecon plugin policies`) | Dumps all CA policies once authenticated |
| [`Invoke-MFASweep`](https://github.com/dafthack/MFASweep) | Tries multiple M365 protocols to find one left single-factor; also probes on-prem ADFS |
| [`ROPCI`](https://github.com/wunderwuzzi23/ropci) | Whitebox: enumerate allowed apps then bulk ROPC-test each for MFA/block bypass |
| [`donkeytoken`](https://github.com/silverhack/donkeytoken) | Per-portal MFA test + pulls a Graph token from the Azure portal endpoint to reach services blocked in the browser |

## Dynamic Groups Abuse

Dynamic groups auto-add any user/device matching a configured
**membership rule**, rechecked whenever a relevant attribute changes or a
new rule is created. They can carry **Azure RBAC** role assignments but
never Entra ID directory roles. Requires Entra ID P1.

```bash
az ad group list --query "[?contains(groupTypes, 'DynamicMembership')]" --output table
az ad group list --filter "groupTypes/any(c:c eq 'DynamicMembership')" \
  --query "[].{displayName:displayName, rule:membershipRule}" -o table
```
```powershell
Get-MgGroup -Filter "groupTypes/any(c:c eq 'DynamicMembership')" -Property DisplayName,MembershipRule
```

**Any user can invite guests by default**, and a guest can edit their own
profile attributes. If a rule keys off an attacker-settable attribute —
e.g. `(user.otherMails -any (_ -contains "security")) -and (user.userType -eq "guest")`
— self-provisioning a guest with a matching `otherMails` value walks
straight into the group and inherits whatever it grants:
```bash
az login --allow-no-subscriptions
az ad signed-in-user show
az rest --method PATCH --url "https://graph.microsoft.com/v1.0/users/<user-object-id>" \
  --headers 'Content-Type=application/json' \
  --body '{"otherMails": ["newemail@example.com"]}'
```
Any principal holding `microsoft.directory/users/basic/update` on a
target user, or `.../groups/dynamicMembershipRule/update` on the group
itself, can achieve the same outcome more directly (see the directory-role +
Azure RBAC privesc section in `references/entraid-privesc.md`).

## Application Proxy

Publishes **on-prem web applications** externally through Entra ID SSO —
a request hits the Application Proxy service, which forwards it through a
connector installed near the on-prem app; the connector performs any
additional (Kerberos/etc.) auth on the user's behalf before reaching the
backend. A compromised identity with Application Proxy access reaches
on-prem apps beyond the Azure tenant alone.

```powershell
Get-MgApplication -All | select displayName,id,appId   # published proxy apps: filter servicePrincipalType/homePage
Get-MgServicePrincipal -Filter "displayName eq '<published-app-name>'"
# (standalone AzureAD-module cmdlets like Get-AzureADApplication/Get-AzureADServicePrincipal
# are retired — stopped working mid-October 2025 — use Microsoft.Graph / Microsoft.Entra
# PowerShell: https://learn.microsoft.com/en-us/powershell/microsoftgraph/migration-steps)
# Enumerate users/groups assigned to the published app (MS script):
Get-ApplicationProxyAssignedUsersAndGroups -ObjectId <sp-object-id>
```

## Device Registration & Intune

### Device-join / PRT mechanics

Joining a device to Entra ID creates a directory object and, after
sign-in (with MFA if required), generates two RSA keypairs on the device:
the **device key** (public half sent to Entra ID) and the **transport
key** (private half, ideally TPM-resident). Entra ID issues a signed
certificate back; check state with `dsregcmd /status`. LSASS's CloudAP
module then requests a **Primary Refresh Token (PRT)** — delivered with a
session key encrypted so only the device (via the transport key) can
decrypt it. Full PRT theft/abuse mechanics: `references/endpoint-tokens-prt.md`.

TPM protects key material from **extraction off a powered-down device**
and from OS-layer scraping — it does **not** protect against sniffing the
physical TPM↔CPU bus or against SYSTEM-level abuse of the crypto material
while the OS is running.

### Intune — cloud-to-on-prem code execution

A **Global Administrator** or **Intune Administrator** can push a
PowerShell script to any enrolled Windows device; it runs once as
**SYSTEM** with no console-visible output:

1. Sign in to `https://endpoint.microsoft.com` (or Pass-the-PRT).
2. **Devices → All Devices** to confirm targets are enrolled.
3. **Scripts → Add** (Windows 10) → upload the PowerShell payload.
4. Assignment scope: **All users** / **All devices**.
5. Execution can take up to an hour to land.

```bash
az ad group show --group "Intune Administrators"   # or Get-MgGroup -Filter "displayName eq 'Intune Administrators'"
```

Intune **certificate profiles** (SCEP/PKCS through the certificate connector) whose subject or SAN
comes from a value the device controls reach on-prem AD:
`skill_ref('adcs-methodology', 'adcs-machine-enrollee')`.

## Next steps

- Sibling surfaces → `references/initial-access.md`, `references/entraid-enumeration-tokens.md`
- Broader cross-service chaining: see `references/entraid-persistence-pim.md`'s Next steps.
