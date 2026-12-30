
# Cloud GCP Workspace — Pivoting, Persistence & Post-Exploitation

Companion references: `references/workspace-appsscript-phishing-bridge.md`.

**Operator-provisioned tools:** check `command -v gcloud`. These commands are absent from the Exegol
FULL image; if missing in the assigned pod, hand back the exact prerequisite. Workers never install
tools (core.md §5).

Scope/ROE and severity caveats: see `cloud-gcp-methodology`. File-specific:
Workspace data access means direct exposure to user email/files/calendar — handle
as customer data. The directory-sync content spans two trust domains (on-prem
AD/Entra and Workspace/GCP) — confirm which side(s) are authorized before acting.

## Scope

- **GCP→Workspace pivoting** — Domain-Wide Delegation SA impersonation (DeleFriend/DelePwn scope enum, JWT-based user impersonation), cross-org delegation abuse, creating a new delegation for persistence.
- **Workspace→GCP pivoting** — Google Groups privilege escalation (join a group carrying GCP IAM bindings), gcloud credential/scope abuse for Drive.
- **Persistence / post-ex** — data access/exfil across Gmail/Drive/Calendar.
- **Code execution / phishing** — Google Apps Script as a Workspace-native execution surface, Google-platforms phishing.
- **Directory-sync bridge** — AD/Entra-to-Workspace via GCDS, GCPW, GPS, Admin Directory Sync.

## GCP-to-Workspace pivoting

**Domain-Wide Delegation (DWD)** lets a GCP service account — or an
external app from the Workspace Marketplace — act on behalf of *any*
Workspace user, once a Workspace super admin has authorized that
principal's client ID and a set of OAuth scopes. The mechanism (DWD
configuration, JWT structure) is in
`references/identity-oauth.md` § Domain-Wide Delegation; this file covers turning a compromised SA key
into arbitrary Workspace-user impersonation.

**You don't need to know which user was authorized.** DWD affects every
identity in the domain once
configured — a JWT can be minted for *any* domain user as the delegation
subject, and the resulting access is bounded only by the granted OAuth
scopes and that user's own Workspace privileges (DWD does not itself
grant super-admin permissions to a low-privileged subject).

```bash
# Impersonate a known user with a compromised SA key. DeleFriend's script and gcp_delegation.py below are not in the image:
# operator-provisioned (absent: hand back)
python3 gen_delegation_token.py --user-email <user-email> --key-file <path-to-key-file> \
  --scopes "https://www.googleapis.com/auth/userinfo.email,https://www.googleapis.com/auth/cloud-platform,https://www.googleapis.com/auth/admin.directory.group,https://www.googleapis.com/auth/admin.directory.user,https://www.googleapis.com/auth/admin.directory.domain,https://mail.google.com/,https://www.googleapis.com/auth/drive,openid"
```

**Full attack chain (automated by [DeleFriend](https://github.com/axon-git/DeleFriend)/[DelePwn](https://github.com/n0tspam/delepwn)):**
1. Enumerate every GCP project the attacker's identity can reach (Resource
   Manager API).
2. Per project, enumerate service accounts and check which ones the
   attacker holds `iam.serviceAccountKeys.create` on (built into the
   `Editor` role — a very common over-grant).
3. Mint a new RSA key on every reachable service account.
4. For each new key, build a JWT against a candidate list of Workspace
   OAuth scopes, using any known (or auto-discovered) domain user as the
   delegation subject — one valid user is enough to probe the whole
   domain's delegation surface.
5. Exchange each JWT for a bearer token, validate against the tokeninfo
   API, and use whatever comes back.

Once you hold a working delegated token, [GitLab's `gcp_delegation.py`](https://gitlab.com/gitlab-com/gl-security/security-operations/redteam/redteam-public/pocs/gcp_misc/-/blob/master/gcp_delegation.py) drives the Admin SDK Directory API directly — list the whole user
directory, or **create a brand-new admin account**:

```bash
./gcp_delegation.py --keyfile ./credentials.json --impersonate steve.admin@target-org.com \
  --domain target-org.com --account pwned@target-org.com
```

**Cross-organizational delegation.** Delegation is keyed on the numeric
OAuth client ID, not the organizational boundary: an SA and key created in
an attacker-owned GCP org can be authorized by a Workspace super admin in a
different org (verify against current tenant controls).

**Persistence — create a new delegation.** With `iam.serviceAccounts
.create`+`iam.serviceAccountKeys.create` in GCP and super-admin in
Workspace (note: organization policies can block key creation even with
the IAM permission present), register a fresh service account's client ID
under Workspace Admin console → API controls → Manage Domain-Wide
Delegation, attach broad OAuth scopes, and you have a standing
impersonation backdoor independent of whatever access got you there.

If the domain still has the default `roles/resourcemanager.projectCreator`
binding, any domain user can create a project and enable the Admin SDK /
Cloud Identity APIs to enumerate the directory. The Workspace/Cloud Identity
**customer ID** and a GCP **organization ID** are different identifiers
(`gcloud beta identity groups preview --customer <id>` needs the former).

**Abusing local `gcloud` credentials.** `gcloud auth login --enable-
gdrive-access` requests the `https://www.googleapis.com/auth/drive`
scope — with physical/session access to a still-logged-in user, this
turns a routine `gcloud` login into standing Drive access. A more
brittle, unsupported variant: patch `CLOUDSDK_SCOPES` in the installed
SDK's `config.py` to add the Drive scope silently, so the *next* time the
legitimate user runs `gcloud auth login`, their token picks up Drive
access without them necessarily noticing the added scope in the consent
screen.

## Workspace-to-GCP pivoting

**Google Groups privilege escalation.** If Workspace group settings allow
open joining/membership requests and a group carries GCP IAM role bindings
(check discoverable groups at groups.google.com),
joining it inherits whatever GCP access the group has. Verify the group's
membership policy and actual IAM bindings before assuming the path is live.
Beyond IAM, group *conversations* are worth reading once you're a member —
group mail threads routinely leak credentials and sensitive data.

## Workspace persistence

Account-setting changes are noisy — Google can require
reauthentication, delay newly-added security factors, or fire security
alerts, and behavior varies by action. Treat everything below as a
detectability tradeoff, not a free action.

- **Hide security-notification emails** with a Gmail filter matching
  `from:(no-reply@accounts.google.com) "Security Alert"` — suppresses the
  matching messages, though it doesn't reliably suppress separate
  in-product security prompts.
- **Auto-forwarding** sensitive or all incoming mail to an
  attacker-controlled address (requires confirming a verification link
  sent to that address) — can be scoped narrowly via a filter instead of
  a blanket forward, to stay quieter.
- **App passwords** — if 2-Step Verification is on and the session allows
  it, generate a 16-digit app password as a standing credential that
  survives normal password changes (though it's revoked if the *primary*
  password changes, and Workspace/Advanced-Protection/security-key-only
  policies can hide the option entirely).
- **OAuth app grants** — an internal or third-party OAuth client
  requesting offline access gets a refresh token that keeps working after
  the user's session ends, until explicitly revoked. Whether this is
  viable depends entirely on the org's app-access policy (Trusted/
  Limited/Specific-data/Blocked tiers) — see `references/workspace-appsscript-phishing-bridge.md`
  § "Google-platforms phishing" for the delivery mechanism.
- **Gmail delegation** — where an admin has enabled it, delegate another
  account to read/send/delete mail on behalf of the compromised owner.
  Workspace restricts delegates to the same org and caps concurrent
  delegates (~40 in practice, up to 1,000 total) — an *unexpected*
  delegate on a mailbox is a good persistence indicator to check for
  during an assessment.
- **Installable Apps Script triggers** — a time-driven trigger keeps a
  script running on schedule under the authorizing account's permissions
  without anyone reopening the project; see `references/workspace-appsscript-phishing-bridge.md` § Google Apps Script abuse.
- **Android app install via Play** — with an active session on a synced
  Android device, Play can push a tester-controlled package to that
  device remotely, subject to device/account policy.

## Workspace post-exploitation

Once inside a Workspace session, these surfaces yield data or reach:

| Surface | What it gives you |
|---|---|
| Google Groups | Group-carried GCP IAM roles (see pivoting above) and sensitive content in group mail threads. |
| Google Takeout | Bulk export of everything Google has for the account across every product it uses. |
| Google Vault | If enabled and privileged, search/export org-wide Workspace data — broader than one user's own Takeout. |
| Google Contacts | Export the address book as CSV/vCard. |
| Cloud Search | Search across Mail/Drive/Sites in one place, scoped to whatever the account can already see — fast way to locate sensitive content. |
| Google Chat | Sensitive info in conversations the account has joined or can join. |
| Drive mining | Search by content/sharer/sharing-status; spider known documents for links to others (automatable with [PaperChaser](https://github.com/mandatoryprogrammer/PaperChaser)) — most users share via link rather than adding people individually, so link-shared files are often broader than they look. |
| Keep | Notes/lists — a common dumping ground for stray secrets. |
| Apps Script dashboard | Projects the account can view/edit, their OAuth scopes, deployments, and execution logs. |
| Admin console | If the account is a Workspace admin: full org management, plus Email Log Search for delivery-record lookups. |
