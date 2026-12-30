
# Cloud AWS IAM & Identity — STS / AssumeRole Abuse and Unauthenticated Enumeration

ROE/severity caveats: see `references/iam-enumeration-privesc.md` (and `cloud-aws-methodology`).

## STS / AssumeRole Abuse

### `sts:AssumeRole`

In the **same account**, a trust
policy directly naming a user/role principal can supply the AssumeRole grant;
applicable explicit denies, permissions boundaries and session restrictions still
matter. Naming an **account root** delegates authority to that account, whose
caller also needs an identity-policy allow for `sts:AssumeRole` on the target role.

For **cross-account** assumption, the target trust policy and the caller's
identity-based policy must both allow access, even when the trust names the
caller's exact ARN. Check applicable SCPs/RCPs, boundaries, session policies and
trust conditions; neither account's evaluation may deny the request.

```bash
aws sts assume-role --role-arn <role_arn> --role-session-name <name>
```
A wildcard principal (`"AWS": "*"`) broadens trust but does not override trust
conditions, caller-policy requirements or applicable denies. Inspect those limits
before claiming who can assume the role.

**Self-assumption with no trust statement.** A role needs explicit trust to assume itself, except
roles AWS allow-listed because they already did when that rule arrived (2022). CloudTrail marks
such a call `additionalEventData.explicitTrustGrant: false`; AWS drops a role from the list after
90 days without one. On such a role a session can
re-issue itself under a new session name, so neither the trust policy nor the name attributes it.
Look for identity policies granting `sts:AssumeRole` on their own role, and search `AssumeRole`
events for the flag.

### Cross-account confused deputy — `ExternalId` / `aws:SourceArn` / `aws:SourceAccount`

A role whose trust policy names a **service principal** (`cloudformation.amazonaws.com`,
`sns.amazonaws.com`, a monitoring/backup SaaS's account, …) or a **third-party AWS account**
without conditions lets that third party induce *your* account's service to assume the role
against resources the third party controls — the confused deputy
problem. Read every
cross-account/service trust with `aws iam get-role --role-name <role>` and score it:

- **No `Condition` at all** on a service-principal or external-account principal — the
  classic finding. AWS's own guidance for service principals is to add `aws:SourceArn` +
  `aws:SourceAccount` (org-internal services: `aws:SourceOrgID`/`aws:SourceOrgPaths`) to the
  trust or resource policy.
- **Third-party (non-AWS-service) account principal without `sts:ExternalId`** — the
  `ExternalId` is the confused-deputy control: a provider-generated, per-customer value the
  deputy supplies itself, so one customer cannot trick the provider into assuming another's
  role.
  It is not a secret, so a guessable/known value is not by itself an exploit. Finding =
  missing condition, or a provider that accepts a customer-chosen ExternalId (deputy misuse);
  `iam:UpdateAssumeRolePolicy` can
  add one to a role you control (persistence angle).
- **Over-broad conditions** — `aws:SourceArn: "*"`, or account-only where the service supports
  ARN scoping, are findings on their own.

Target-side validation is read-only: trust-policy inspection plus IAM Access Analyzer
(`access-analyzer:ListAnalyzers`/`GetFinding` flags roles and resource policies granting
external access). Prove the abuse only in **owned test accounts**: create a role in your own
account trusting an external test account with and without `ExternalId`, then attempt
`sts:AssumeRole` from the external account — the no-ExternalId variant succeeds. Never
induce a real third-party service to assume a target-account role.

### STS role chaining — session mechanics

Assuming a role **using another role's temporary credentials** (role chaining) caps the new
session at **1 hour maximum**, regardless of the `DurationSeconds` requested or the role's
`MaxSessionDuration`. Each
hop re-evaluates the *source* principal's `sts:AssumeRole` permission, the target trust
policy, and applicable SCPs/RCPs; on success the session's permissions are **replaced** by
the destination role's (not intersected with earlier hops), so a role that may only assume
an admin role effectively is admin — chains are legitimate escalation paths. Chaining is
abused for persistence (role-chain juggling, `references/secrets-kms-persistence.md`), not
for extending duration.

### `sts:AssumeRoleWithSAML` / `sts:AssumeRoleWithWebIdentity`

Federated-identity assumption for SAML and OIDC/web-identity principals
(EKS service accounts, GitHub Actions, mobile/web app users) respectively:
```bash
aws sts assume-role-with-saml --role-arn <role_arn> --principal-arn <provider_arn> \
  --saml-assertion <base64_response>

# EKS pod service-account token example
aws sts assume-role-with-web-identity --role-arn <role_arn> --role-session-name x \
  --web-identity-token file:///var/run/secrets/eks.amazonaws.com/serviceaccount/token
```
Weakly-scoped OIDC trust conditions are a common finding — a
`StringLike` condition like `"token.actions.githubusercontent.com:sub":
"repo:org_name*:*"` (wildcard *before* the colon) lets an attacker
register `org_name1` on GitHub and assume the role from their own Action.
Read every condition first: an identity provider can list, in the token claim
`https://aws.amazon.com/roles`, the role ARNs a token may assume, and STS then
refuses any other. A trust policy or RCP requiring `Bool`
`sts:RoleAuthorizedByIdp: "true"` accepts only such tokens: a broad `sub` there is
not reachable with a token whose issuer sends no such claim.

### IAM Roles Anywhere privesc

Roles Anywhere lets non-AWS workloads assume roles via X.509 certs
validated against a registered trust anchor CA. If a trust policy doesn't
scope which trust anchor/certificate attributes are required, **any**
valid certificate from **any** trust anchor in the account can assume the
role:
```bash
# not in the image: operator-provisioned (command -v aws_signing_helper; absent: hand back)
aws_signing_helper credential-process \
  --certificate readonly.pem --private-key readonly.key \
  --trust-anchor-arn <ta-arn> --profile-arn <profile-arn> --role-arn <target-role-arn>
```

### Console pivoting — `sts:GetFederationToken`

Generates a federated session (scoped to whatever policy you pass — you
can request `AdministratorAccess` even without holding it, though the
resulting session is still capped by your actual permissions) usable to
build a signed console login URL:
```bash
aws sts get-federation-token --name consoler --policy-arns arn=arn:aws:iam::aws:policy/AdministratorAccess
# feed Credentials into https://signin.aws.amazon.com/federation Action=getSigninToken, then Action=login
```
`aws_consoler` and `aws-vault login <profile>` automate this. Federated
users from `GetFederationToken` **don't appear in IAM** — only in
CloudTrail.

### A role's maximum session does not bound its console session

**Assumption:** a role with a 1-hour `MaxSessionDuration` yields an hour of access.
`getSigninToken` accepts `SessionDuration` up to 43200 seconds whatever that maximum, and
CloudShell inside the console session mints fresh keys (`aws configure export-credentials
--format env`).
**Signal:** a short role session relied on for containment.
**Test**, with sign-off (it extends your own access):
`https://signin.aws.amazon.com/federation?Action=getSigninToken&SessionDuration=43200&Session=<URL-encoded {"sessionId","sessionKey","sessionToken"}>`,
then `Action=login`.
**Proof:** the console still works after the source credential's `Expiration`.
**Detection:** `GetSigninToken` is logged without the requested duration.

### A key or role just deleted is still honoured for a while

**Assumption:** deleting or denying it ends the access at once; IAM changes reach its endpoints with a delay.
**Signal:** a key or role to report as revoked, or your own access just lost.
**Test:** repeat reads the old credential was proven to do, in each service and Region that matters (S3, EC2,
DynamoDB and Lambda as well as IAM), on a new connection each time, until ten minutes pass with no success: answers
and denials can alternate (`sts:GetCallerIdentity` answers under a deny too: it tests a deletion only). After losing
access, retry the same way before recording it gone; create no key, role or session with it unless a gate covers that.
**Proof:** a call that succeeds after the deletion: report when the last one did, and have the client read the
events since the deletion for new keys, roles, sessions and trust edits.
**Not it:** a session minted from the key before its deletion: it runs to its own expiry unless revoked. Report it apart.

## Unauthenticated IAM/STS Enumeration

**Role-existence oracle via error messages.** Direct `AssumeRole`
brute-forcing across accounts does not distinguish existing vs.
non-existing roles (both return generic `AccessDenied`). Instead,
abuse `CreateRole`/`UpdateAssumeRolePolicy` validation: if the trust
policy's principal ARN (role or user, same-account or cross-account)
exists, the call succeeds (or gives a *different* error); if it doesn't
exist, AWS returns `MalformedPolicyDocument: Invalid principal in policy`.
The oracle itself needs a precondition: `iam:CreateRole` (or
`iam:UpdateAssumeRolePolicy` on a role you already control) — without one
of those, the principal-validation error never fires and the probe reads
as "no".
```bash
aws iam create-role --role-name Test-Role --assume-role-policy-document file://a.json
# a.json principal = arn:aws:iam::<target_acct>:role/<guess> or :user/<guess>
```
Automate with [`unauth_iam.sh`](https://github.com/carlospolop/aws_tools) (operator-provisioned)
or Pacu's `iam__enum_users`/`iam__enum_roles` modules (these need an
`admin`-named role in *your* account to operate through).

**Third-party OIDC federation over-trust** — if you can read a CI
workflow (e.g. GitHub Actions) referencing an AWS role, check the trust
policy's `sub` condition for a wildcard before the colon (see
AssumeRoleWithWebIdentity above).

## Next steps

- Per-service `iam:PassRole`+launch confused-deputy catalog → `references/iam-enumeration-privesc.md` § `iam:PassRole` + service confused-deputy
- S3/DynamoDB/RDS data access; bucket policies granting service principals → `references/storage-data.md`, `references/databases.md`
- SNS/SQS/EventBridge resource-policy + PassRole chains → `references/messaging-integration.md`; API Gateway/Step Functions → `references/api-gateway-stepfunctions.md`
- Detection coverage for the actions above → `references/security-detection-logging.md`
- EKS IRSA trust conditions + EKS Pod Identity associations → `references/containers-eks.md`
- Cloud AWS Federation & Directory Identity — SSO, Cognito, Organizations → `references/federation.md`
- Cloud AWS Secrets, KMS & IAM Persistence → `references/secrets-kms-persistence.md`
