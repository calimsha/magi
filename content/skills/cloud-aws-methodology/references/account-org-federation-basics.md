
# Cloud AWS Account, Organization & Federation Basics

Background read from `cloud-aws-methodology` before judging a trust policy, SCP/RCP or permission boundary; it carries no testing steps of its own.

Abuse techniques → `references/iam-enumeration-privesc.md`; SSO/Cognito/Organizations abuse →
`references/federation.md`.

- **Accounts & Organizations.** An account is a resource/billing/isolation container. An
  Organization has one **management account** (payer; only one that can create/remove members
  or apply org policy) and any number of **member accounts** (each in ≤1 org). **OUs** group
  accounts (nestable) for single-point policy.
- **SCPs are principal-centric guardrails, not grants.** Set the *maximum* permissions under
  them (can restrict even member root) but **don't grant**, **don't restrict the management
  account**, and **don't stop anonymous/public-resource access**. Check which gap applies
  before assuming an SCP blocks a finding.
- **RCPs are resource-centric guardrails.** Cap *effective* permissions on supported resource
  types regardless of identity/resource policy. Also don't apply to the management account, to
  service-linked roles or to AWS managed KMS keys (`references/federation.md`, Organizations).
- **ARN structure**: `arn:partition:service:region:account-id:resource-type/resource-id`.
  Partitions `aws`, `aws-cn`, `aws-us-gov` — standard endpoints/tooling won't resolve non-standard ones.
- **Root user ≠ IAM admin.** Account root (email+password) has capabilities no IAM identity
  has, even `AdministratorAccess`. Treat root-credential compromise as its own, more severe finding.
- **IAM identifier prefixes** classify an ID on sight: `AKIA` access key, `ASIA` STS temp key,
  `AROA` role, `AIDA` IAM user, `AGPA` group, `ANPA` managed policy.
- **Federation.** External IdP (SAML 2.0 / OIDC) authenticates via an IAM role's trust policy.
  **IAM Identity Center** provisions a per-account role per permission set — two roles both with
  an inline policy named `AwsSSOInlinePolicy` can differ completely; read the actual document.
  A wildcard/generic `Principal` in a cross-account trust policy is a finding on its own.
  **Session policies** (passed at AssumeRole/federation) can only restrict, never expand
  (Cognito enhanced-flow sessions carry AWS default session policies).
