# Cloud AWS IAM — Read-Only Enumeration

Who the credential is and what it may do, from read calls alone: identity, users, groups, roles, their policies and
trust relationships. Probing what cannot be read and every escalation path are `references/iam-enumeration-privesc.md`.
Scope/ROE and severity caveats: see `cloud-aws-methodology`. CloudTrail logs every call, success and deny. A policy the
credential cannot read is recorded as unread, never as granting nothing.

## IAM Enumeration

```bash
# Full snapshot: users, groups, roles, policies, and their relationships
aws iam get-account-authorization-details

# Current identity / self
aws sts get-caller-identity
aws iam get-user

# Users, keys, inline & attached policies
aws iam list-users
aws iam list-access-keys --user-name <user>
aws iam list-user-policies --user-name <user>            # inline
aws iam get-user-policy --user-name <user> --policy-name <name>
aws iam list-attached-user-policies --user-name <user>    # managed

# Groups / roles — same inline vs attached split
aws iam list-groups-for-user --user-name <user>
aws iam list-roles
aws iam get-role --role-name <role>                       # includes trust policy
aws iam list-role-policies --role-name <role>
aws iam list-attached-role-policies --role-name <role>

# Policy content and versions
aws iam list-policies [--only-attached] [--scope Local]
aws iam list-policies-granting-service-access --arn <identity> --service-namespaces <svc>
aws iam list-policy-versions --policy-arn <arn>
aws iam get-policy-version --policy-arn <arn> --version-id <vX>

# Federation providers, password policy, MFA
aws iam list-saml-providers ; aws iam get-saml-provider --saml-provider-arn <arn>
aws iam list-open-id-connect-providers
aws iam get-account-password-policy
aws iam list-mfa-devices ; aws iam list-virtual-mfa-devices
```
