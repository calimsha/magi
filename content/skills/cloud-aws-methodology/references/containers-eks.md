
# Cloud AWS Container Services — EKS

ROE/severity caveats: see `references/containers-ecs-ecr.md` (and `cloud-aws-methodology`).

## Container services — EKS

### EKS

This section covers **reaching an EKS cluster from the AWS IAM side
only** — enumerating and abusing what grants `kubectl` access in the first
place. In-cluster technique detail (RBAC abuse, pod escape, namespace
escalation, service-account token theft) belongs to the
`kubernetes-methodology` skill (`skill_ref('kubernetes-methodology', 'rbac-privesc')`).

**Enumeration.**

```bash
aws eks list-clusters
aws eks describe-cluster --name <cluster>       # check endpointPublicAccess / publicAccessCidrs
aws eks list-access-entries --cluster-name <cluster>
aws eks list-identity-provider-configs --cluster-name <cluster>
```

A cluster with `endpointPublicAccess=true` and permissive
`publicAccessCidrs` is reachable over the internet once you have valid
Kubernetes-side auth — IAM is then the only remaining gate.

**`aws-auth` ConfigMap abuse.** Write access to the `aws-auth` ConfigMap
in `kube-system` (via `kubectl`/EKS console access you already have, or an
over-permissioned CI role) lets you map any IAM user/role to any Kubernetes
RBAC group — including `system:masters` — compromising the entire cluster
regardless of what IAM alone would otherwise allow.

**Access entries abuse.** `eks:CreateAccessEntry` + `eks:AssociateAccessPolicy` grant an IAM
principal a cluster-admin Kubernetes role directly through the EKS API, no
ConfigMap edit required:

```bash
aws eks create-access-entry --cluster-name <cluster> --principal-arn <your-arn> --type STANDARD
aws eks associate-access-policy --cluster-name <cluster> --principal-arn <your-arn> \
  --policy-arn arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy \
  --access-scope type=cluster
```

**IRSA trust-condition abuse.** IAM Roles for Service Accounts (IRSA) trust the
cluster's OIDC provider —
`arn:aws:iam::<acct>:oidc-provider/oidc.eks.<region>.amazonaws.com/id/<EXAMPLEID>` — with a
`sts:AssumeRoleWithWebIdentity` condition on `<oidc-host>:sub` and `<oidc-host>:aud`:
```bash
aws iam list-open-id-connect-providers
aws iam get-open-id-connect-provider --open-id-connect-provider-arn <arn>
aws eks describe-cluster --name <cluster> --query cluster.identity.oidc.issuer   # the cluster's IRSA issuer (list-identity-provider-configs is for external user-auth IdPs, not this)
# trust-policy conditions to audit on every role trusting the provider:
#   "<oidc>:sub": "system:serviceaccount:<namespace>:<service-account>"   (StringEquals)
#   "<oidc>:aud": "sts.amazonaws.com"
```
A `StringLike` wildcard in `sub` — e.g. `system:serviceaccount:prod-*:*` or a wildcard
before the colon — lets **any pod in a matching namespace** assume the role. Enumerate all
roles trusting each cluster's OIDC provider and grep the conditions for wildcards.
Exploitation needs a projected SA token
(`aws sts assume-role-with-web-identity --role-arn <arn> --web-identity-token file:///var/run/secrets/eks.amazonaws.com/serviceaccount/token`),
so keep validation inside clusters/accounts you own; on a target, the issuer read plus
trust-policy read is the read-only confirmation.

**EKS Pod Identity associations.** No OIDC provider needed: the
`eks-pod-identity-agent` add-on injects AWS credentials into pods whose service account has
an association. Anyone with **`eks:CreatePodIdentityAssociation`** (or `Update…`) **and
`iam:PassRole`** on the target role can bind that IAM role (PassRole-scoped) to **any namespace/service-account pair**:
```bash
aws eks list-pod-identity-associations --cluster-name <cluster>
aws eks describe-pod-identity-association --cluster-name <cluster> --association-id <id>
aws eks create-pod-identity-association --cluster-name <cluster> \
  --role-arn arn:aws:iam::<acct>:role/<privileged-role> \
  --namespace <ns> --service-account <sa>
# the pod then gets creds via the agent-injected
# AWS_CONTAINER_CREDENTIALS_FULL_URI / AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE env vars
```
The associated role's trust policy must allow the service principal `pods.eks.amazonaws.com`
scoped by `aws:SourceArn` = the cluster ARN and `aws:SourceAccount`.
Audit both sides: associations binding privileged roles to low-trust namespaces, and role
trusts with missing/wildcard `aws:SourceArn`/`aws:SourceAccount` (any cluster in the account
could then be associated). Creating/deleting an association is mutating — in scope only on
clusters you are authorized to touch; roll back with `eks:DeletePodIdentityAssociation`.

**STS token pivoting to `kubectl` access.** `aws eks update-kubeconfig
--name <cluster>` is the normal path once you hold IAM credentials with
cluster access. If you have `eks:AccessKubernetesApi` but lack
`eks:DescribeCluster`, you can still build a working kubeconfig by hand:
`aws eks get-token --cluster-name <cluster>` mints a Kubernetes-auth token
**locally**, without any API call — you just need the API server endpoint
(often leaked in EC2/launch-template `userData` bootstrap scripts, or
decodable from a stolen pod's JWT) and the cluster name.

Detection gap: because `get-token` never touches the
AWS API when the kubeconfig is hand-built (bypassing `update-kubeconfig`),
**CloudTrail logs nothing** about the credential being used to reach the
cluster — only the EKS control plane's own audit logs (often disabled by
default) would show it.

Check too: the account/role that **created** the cluster may
retain hidden cluster-admin access outside of `aws-auth`/access entries
entirely, depending on `bootstrapClusterCreatorAdminPermissions` and how
old the cluster is — confirm via the cluster's `accessConfig` and CloudTrail
rather than assuming either way.

## Next steps

- Sibling surfaces → `references/build-deploy.md`, `references/serverless-containers.md`
- Broader cross-service chaining: see `references/serverless-containers.md`'s Next steps.
