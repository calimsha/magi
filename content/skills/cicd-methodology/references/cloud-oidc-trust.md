# CI-to-Cloud OIDC Trust — Auditing the Cloud Side of Workload Identity Federation

Operator-provisioned tools used here: check `command -v aws gcloud az jq python3 gh`. If a required tool is missing, hand back its exact prerequisite;
workers do not install it (`rules/core.md` §5). Other branches may continue without claiming the missing coverage.

Scope/ROE and severity caveats: see `cicd-methodology`. `references/github-actions.md` covers stealing or minting OIDC tokens *from a pipeline*; this reference is the other half — **what the cloud role,
service-account binding or federated credential accepts**. Reading trust policies needs cloud *read* credentials (`cred-use`, provided with the engagement);
the audit is configuration review and generates no pipeline run. Exercising a trust policy means running a workflow: only an in-scope workflow the operator approved, in a repository you own for the test, and only the identity call (`sts get-caller-identity`-class), never a payload
(`state-change`, `rules/core.md` §2). A wildcard that is *theoretically* satisfiable from the open internet is a finding on the policy; "I assumed the role" needs the owned-repository proof.

The question for every trust relationship: **which workflows (repository, ref, environment, workflow file, event) can obtain a token that this policy accepts — and is that set what the owner intended?**

## Step 1 — know what the token says (GitHub shown; the others in the table)

A GitHub Actions OIDC token carries `iss=https://token.actions.githubusercontent.com`, `aud` (default: the repository owner's URL; official cloud login actions set their own, e.g. `sts.amazonaws.com`),
and `sub`, whose default shape depends on the run:

| Run context | `sub` |
|---|---|
| job references an environment | `repo:OWNER/REPO:environment:NAME` |
| `pull_request` event (no environment) | `repo:OWNER/REPO:pull_request` |
| branch push (no environment) | `repo:OWNER/REPO:ref:refs/heads/BRANCH` |
| tag (no environment) | `repo:OWNER/REPO:ref:refs/tags/TAG` |

Further claims usable in conditions: `repository`, `repository_id`, `repository_owner`, `repository_owner_id`, `repository_visibility`, `ref`, `job_workflow_ref` (the reusable workflow that ran), `workflow_ref`, `event_name`
(Dependabot update jobs report `dynamic`), `runner_environment`, `environment`, `actor`, and org-level `repo_property_*` custom-property claims. Repositories created after 15 July 2026 default to an **immutable subject**
that embeds owner and repo IDs (`repo:OWNER@OWNER-ID/REPO@REPO-ID:…`); older repositories can opt in (a name-based `sub` stays satisfiable after a rename, transfer or deleted-and-recreated namespace).
Define at least one condition on the cloud side, or untrusted repositories can request tokens.

| Provider (issuer) | Subject shape and the condition key that pins it |
|---|---|
| GitHub Actions | above; AWS keys `token.actions.githubusercontent.com:sub` / `:aud` / `:job_workflow_ref`; GCP `assertion.sub`/`assertion.repository`; Azure federated credential `subject` |
| GitLab CI | `project_path:GROUP/PROJECT:ref_type:branch:ref:main` (AWS key `gitlab.com:sub`, self-managed: your host); `aud` is set per `id_tokens:` |
| Buildkite, Codefresh, CircleCI, Terraform Cloud, others | provider-specific `sub` encoding org/pipeline/workspace/run phase; read the provider's token claims reference before writing a condition |

Capture a **real token's claims from an in-scope, approved test workflow** — the workflow requests it as documented (`curl -sH "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=sts.amazonaws.com"`,
returns `{"value":"<jwt>"}`; the job needs `permissions: id-token: write`) and decode the payload:

```bash
python3 -c "import sys,json,base64;t=sys.stdin.read().strip().split('.')[1];print(json.dumps(json.loads(base64.urlsafe_b64decode(t+'='*(-len(t)%4))),indent=1))" < token.jwt
```

## Step 2 — enumerate the cloud side

**AWS** — roles that accept web identity, and the providers behind them:
```bash
aws iam list-open-id-connect-providers
aws iam get-open-id-connect-provider --open-id-connect-provider-arn <arn>          # Url, ClientIDList (accepted audiences)
aws iam list-roles --output json | jq -r '.Roles[] | select(.AssumeRolePolicyDocument.Statement[]? | tostring | test("AssumeRoleWithWebIdentity")) | .RoleName'
aws iam get-role --role-name <name> --query 'Role.AssumeRolePolicyDocument'
aws iam list-attached-role-policies --role-name <name>; aws iam list-role-policies --role-name <name>   # what the role can do
```
(`list-roles` paginates: follow `--starting-token` or use the CLI's auto-pagination.) IAM requires an explicit `sub` (or, for GitHub, `job_workflow_ref`) condition when creating or updating a trust policy for the recognised shared providers — roles that **lack** one predate the check, a signal in itself.

**GCP**:
```bash
gcloud iam workload-identity-pools list --location=global --project <p>
gcloud iam workload-identity-pools providers list --workload-identity-pool=<pool> --location=global --project <p>
gcloud iam workload-identity-pools providers describe <provider> --workload-identity-pool=<pool> --location=global --project <p>   # issuerUri, attributeMapping, attributeCondition
gcloud iam service-accounts get-iam-policy <sa-email>      # members holding roles/iam.workloadIdentityUser
```

**Azure** (Entra workload identity):
```bash
az ad app federated-credential list --id <app-object-id-or-appId>                       # issuer, subject, audiences
az identity federated-credential list --identity-name <uami> --resource-group <rg>      # user-assigned managed identities
az role assignment list --assignee <principal-id> --all                                 # what the identity can do
```

## Step 3 — judge each trust relationship (the decision table)

| Pattern in the policy | Who can satisfy it | Verdict |
|---|---|---|
| AWS role, GitHub provider, **no `sub`/`job_workflow_ref`** condition | any GitHub repository that can request a token with the accepted audience | critical; confirm the role's permissions |
| `sub` `StringLike repo:ORG/*` | any repository in the org, including newly created ones, any ref/event | wildcard over a whole org: finding unless every repo in the org is equally trusted with this role |
| `sub` `repo:ORG/REPO:*` or `…:ref:refs/heads/*` | any branch of that repository (everyone with push, any workflow they author) | the role is as strong as write access to the repo |
| `sub` `repo:ORG/REPO:pull_request` | any pull request in the repo, including those from contributors | rarely intended for a role with write permissions |
| `sub` pinned to `…:environment:prod` | only jobs that pass that **environment's protection rules** | good *if* the environment's branch policy and reviewers hold (Step 4) |
| `sub` exact `…:ref:refs/heads/main` + `job_workflow_ref` pinned to a protected reusable workflow | only that workflow on main | strong; verify branch protection on main (`references/scm-self-hosted-protection.md`) |
| trust uses the old name-based `sub` for a repo that was renamed/transferred/recreated | whoever now owns the old name | namespace-recycling risk; immutable subjects (repos created after 15 Jul 2026, or opt-in) remove it |
| Condition on `aud` missing or `StringLike *` | tokens minted for another relying party | weak audience binding |
| `agent.buildkite.com` provider with no `sub` or organisation-ID condition | every Buildkite organisation shares that issuer | critical; a slug-only `sub` also follows whoever holds the slug later |
| Private-registry role that Dependabot or code-scanning OIDC uses (CodeArtifact, Azure Artifacts, Artifactory, Cloudsmith, Artifact Registry) with `repo:ORG/REPO:*` | every branch's jobs as well as the update job | pin the update job's context (`event_name` `dynamic`, its `sub`, the audience) |
| GCP provider with **empty `attributeCondition`** for GitHub | any GitHub repository in the world (the issuer is shared across all of GitHub) | critical |
| GCP `principalSet://…/attribute.repository/ORG/REPO` on the SA | that repository only | good; `principalSet://…/*` (all identities of the pool) is the over-broad form |
| GCP: more than one provider in a pool | subject collisions between providers mapping `google.subject` the same way | finding (one provider per pool) |
| Azure FIC `subject` exact (`repo:ORG/REPO:ref:refs/heads/main`) | that ref/context only | good; classic federated credentials match the subject exactly, flexible FICs (preview) can match expressions — read the `claimsMatchingExpression` |
| Role/identity attached has `*` or Owner/Contributor at subscription/project scope | whatever satisfies the trust | the *blast radius*, rate separately from the trust looseness |

For every owner, repository or group a policy names, check that it still exists (`gh api users/<owner>`, `gh api repos/<owner>/<repo>`, the GitLab project path; a `404` on a private one may only mean no access). A renamed or moved repository still answers, through a redirect: compare `full_name` with the name in the policy. An owner or group name that is gone, or a policy name its repository has left, is a finding: report it, do not register it. A repository gone under a live owner matters only to whoever can create one there.

Always record **two** columns for the finding: how loose the *trust* is, and how strong the *role's permissions* are. A loose trust on a read-only role and a tight trust on an admin role are different
severities. Chain forward: a role reached from CI is an ordinary cloud credential → `skill_ref('cloud-aws-methodology', 'federation')` / `skill_ref('cloud-aws-methodology', 'iam-enumeration')`, `skill_ref('cloud-gcp-methodology', 'iam-enumeration-primer')`,
`skill_ref('cloud-azure-methodology', 'entraid-enumeration')`.

## Step 4 — the environment gate (GitHub): is the `environment` claim actually protected?

An `environment:NAME` subject is only as strong as the environment. Check:

- **Deployment branch/tag policy** — "All branches" (or a wildcard such as `*`) lets an attacker with write access push a branch, name the environment in a workflow they edit, and obtain the environment's secrets and
  OIDC subject. The policy should list protected branches/tags.
- **Required reviewers** — who is on the list; whether the attacker's own account (or a bot) is, and whether **"Prevent self-review"** is on (otherwise the pusher approves their own deployment).
- **"Allow administrators to bypass configured protection rules"** — admins and tokens with admin rights skip the gate.
- **Secret scope** — environment secrets are released only to jobs that reference the environment *and* pass its rules; repository secrets are not gated by environments. A production credential stored as a repository secret ignores the environment gate entirely.
- **Who writes the workflow** — the environment name is chosen in workflow YAML on the pushed branch, so branch protection on the default branch and the branch policy together are the real control; `references/github-actions.md` trigger-trust rules apply.

Read-only API checks with an authorised token (`gh api repos/OWNER/REPO/environments`, `gh api repos/OWNER/REPO/environments/NAME` — reviewers, `deployment_branch_policy`, `protection_rules`; `gh api repos/OWNER/REPO/environments/NAME/deployment-branch-policies`).
Proving a bypass means running a workflow against that environment: owned test repository only.

## Step 5 — the same gap from the other side: stolen or minted tokens

If a pipeline compromise gives code execution in a job with `id-token: write` (`references/github-actions.md` cache poisoning and PPE routes), the token it can mint is exactly the claim set the job has: the trust table above tells you which clouds that
job already reaches. Record that chain as one finding (pipeline weakness → permitted claim set → cloud role → permissions), with the weakest link named.

## Negative controls and false positives

- A role whose trust is wide but whose **permissions policy is empty or read-only on non-sensitive resources** is a hygiene finding, not a critical one.
- A `sub` wildcard under an *organization you control exclusively* (all repos trusted equally, repo creation restricted to admins) is a decision to document, not an exploit.
- Condition keys differ by provider and syntax: an AWS `StringEquals` on `:sub` with an exact value is the control working; confirm the *key prefix* matches the provider URL actually registered (`token.actions.githubusercontent.com` vs a self-hosted GHES issuer).
- Do not call a trust policy "open to the internet" without checking the audience: some relying parties reject tokens that lack their expected `aud`.

## Evidence and remediation

Per relationship: the trust document or provider config (as an evidence file), the decoded claims of one real token, the verdict row, and the role's effective permissions. Remediation: pin `sub` to an exact environment or protected ref and add `job_workflow_ref`/`repository_id`/`repository_owner_id`;
use immutable subjects; set `aud`; one role per purpose (plan vs apply); protect the environment (branch policy, reviewers, no admin bypass); keep production credentials in environment secrets or, better, the OIDC role alone.

## Next steps

- Cloud role/identity reached → `skill_ref('cloud-aws-methodology', 'federation')`, `skill_ref('cloud-gcp-methodology', 'iam-enumeration-primer')`, `skill_ref('cloud-azure-methodology', 'entraid-enumeration')`.
- Minting or stealing the token from a workflow → `references/github-actions.md` (trigger-trust model, cache poisoning, trusted-publishing chain).
- Branch protection and environment-rule bypass at the SCM layer → `references/scm-self-hosted-protection.md`.
- Terraform/GitOps runs that hold the cloud role → `references/gitops-iac.md`.
