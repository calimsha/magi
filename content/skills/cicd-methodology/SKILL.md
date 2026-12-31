---
name: cicd-methodology
description: "CI/CD and source control: GitHub Actions, GitLab, Jenkins, TeamCity, Argo CD, Terraform, package install and publish paths, cloud OIDC trust, agents in CI. Covers the pipeline-trust-boundary principle (a pipeline runs attacker-influenceable input with a trusted identity's credentials attached), VCS/source-control recon (history leak-hunting, account-access paths, unprotected webhooks), the Poisoned Pipeline Execution (PPE) taxonomy (Direct/Indirect/Public-3PE, incl. PR-metadata command injection), dependency/package-registry supply-chain risk (install-time hooks, bin-field paths, wormable publish-token propagation), the CI/CD-to-cloud relationship (a compromised pipeline is often the fastest path to a cloud credential), the OWASP CICD-SEC crosswalk, a recon-to-exploitation order, and routing to per-surface deep refe…"
cwe: [CWE-94, CWE-427, CWE-522, CWE-798, CWE-829, CWE-863, CWE-1427]
---

# CICD Methodology — Routing Spine & Engagement Guidance

**Single entry point** for the CI/CD corpus: the trust-boundary principle, VCS recon, PPE taxonomy and CI/CD-to-cloud relationship, routing to the per-surface references.

## Reference Index

| Reference | Covers |
|---|---|
| `references/read-only-listing.md` | Read-only: what a platform (Jenkins, Gitea and Gogs, Artifactory, Nexus) lists with no login, then to an account |
| `references/github-actions.md` | GitHub Actions — GITHUB_TOKEN mechanics, trigger-event trust model, `${{ }}` script injection, cache/artifact poisoning, mutable-tag + imposter-commit supply-chain, OIDC credential theft, which secrets a writer's or a bot's branch reads before review, a new self-hosted runner or label (incl. runner cloud-pivoting and PR-value command injection) |
| `references/agents-in-ci.md` | An AI agent as a step of a workflow (GitHub Actions, n8n): open it when a workflow calls a coding agent or an agent node on issues, comments, pull requests, forms or mail |
| `references/cloud-oidc-trust.md` | The cloud side of CI-to-cloud OIDC: AWS role trust, GCP workload identity pools/attribute conditions, Azure federated credentials; decision table for missing/wildcard `sub`/`aud`/`job_workflow_ref`; immutable subjects; GitHub environment protection and secret scoping |
| `references/jenkins.md` | Jenkins: anonymous read or a setup page; three RCE paths, CVE-2024-23897/CVE-2024-43044 file-read advisories, Shared Library poisoning, inbound-agent port, offline credential decryption |
| `references/gitlab-azdo.md` | GitLab CI (executor risk, `CI_JOB_TOKEN` allowlist, `include:` trust, protected variables, internal projects with default visibility), Azure DevOps service-connection secret extraction, connections open to all pipelines |
| `references/circleci-teamcity-travisci.md` | CircleCI, TeamCity (unauth-takeover CVEs, PR-value command injection), TravisCI |
| `references/concourse-buildkite-drone-airflow.md` | Concourse node escape, Buildkite/Drone runner exposure, Apache Airflow variable/DAG abuse |
| `references/scm-self-hosted-protection.md` | Self-hosted SCM (Gitblit/Gitea/Gogs), GitHub account/org compromise, an org App with broad rights, branch/tag/environment protection bypass |
| `references/scm-dependency-registries.md` | Dependency payload patterns, dependency confusion/typosquats, secrets in history, internal artifact repositories |
| `references/scm-package-install-publish.md` | Open when a package itself is in question: code it runs at install, in a Python build backend or at interpreter start, a version CI did not build, provenance, trusted-publisher settings, a suspected worm (before any token is revoked) |
| `references/scm-secret-scanning-build-context.md` | Secret-scanning counter-testing, OpenSSF Scorecard recon, Docker build-context path traversal |
| `references/supply-chain-owasp-crosswalk.md` | Registry supply-chain risk list and the OWASP CICD-SEC-to-reference crosswalk |
| `references/gitops-iac.md` | Deployment engines with direct infra/cluster blast radius — Terraform (incl. TF Cloud speculative-plan credential theft), Ansible Tower/AWX, Atlantis, ArgoCD (a tracked path contributors can push to) |
| `references/thin-platforms.md` | First read-only checks and continuation owners for Okta, Auth0, Cloudflare, Chef Automate, Serverless Framework, Supabase, Vercel |

## The Shared Pipeline-Trust-Boundary Principle

**A CI/CD pipeline exists to
run code — often attacker-influenceable code (a PR, a branch, a config file) —
with a trusted identity's credentials already attached to the execution
environment.** The question of any in-scope pipeline isn't "does this tool have
CVEs" but "what can reach its execution context without already being trusted, and
what credentials does that context hold once reached."

## VCS/Source-Control Reconnaissance

Establish what the source-control layer exposes before touching any CI platform. Leaks (full history across every branch), the three account-access paths (register / SSO / credentials), unprotected webhooks and what code-write access reaches (build output, developers, the PPE pipeline): checklist in `skill_ref('cicd-methodology', 'scm-self-hosted-protection')`. What a platform lists with no login: `skill_ref('cicd-methodology', 'read-only-listing')`.

## The two moves + the runner asymmetry

Every platform-specific technique in the references is a variant of one of two moves:
**(a)** get attacker-controlled code to run inside the trusted context (malicious
PR, modified pipeline config, poisoned dependency), or **(b)** read/exfiltrate the
credentials already in that context (build logs, environment dumps, artifact
contents, direct API/database read).

**Self-hosted runners/agents carry more risk than vendor-hosted ones**: a vendor-hosted runner is a disposable, unprivileged VM, while a self-hosted runner typically lives inside the organization's own network or cloud account — reachable internal services, a cloud metadata endpoint, or the Kubernetes cluster it runs in. Confirm which kind of runner is in play before assuming a pivot is (or isn't) available.

## The Poisoned Pipeline Execution (PPE) Taxonomy

Use it when writing up a finding, so the execution path is clear:

- **Direct PPE (D-PPE)** — attacker modifies the CI config file itself
  (`Jenkinsfile`, `.gitlab-ci.yml`, `.github/workflows/*.yml`).
- **Indirect PPE (I-PPE)** — attacker modifies a file the CI config *relies on*
  without touching the config (Makefile, Terraform file, build script);
  `references/scm-dependency-registries.md`'s dependency payloads are the concrete "how."
- **Public PPE / 3PE** — pipeline triggerable by an attacker who never had write
  access (fork PR, issue comment). Dangerous sub-case: **3PE command injection**,
  where CI pulls attacker-controlled metadata (PR title, branch name) into an env
  var interpolated unsafely into a shell command (GitHub Actions script injection,
  TeamCity PR-value interpolation — `references/github-actions.md` and
  `references/circleci-teamcity-travisci.md` respectively).

**What a successful PPE buys** depends on where execution lands: **on-prem**
runners reach the internal network directly; **cloud-hosted** runners pivot toward
cloud resources and IAM credentials; vendor **platform-hosted** runners
(GitHub/CircleCI-hosted) are usually isolated — unless the attacker can choose
which runner a job lands on, so spray execution across every available target.

## Dependency and Registry Supply-Chain Risk

Package-registry compromise is wormable: install-time hooks, `bin`-field PATH hijack, build-env credential harvesting, workflow-file injection with a stolen token and publish-token propagation. The full risk list, assessment checks and the dependency-confusion summary are in `skill_ref('cicd-methodology', 'supply-chain-owasp-crosswalk')`; detection and the bounded proof protocol (**no publishing to a public registry without operator approval**) are in `skill_ref('cicd-methodology', 'scm-dependency-registries')`. An install script, a `.pth` file or `extconf.rb` in a dependency, a release with no tag or attestation, a trusted-publisher review or signs of a self-spreading worm: `skill_ref('cicd-methodology', 'scm-package-install-publish')`.

## The CI/CD-to-Cloud Engagement Relationship

**A compromised pipeline is often the fastest path to a cloud credential.** The per-platform references
carry runner cloud-pivoting mechanics (IMDS from a
self-hosted GitLab/TeamCity/CircleCI runner, a Terraform Cloud run's injected
provider credentials, an Atlantis host's multi-cloud credentials), and
`references/gitops-iac.md` covers tools whose purpose is applying changes to cloud
infra directly. Check an identified CI/CD foothold before spending time on a
separate cloud entry point; recovered credentials → `cloud-aws-*`/`cloud-azure-*`/`cloud-gcp-*`.

The reverse direction: a CI identity is only as contained as the cloud trust policy that accepts its OIDC token. A wildcard or missing `sub`/`aud` condition, a GCP provider with no attribute condition, or an unprotected deployment environment turns any lower-trust workflow into a cloud principal — audit it in `references/cloud-oidc-trust.md`.

## OWASP CI/CD Top 10 Mapping

The CICD-SEC-to-reference crosswalk (for coverage-auditing) is in `skill_ref('cicd-methodology', 'supply-chain-owasp-crosswalk')`; SEC-10 (logging/visibility) is defensive and out of scope.

## Suggested Testing Order

1. **VCS/source-control recon** (above) — access paths, webhook exposure, what write access reaches.
2. **Identify the CI/CD platform(s)**, open the matching per-platform reference (`github-actions`, `jenkins`, `gitlab-azdo`, `circleci-teamcity-travisci`, `concourse-buildkite-drone-airflow`), classify findings by PPE type.
3. **If Terraform, Ansible Tower/AWX, Atlantis, or ArgoCD are present** → `references/gitops-iac.md`'s higher-blast-radius category (reaches live infra/cluster directly).
4. **Check `references/scm-self-hosted-protection.md` and `references/scm-dependency-registries.md`** for self-hosted-SCM issues and dependency/package risk; `references/scm-package-install-publish.md` for a package's own code and publish path.
5. **Follow any recovered cloud credential into the matching `cloud-*` family**, not as a separate later phase.
6. **Audit the cloud side of every OIDC/workload-identity federation the pipeline uses** (`references/cloud-oidc-trust.md`) — which workflows the role, pool or federated credential actually accepts.
7. **When a thin-coverage platform surfaces** (Okta, Auth0, Cloudflare, Chef Automate, Serverless, Supabase, Vercel; no deep reference), run its first read-only checks and route onward via `references/thin-platforms.md`; past those, use vendor docs plus an advisory check for the deployed version and hand the missing prerequisite back. Recovered cloud credentials route to the matching `cloud-*` family.

| What is seen | The lead's question | Open |
|---|---|---|
| A script console or an open sign-up answers with no login (`script-console`, `sign-up`) | who does it let in, and as whom does what they run execute | `references/jenkins.md`, `references/scm-self-hosted-protection.md` |
| A pipeline a reader can change or trigger | what runs with whose secrets when it does | the platform's reference (`references/jenkins.md`, `references/github-actions.md`, `references/gitlab-azdo.md`) |
| Definitions, variables and logs an account can read | which secrets and which injectable triggers do they hold | `references/scm-dependency-registries.md`, the platform's reference |
| A deployment tool that reaches live infrastructure | what does one changed line deploy | `references/gitops-iac.md` |
| A federation a pipeline uses | which workflows does the cloud side accept | `references/cloud-oidc-trust.md` |
