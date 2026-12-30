# CICD Supply-Chain Risk and OWASP CI/CD Top 10 Crosswalk

Route back via `skill_load('cicd-methodology')`.

## Dependency and Registry Supply-Chain Risk

Package-registry compromise is wormable:

- **Execution on the installing machine**: lifecycle scripts where the installer
  runs them (npm v12 and later: only for packages `allowScripts` names), Ruby
  `extconf.rb` at install, Python `.pth` lines at every interpreter start
  (`references/scm-package-install-publish.md`).
- **Blocking scripts isn't complete** — a malicious package can register a common
  CLI command name under its `bin` field, symlinked onto `PATH`, executing when
  that command is later invoked.
- **Credential harvesting from the build env**: env vars, `~/.npmrc`/`.pypirc`/
  `~/.git-credentials`/`~/.netrc`, cached cloud-CLI creds, CI-runner secrets/artifacts.
- **Workflow-file injection with a stolen token**: a repo+workflow-scoped token can
  create a throwaway branch, commit a malicious workflow, trigger it, collect
  results, then delete the branch/run to minimize trace.
- **Wormable registry propagation**: a stolen token or CI identity that may publish
  lets a loader enumerate every package it can write to, bump a patch version and
  republish — one CI job becomes a payload for every downstream consumer. npm plans
  to end direct publishing with 2FA-bypass tokens on
  2027-02-28
  and offers staged publishing (a maintainer approves each release): check which
  path each package really uses.

Assessment checks (any ecosystem): review release automation for unexpected
hook/`bin`-field additions or version bumps with no source diff; check whether
registry credentials are plaintext vs short-lived OIDC/trusted-publishing; verify
whether any CI token can write workflow files or create branches/tags; inspect the
**published tarball**, not just the git repo — a loader sometimes exists only there.

**Dependency confusion and namespace squatting** (the public-registry half of CICD-SEC-3): an internal package name that nobody has claimed on the public registry, resolved by a build whose configuration falls back to or prefers that registry (pip's `--extra-index-url` pool, an unscoped npm name, a group repository with a public upstream), hands install-time execution to
whoever publishes the name. Detection and the bounded proof protocol (resolver configuration plus an owned-lab reproduction; **no publishing to a public registry without operator approval**) are in `references/scm-dependency-registries.md`.

## OWASP CI/CD Top 10 Mapping

Crosswalk
for coverage-auditing:

| CICD-SEC | Risk | Where it's covered |
|---|---|---|
| SEC-1 | Insufficient Flow Control | `references/scm-self-hosted-protection.md` — branch/tag/environment protection bypass |
| SEC-2 | Inadequate IAM | `references/scm-self-hosted-protection.md` — GitHub account/org compromise; `references/cloud-oidc-trust.md` (cloud-side federation trust); per-platform identity in the per-platform references (`github-actions`, `jenkins`, `gitlab-azdo`, `circleci-teamcity-travisci`, `concourse-buildkite-drone-airflow`) |
| SEC-3 | Dependency Chain Abuse | this reference (Dependency and Registry Supply-Chain Risk) + `references/scm-dependency-registries.md` (incl. dependency confusion and typosquats) + `references/scm-package-install-publish.md` |
| SEC-4 | Poisoned Pipeline Execution | `cicd-methodology` (PPE Taxonomy) + the per-platform references (`github-actions`, `jenkins`, `gitlab-azdo`, `circleci-teamcity-travisci`, `concourse-buildkite-drone-airflow`) (all platforms) |
| SEC-5 | Insufficient PBAC | the per-platform references (`github-actions`, `jenkins`, `gitlab-azdo`, `circleci-teamcity-travisci`, `concourse-buildkite-drone-airflow`) (runner/credential scoping) + `references/cloud-oidc-trust.md` (environment gate, secret scoping, role per purpose) + protection bypass |
| SEC-6 | Insufficient Credential Hygiene | `references/scm-dependency-registries.md` (secrets in history) + per-platform secret extraction |
| SEC-7 | Insecure System Configuration | the per-platform references (`github-actions`, `jenkins`, `gitlab-azdo`, `circleci-teamcity-travisci`, `concourse-buildkite-drone-airflow`) — per-platform misconfigurations |
| SEC-8 | Ungoverned 3rd-Party Services | Dependency/Registry (this reference) + `references/gitops-iac.md` (providers/modules) |
| SEC-9 | Improper Artifact Integrity | `references/scm-package-install-publish.md` (publish path, provenance) + `references/scm-dependency-registries.md` (dependency, internal artifact repositories) + `references/scm-secret-scanning-build-context.md` (Docker build-context) |
| SEC-10 | Insufficient Logging/Visibility | not covered — defensive/detection category, out of scope for this offensive family |

## Tools and Labs

- [Chain-bench](https://github.com/aquasecurity/chain-bench) — supply-chain auditor on the CIS Software Supply Chain Security Guide.
- [cicd-goat](https://github.com/cider-security-research/cicd-goat) — vulnerable Gitea + Jenkins lab.
