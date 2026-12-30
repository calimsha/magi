# CICD Pipeline Abuse — GitLab CI & Azure DevOps

Scope/ROE and severity caveats, and the two-moves / runner-risk framing: see `cicd-methodology`.

Companion references (same topic, split for size): `skill_ref('cicd-methodology', 'jenkins')`.

## GitLab CI

**Runners and executors.** A GitLab Runner registers against a project or instance and executes jobs defined in `.gitlab-ci.yml`. Registration *tokens* are **removed from GitLab 18.0** — runners authenticate with the runner-auth workflow (`gitlab-runner register --token $RUNNER_AUTH_TOKEN`, token created in the UI/API under Settings → CI/CD → Runners); the legacy `--registration-token` flow only exists on pre-18.0 instances — try both shapes during enumeration but expect the new one. The **executor** type determines the blast radius of a compromised job: **Shell** executors run jobs with the Runner process's own OS-user permissions and, on a shared runner, can read other projects' checked-out code on the same host; **Docker** executors are reasonably safe *if* run non-privileged; **SSH** executors are vulnerable to MITM because they're commonly missing `StrictHostKeyChecking`. Treat any CI/CD variable found during enumeration as plaintext-adjacent.

```yaml
test:
  stage: test
  script:
    - whoami
  tags: [runner-tag]
```

**Persistence and enumeration tooling.** [SCMKit](https://github.com/xforcered/SCMKit) drives most of the practical GitLab abuse surface from either username/password or API key: listing runners, creating/listing/removing personal access tokens (`createpat`/`listpat`/`removepat`) and SSH keys (`createsshkey`/`listsshkey`), checking a token's assigned privileges, and promoting a target user to admin (`addadmin`) — each a standing persistence primitive once initial access is established. [glato](https://github.com/praetorian-inc/glato) (GitLab Attack Toolkit) covers broader GitLab-specific enumeration.

**Job token and cross-project trust (`CI_JOB_TOKEN`).** Every job receives a short-lived token with the permissions of the user who triggered the pipeline, sent as `JOB-TOKEN: $CI_JOB_TOKEN`. Access to *another* project depends on that project's **job token allowlist**:
on current versions a project's allowlist contains only itself by default; the setting is "CI/CD job token allowlist" ("Limit access to this project" on earlier 17.x). Review each reachable project for: the allowlist **disabled** (the "All groups and projects" choice, which older projects and instances may still carry) — then a pipeline in any project
can read it with the triggering user's rights; group entries (a group on the allowlist covers every current and future project in it); **Allow Git push requests to the repository** (GA in 18.4; the docs warn against it on pull-mirror projects) and the cross-project push option. The job token authentication log (17.6+, Settings → CI/CD → Job token permissions) shows which projects already use a project's tokens.

**The allowlist is not the whole gate.**
**Assumption:** a project off the allowlist gets nothing. On a public or internal target, a job token from any project reaches releases, deployments, environments and the repository unless that feature's visibility is "Only Project Members"; the package registry and artifacts can be open on their own settings.
**Signal:** internal projects holding deployment or release detail with default feature visibility.
**Test:** from a job of an owned project the target does not list, read-only:

```bash
for p in releases deployments environments repository/branches; do
  curl -s -o /dev/null -w "$p %{http_code}\n" --header "JOB-TOKEN: $CI_JOB_TOKEN" "$CI_API_V4_URL/projects/<id>/$p"
done
```

**Proof:** a 200 from a project that does not list yours, with content its owner believed the allowlist closed: any compromised job on the instance reads it. The token never exceeds its user, so state it as that reach, not as a bypass of the user's rights. 401/403/404 is the control working.
**Not it:** a public project's open content; access the triggering user has as a member (use an account that is none, and not an external user, whom an internal project refuses anyway).
**Siblings:** repository archive download, badges, and CI/CD Catalog publish (a write: do not send it).

**Pipeline-definition trust: `include:`.** `include:remote` fetches YAML from a URL when the pipeline is created, with no signature or pinning: whoever controls that URL edits the pipeline of every project that includes it. `include:project` follows a ref, and a branch ref lets anyone who can push there change downstream pipelines; `include:component` and `include:template` pin by version
(`@1.2.3` vs `@~latest`). Review `include:`/`remote:`/`project:`/`ref:` in `.gitlab-ci.yml` and read the merged result with CI Lint (`GET /projects/<id>/ci/lint?include_merged_yaml=true` on a permitted token). A remote include hosted on infrastructure outside the organisation is a supply-chain finding of its own.

**Variables, protected refs and merge-request pipelines.** Protected CI/CD variables reach only pipelines on protected branches and tags; list each project's variables (`GET /projects/<id>/variables`: `protected`, `masked`, `environment_scope`) — a secret that is not protected is reachable by anyone who can push any branch and edit `.gitlab-ci.yml`. Masking hides a literal value in the job log, not from the job (transform and print, as with
`references/github-actions.md` masking notes). Merge-request pipelines from forks run in the fork's project by default; the project setting that runs them in the parent (with the parent's variables) turns a fork contributor into a code-execution-with-secrets actor. Runner tags and "protected runners only" decide which jobs may land on a sensitive runner (`references/circleci-teamcity-travisci.md`/`references/concourse-buildkite-drone-airflow.md` runner notes).

## Azure DevOps

`azure-pipelines.yml` sits in the
repo root; a `pr:` block in the trigger configuration confirms the
pipeline builds pull requests (and is therefore reachable from
attacker-influenceable branches). **Service-connection secret
extraction** is the highest-value target — Azure DevOps service
connections commonly hold AzureRM, GitHub, AWS, SonarQube, and raw SSH
credentials, and [nord-stream.py](https://github.com/synacktiv/nord-stream)
automates extracting them by driving a crafted pipeline build:

```bash
nord-stream devops ... --build-yaml test.yml --build-type ssh
```

**Secretless is not harmless.** A workload-identity (federated) service connection stores no secret to extract, but any pipeline allowed to use it exchanges a token for its Azure role.
**Assumption:** only the deployment pipeline can use it.
**Signal:** "Grant access permission to all pipelines", connections shared across projects, and a connection with a broad role.
**Test:** with read rights, list `GET https://dev.azure.com/{org}/{project}/_apis/serviceendpoint/endpoints?api-version=7.1` (`authorization.scheme`), read each connection's pipeline permissions, and on the Entra side `az ad app federated-credential list --id <appId>` and `az role assignment list --assignee <appId> --all`.
**Proof:** a connection with a privileged role that a contributor's new or edited pipeline may use with no approval.
**Not it:** access limited to named pipelines behind approvals.
**Siblings:** release-pipeline connections; personal access tokens in variables or repositories (global ones stop working on 2027-01-27; read the organisation's PAT lifespan and scope policies). Federated credentials still naming the `https://vstoken.dev.azure.com` issuer must move before 2027-07-01.

Treat any pipeline parameter/variable interpolated into a shell step without quoting as a potential command-injection point (pattern in more depth in the TeamCity section of `references/circleci-teamcity-travisci.md`).

## Next steps

- GitHub Actions → `references/github-actions.md`
- CircleCI, TeamCity, TravisCI → `references/circleci-teamcity-travisci.md`; Concourse, Buildkite, Drone, Airflow → `references/concourse-buildkite-drone-airflow.md`
- Source-control/dependency layer upstream of pipeline triggers → `references/scm-self-hosted-protection.md`, `references/scm-dependency-registries.md`
- Pipeline output as direct infra/cluster change → `references/gitops-iac.md`
- Generic runner container escapes: the cgroup-version fingerprint → `containers-methodology` `skill_ref('containers-methodology', 'docker-fingerprint')`; runtime sockets → `skill_ref('containers-methodology', 'docker-sockets-registry')`; privileged paths (the `release_agent` route is cgroup v1 only) → `skill_ref('containers-methodology', 'docker-privileged-escape')`; runner runtime/kernel n-days → `skill_ref('containers-methodology', 'runtime-escape-advisories')`
- Metadata-server credential theft for runner cloud-pivoting → `skill_ref('cloud-aws-methodology', 'compute-ec2-access')` / `skill_ref('cloud-azure-methodology', 'compute-vms')` / `skill_ref('cloud-gcp-methodology', 'compute-engine')` (whichever provider the runner lives in)
