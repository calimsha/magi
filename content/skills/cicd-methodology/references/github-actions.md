
# CICD Pipeline Abuse — GitHub Actions

Operator-provisioned tools used here: check `command -v gato`, `command -v poutine`, `command -v zizmor`, `command -v octoscan`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE and severity caveats, and the two-moves / runner-risk framing: see `cicd-methodology`.

## GitHub Actions

Recon tooling: [gato](https://github.com/praetorian-inc/gato)/[Gato-X](https://github.com/AdnaneKhan/Gato-X) enumerate a token's scopes and flag whether reachable repos use self-hosted runners (including **ephemeral** — short-lived, clean-per-job — vs **non-ephemeral** — long-lived, a much better persistence target); `raven` and `PurplePanda` map broader Actions/identity attack paths; `zizmor`, [octoscan](https://github.com/synacktiv/octoscan), and [poutine](https://github.com/boostsecurityio/poutine) are static scanners for workflow misconfigurations (poutine covers both GitHub Actions and GitLab CI). Visual reference map: [jstawinski/GitHub-Actions-Attack-Diagram](https://github.com/jstawinski/GitHub-Actions-Attack-Diagram).

**`GITHUB_TOKEN` mechanics.** Every job gets an auto-generated, job-scoped token (`ghs_...`) via `secrets.GITHUB_TOKEN`/`github.token`, expiring when the job completes — functionally the same capability class as a GitHub App installation token. A write-scoped one is enough to merge (`PUT /repos/.../pulls/<n>/merge`), self-approve (`POST /repos/.../pulls/<n>/reviews` with `{"event":"APPROVE"}`), or open PRs directly from inside a run.

**Trigger event determines the actual trust boundary — audit it first.**
- **`pull_request`** (fork-safe by default): first-time contributors
  need maintainer approval to run at all, and secrets aren't passed to
  fork-triggered runs except the read-only `GITHUB_TOKEN` — but the
  attacker still controls the *code* that runs, enough to poison
  build artifacts even without secrets access.
- **`pull_request_target`**: runs with **write permission and full
  secrets access**, no approval gate, specifically executing in the
  *base* repo's context to avoid running untrusted code directly —
  but that protection collapses the moment attacker-controlled event
  fields (`github.event.pull_request.title`/`.body`/`.head.ref`) get
  interpolated into a `run:`/`env:`/`with:` block, or the workflow
  adds an explicit checkout of the PR's own head SHA. `actions/checkout`
  v7, and since July 2026 the floating tag of each older supported
  major, refuses a fork's head here and in a `workflow_run` a pull
  request started, unless `allow-unsafe-pr-checkout: true`; an older
  pinned SHA, `git fetch`, `gh pr checkout` and a downloaded artifact
  are not covered.
  Since 2026-12-02 public repositories on github.com do not run it
  unless an Actions event policy (Settings → Actions → workflow
  execution protections) allows it; private and internal repositories
  and GHES are unaffected. A workflow naming it is a lead: check the
  policy and a recent run, since a blocked workflow is no finding.
- **`workflow_run`**: runs after a named workflow completes, and
  **can access secrets/write tokens even if the triggering workflow
  couldn't** — dangerous specifically when it downloads code via
  `github.event.workflow_run.head_sha` or consumes an artifact
  produced by the (untrusted) triggering workflow without validating
  it first.
- **`issue_comment`**: runs with full repo-level credentials
  regardless of who commented. If a workflow checks for a trigger
  phrase and then checks out `refs/pull/<id>/head`, **any PR author
  who can post the trigger phrase gets arbitrary write-token-holding
  runner execution** (`!canary` comment → fork head checked out with a
  write-capable token → long-lived PATs exfiltrated).

**Context/script injection.** `${{ ... }}` expressions render **before** the shell script is generated, so interpolating untrusted input directly into `run:` means the attacker is editing the shell program's source text — shell-quoting discipline does not help:
```yaml
# vulnerable: issue title "$(id)" -> command substitution executes on the runner
- run: echo "New issue ${{ github.event.issue.title }} created"
# safe: pass through env, reference as a real shell variable
- env: {TITLE: "${{ github.event.issue.title }}"}
  run: echo "New issue $TITLE created"
```
A subtler variant chains a provenance-confusion bug with this same injection: `peter-evans/find-comment` searching by `body-includes` without also constraining `comment-author` lets any commenter spoof a marker a workflow expects only from a bot; if that comment's body then gets pasted into `run:`, the two bugs compound into attacker-controlled shell content from a spoofed "trusted" source.

**Cache and artifact poisoning.** `actions/cache` entries are shared
across workflow runs by key (and, via `restore-keys` prefix matching,
often more broadly than the exact key suggests), so what one job
saves, a privileged release job later restores and executes without
validation. `permissions:` does not govern this. On github.com only
`push`, `workflow_dispatch`, `repository_dispatch`, `schedule` and a few
like them may write the default branch's cache; `pull_request_target`,
`issue_comment` and `workflow_run` read it only,
unless the job, its workflow or a reusable workflow it calls declares
`cache-mode: write` (or `write-only`). A `pull_request` run writes to
its own merge ref, which a release job never restores. Search for that
line, and for trusted-event jobs that run untrusted code before saving
a cache; a failed save shows only as a warning in the log.
The restored archive itself is extracted verbatim with no integrity
check against the requesting workflow, so any file path under the
restore directory — a build script, a `package.json` — is fair game.
Artifact poisoning is the same trust gap one hop later: a third-party
action like `dawidd6/action-download-artifact` that doesn't pin a
`path` extracts into the current directory, silently overwriting a
file (e.g. a `script.py`) a later step executes.

**Mutable Action tags and imposter commits.** A workflow referencing `uses: owner/action@v1` trusts whoever can move the `v1` tag — auto-granted write access, a phished maintainer, or a compromised upstream account all lead to the same outcome: every downstream consumer is silently compromised on their next run, often with the payload placed to execute *before* the action's normal logic so the build still appears to succeed. Pin third-party actions to a full commit SHA, not a tag — but a SHA pin alone isn't airtight (`references/scm-self-hosted-protection.md`): a reachable fork commit can serve as a convincing imposter. A workflow lockfile (`.github/workflows/actions.lock`, with its "Require lockfile" policy) also pins transitive actions, for onboarded workflows; it freezes what was chosen and judges none of it.

**Dependabot actor spoofing.** Workflows trusting `github.actor == 'dependabot[bot]'` for auto-merge or reduced scrutiny are exploitable because `github.actor` reflects whoever triggered the *most recent* event — fork the repo, intentionally introduce an outdated dependency so Dependabot opens a fixing PR on the fork, then use `@dependabot recreate`/`@dependabot merge` commands to make `dependabot[bot]` the apparent actor on a PR the attacker actually controls, up to and including a malicious **branch name** flowing into a downstream shell-injection sink gated on that same actor check.

**OIDC/trusted-publishing compromise.** Poison a cache key from a lower-trust job that may still write it, wait for the privileged release job (holding `id-token: write`) to restore and execute it, then from that execution context steal the OIDC request material (`ACTIONS_ID_TOKEN_REQUEST_URL`/`_TOKEN`) and exchange it directly with the registry's trusted-publishing endpoint for **real, valid publish credentials** — the resulting malicious package gets legitimate build provenance/Sigstore attestation, because provenance only proves *which workflow* built it, not that the workflow's inputs were clean. Review any workflow combining `id-token: write` with a publish step for whether it restores caches/artifacts from a lower-trust workflow *before* publishing. Which configurations may publish at all: `skill_ref('cicd-methodology', 'scm-package-install-publish')`.

**OIDC into a cloud account (the consumer side).** The same token also federates into AWS, GCP and Azure; what it reaches is decided by the *cloud* trust policy's `sub`/`aud`/`job_workflow_ref` conditions, GCP attribute conditions and Azure federated-credential subjects, not by the workflow alone. The trust-policy audit (role enumeration, the decision table for wildcard and missing conditions,
immutable subjects, the environment protection gate) is `references/cloud-oidc-trust.md`; a workflow that can mint a token the cloud accepts from a lower-trust trigger (`pull_request_target`, an editable branch, an `issue_comment` checkout) is one finding with that policy.

**Post-exploitation, once code executes in a run.** Beyond
`printenv` and `secrets`-context enumeration, GitHub's log-masking
only redacts known literal secret *values* — double-base64-encoding
`${{ toJson(secrets) }}` evades it entirely and decodes cleanly
offline. Secrets referenced directly in an expression get written to
an on-disk generated shell script under
`/home/runner/work/_temp/*`, readable directly. Most thoroughly:
dumping the **Runner Worker process's own memory**
(`gcore -o /tmp/runner "$PID"`, then `strings ... | grep -E
'gh[pousr]_|AKIA|BEGIN .*PRIVATE KEY'`) recovers every secret that's
touched the job at any point, bypassing log masking entirely since it
never goes through the log pipeline. On a **self-hosted runner**
specifically, also check for an exposed Docker API (port 2375),
mounted Kubernetes service-account tokens/kubeconfig, and cloud
metadata reachability — self-hosted runners are frequently deployed
inside the same network or cluster as production infrastructure,
unlike GitHub-hosted ones.

**Rogue self-hosted runner registration.** [synacktiv/gh-hijack-runner](https://github.com/synacktiv/gh-hijack-runner) registers an attacker-controlled machine as a fresh self-hosted runner against a victim repo/org, then waits for real jobs (carrying real secrets) to land on it; check wherever runner-registration tokens might be reachable.

**Agents in workflows.** An agent step that reads what a stranger wrote is a trigger of its own:
`skill_ref('cicd-methodology', 'agents-in-ci')`.

**Covering tracks.** GitHub doesn't let you delete a PR directly, but a **suspended or content-flagged account** has all its PRs automatically removed — deliberately getting a throwaway account flagged (e.g. by posting reportable content elsewhere) retroactively hides exploit PRs from the UI, detectable only via SIEM/audit-log review, never from the GitHub interface.

## Next steps

- Jenkins → `references/jenkins.md`; GitLab CI, Azure DevOps → `references/gitlab-azdo.md`
- CircleCI, TeamCity, TravisCI → `references/circleci-teamcity-travisci.md`; Concourse, Buildkite, Drone, Airflow → `references/concourse-buildkite-drone-airflow.md`
- Source-control/dependency layer upstream of pipeline triggers → `references/scm-self-hosted-protection.md`, `references/scm-dependency-registries.md`
- Pipeline output as direct infra/cluster change → `references/gitops-iac.md`
- Generic runner container escapes: the cgroup-version fingerprint → `containers-methodology` `skill_ref('containers-methodology', 'docker-fingerprint')`; runtime sockets → `skill_ref('containers-methodology', 'docker-sockets-registry')`; privileged paths (the `release_agent` route is cgroup v1 only) → `skill_ref('containers-methodology', 'docker-privileged-escape')`; runner runtime/kernel n-days → `skill_ref('containers-methodology', 'runtime-escape-advisories')`
- Metadata-server credential theft for runner cloud-pivoting → `skill_ref('cloud-aws-methodology', 'compute-ec2-access')` / `skill_ref('cloud-azure-methodology', 'compute-vms')` / `skill_ref('cloud-gcp-methodology', 'compute-engine')` (whichever provider the runner lives in)
