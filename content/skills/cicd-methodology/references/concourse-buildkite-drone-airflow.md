# CICD Pipeline Abuse — Concourse, Buildkite, Drone & Apache Airflow

Scope/ROE and severity caveats, and the two-moves / runner-risk framing: see `cicd-methodology`.

Companion references (same topic, split for size): `skill_ref('cicd-methodology', 'circleci-teamcity-travisci')`.

## Concourse

**Architecture.** The **ATC** is the web UI, API, and build scheduler,
backed by PostgreSQL. The **TSA** (port 2222, a custom SSH server)
handles worker registration. **Workers** run **Garden** (container
management API, port 7777) and **Baggageclaim** (volume management
API, port 7788).

**Roles and credentials.** Five roles: Concourse Admin (main-team
owners only, RBAC-immune), owner, member, pipeline-operator, viewer —
scoped per-Team, and a user can belong to multiple Teams with
different roles in each. Credential-manager values are referenced in
pipeline YAML as `((source:secret-path.secret-field))`; **any write
access to a Concourse pipeline is enough to exfiltrate whatever
secrets that pipeline can reference**, since Concourse itself needs
read access to resolve them.

**Enumeration** (via the `fly` CLI, operator-provisioned: `command -v fly`; credentials typically cached in
`~/.flyrc`): `fly targets`/`status`/`userinfo` for session state,
`fly teams`/`get-team`/`active-users` for org structure, `fly
pipelines -a` and `fly get-pipeline -p <name>` for pipeline configs
(frequently containing sensitive values directly), and a scripted loop
over every pipeline's `get-pipeline` output to harvest every
referenced secret *name* cluster-wide before attempting to steal any
of them. Default credentials (`admin:admin`, `test:test`) are worth a
quick check.

**Exploitation.** With **member role or higher**: `fly intercept
--job <pipeline>/<job>` drops into a session inside a running/recently-
run job container — steal secrets, attempt a node escape, or probe
cloud metadata from there. Creating or modifying a pipeline (or, more
quietly, running a one-off custom task via `fly execute --privileged`)
with `privileged: true` gets the same outcomes with less exposure:

```yaml
jobs:
  - name: simple
    plan:
      - task: simple-task
        privileged: true
        config:
          platform: linux
          image_resource: {type: registry-image, source: {repository: busybox}}
          run: {path: sh, args: ["-cx", "echo \"$SUPER_SECRET\""]}
          params: {SUPER_SECRET: ((super.secret))}
```

**Node escape from a privileged task or worker container** uses the Linux cgroup v1 `release_agent` technique documented in `containers-methodology` (`skill_ref('containers-methodology', 'docker-privileged-escape')`) **only if the worker host runs a cgroup v1 (or hybrid) hierarchy** — fingerprint it first (`stat -fc %T /sys/fs/cgroup`: `cgroup2fs` means no `release_agent`, and the container's privileged paths in that reference apply instead) and check the worker's runtime/kernel version against `skill_ref('containers-methodology', 'runtime-escape-advisories')`; the only Concourse-specific wrinkle is discovering the correct host-side path for the release-agent script, which follows a predictable `hostpath-provisioner/.../concourse-work-dir-<prefix>-worker-<n>/overlays/<uid>/rootfs` pattern derivable from `mount` output. **The Web container** doesn't expose the same escape primitives (no `/dev` mount, tightly limited capabilities), but stores **local-user credentials in clear text** (`/concourse-auth/local-users`, `CONCOURSE_ADD_LOCAL_USER`) and the **PostgreSQL connection details** in its own environment — direct database access from there reaches the `password`, `access_tokens`, `auth_code`, `client`, `refresh_token`, and **`teams`** tables: team role membership can be rewritten directly in the database, bypassing any UI/API permission check.

## Buildkite

`.buildkite/*.yml` defines steps,
and a `command:` field runs arbitrary OS commands in whatever
environment the step executes in:

```yaml
steps:
  - label: "Example Test"
    command: echo "Hello!"
```

Buildkite builds are frequently **self-hosted** — a compromised build step carries the same excessive-privilege risk toward the underlying Kubernetes cluster or cloud environment as any other self-hosted-runner platform. Confirm hosting model first.

**The pipeline YAML is not the only code path.**
**Assumption:** reviewing the steps covers what runs.
**Where:** hooks in the repository (`.buildkite/hooks/`: `post-checkout`, `pre-command`, `command`, `post-command`, `pre-artifact`, `post-artifact`, `pre-exit`) run on every job of any pipeline that builds it, and `plugins:` fetch third-party code by tag or branch.
**Test:** with repository read, `git ls-files .buildkite/hooks` and read them; list each `plugins:` revision that is not a commit SHA; where visible, read the agent's `hooks-path` hooks.
**Proof:** a contributor's branch or pull request can change a hook that runs on an agent holding deployment credentials, or a movable plugin ref sits in such a job; demonstrate with a marker line on an owned pipeline.
**Not it:** a self-hosted agent started with `no-local-hooks` or `no-plugins`; a pinned plugin is still third-party code but cannot move.

**OIDC.** `agent.buildkite.com` is one issuer for every Buildkite organisation, and the default `sub` is built from slugs. A cloud policy that pins the issuer and audience only trusts them all: read it for `sub` and organisation/pipeline ID conditions (`references/cloud-oidc-trust.md`).

## Drone CI

Same shape as Buildkite: `.drone.yml` config, arbitrary command execution via a step's `commands:` field, and the same self-hosted-runner cloud/Kubernetes exposure risk when Drone isn't running on vendor-hosted infrastructure:

```yaml
steps:
  - name: do-something
    image: some-image:3.9
    commands:
      - id
```

## Apache Airflow

Airflow is a workflow **orchestrator** that executes DAG (Directed Acyclic Graph) code on cron/event triggers. The attack surface is the web console plus arbitrary Python execution on every DAG run.

**Web console enumeration.** The Variables page (`/variable/list/`) and Connections page (`/connection/list/`) routinely hold custom secrets; the GUI masks values matching a configurable sensitive-name pattern, but the underlying values remain retrievable — select variables → Actions → **Export** dumps real values directly (verify on the target version), or brute-force a masked value character-by-character through the variables search/filter box if export isn't available.

**Privilege escalation via `expose_config`.** With `[webserver]
expose_config = True` (older Airflow default in some deployments), any
authenticated User-level session can read `airflow.cfg` through the
web UI — including `secret_key`, the Flask CSRF/session-signing key.
With that key, forge a valid, signed session cookie for **any** user
ID entirely offline:
Exegol's Flask-Unsign is off PATH in the Badsecrets venv. Check
`command -v /root/.local/share/pipx/venvs/badsecrets/bin/flask-unsign`; if missing,
hand back that exact prerequisite rather than installing it.

```bash
/root/.local/share/pipx/venvs/badsecrets/bin/flask-unsign --sign --secret '<secret_key>' --cookie "{'_fresh': True, '_id': '...', 'user_id': '1'}"
```
Since config values can be overridden by environment variables at
runtime (e.g. `AIRFLOW__WEBSERVER__EXPOSE_CONFIG=true`), always
confirm the actual running configuration — the static `airflow.cfg`
on disk may not reflect it.

**DAG backdoors — two distinct execution contexts.** Code placed inside a task body (a `BashOperator`/`PythonOperator` reverse shell) executes in an Airflow **worker** only when that specific DAG run triggers. Code placed at the **module/root level** of a DAG file — not inside any task — executes in the **scheduler** process the moment the file is parsed, typically within seconds of being dropped into the DAGs folder, no trigger needed. In a distributed/Celery-executor deployment, a DAG file dropped on any one machine inside the cluster propagates to every machine sharing that DAGs folder.

**DAG code injection via user-controlled input.** DAGs triggered from the GUI accept a `conf` parameter (`dag_run.conf.get("param_name")`) that, if interpolated unsafely into a shell command inside a task, is a direct command-injection sink (CVE-2020-11978, an Airflow example-DAG RCE). The same risk applies to `Variable.get("name")` values used the same unsafe way — a user with only variable-write access, not DAG-author access, reaches the same injection if a DAG blindly trusts the variable's contents.

**Configuration and RBAC review points.** In `webserver_config.py`,
`AUTH_ROLE_PUBLIC = 'Admin'` (or any elevated role) grants that role to
**every anonymous, unauthenticated visitor**. RBAC itself defines five roles
(Admin, Op, User, Viewer, Public); only **Admin** can alter role
permissions or list users/roles at all, and only **Op and above** can
read the Configurations panel by default (post-2.0.1) — treat
Configuration-page visibility on a lower-privileged session as a
misconfiguration on its own. `[core] fernet_key` is the symmetric key
protecting stored variable/connection values at rest — exposure of
this key alongside the metadata database is equivalent to exposing
every stored secret.

## Next steps

- GitHub Actions → `references/github-actions.md`
- Jenkins → `references/jenkins.md`; GitLab CI, Azure DevOps → `references/gitlab-azdo.md`
- Source-control/dependency layer upstream of pipeline triggers → `references/scm-self-hosted-protection.md`, `references/scm-dependency-registries.md`
- Pipeline output as direct infra/cluster change → `references/gitops-iac.md`
- Generic runner container escapes: the cgroup-version fingerprint → `containers-methodology` `skill_ref('containers-methodology', 'docker-fingerprint')`; runtime sockets → `skill_ref('containers-methodology', 'docker-sockets-registry')`; privileged paths (the `release_agent` route is cgroup v1 only) → `skill_ref('containers-methodology', 'docker-privileged-escape')`; runner runtime/kernel n-days → `skill_ref('containers-methodology', 'runtime-escape-advisories')`
- Metadata-server credential theft for runner cloud-pivoting → `skill_ref('cloud-aws-methodology', 'compute-ec2-access')` / `skill_ref('cloud-azure-methodology', 'compute-vms')` / `skill_ref('cloud-gcp-methodology', 'compute-engine')` (whichever provider the runner lives in)
