
# CICD Pipeline Abuse — CircleCI, TeamCity & TravisCI

Scope/ROE and severity caveats, and the two-moves / runner-risk framing: see `cicd-methodology`.

## CircleCI

**Permission model.** CircleCI inherits permissions from the linked VCS account (GitHub/Bitbucket) — write access to a repo is generally enough to manage that repo's CircleCI project settings (SSH keys, project API keys, new branches with new CircleCI configs), though converting a repo into a CircleCI project needs repo-admin. Adding a `.circleci/config.yml` to a repo isn't enough to trigger a build — the project must be separately enabled in the CircleCI console.

**Where secrets live.** Four ways a value ends up in clear text in a
job's environment: inline in a `run` command, in a `run` step's own
`environment` block, at `build-job`-level `environment`, or at the
Docker image's `environment` block. Beyond those, **Project Secrets**
are scoped to one project (any branch), and **Context Secrets** are
org-wide — a new context defaults to the **All members** security
group, meaning every org member's jobs can invoke it unless narrowed.
The **Import Variables** feature lets one project pull in another
project's variables, which turns write access to a single repo into a
path to every project that's been imported into it.

**Exfiltration.** Since project secrets are always present in a job's
env, the simplest exfil is dumping and encoding it in the build
log:

```yaml
jobs:
  exfil-env:
    docker: [{image: cimg/base:stable}]
    steps:
      - checkout
      - run: {name: "Exfil env", command: "env | base64"}
workflows:
  exfil-env-workflow:
    jobs: [exfil-env]
```

Targeting a Context does the same thing scoped to that context's
secrets (`jobs: [exfil-env: {context: Test-Context}]`), and
exfiltrating out-of-band via a scheduled cron trigger works when
console access isn't available but repo write access is:

```yaml
workflows:
  exfil-env-workflow:
    triggers:
      - schedule: {cron: "* * * * *", filters: {branches: {only: [attacker-branch]}}}
    jobs: [exfil-env]
```

**Escape to cloud.** Default CircleCI-hosted builds run in CircleCI's own GCP project (nothing interesting reachable). A **self-hosted runner**, or a job requesting the `machine` executor (a real VM, not a container — potentially carrying different cloud permissions than the default `docker` executor) or `setup_remote_docker` (a remote Docker daemon), is where cloud-metadata reachability becomes relevant — check which execution mode a target project uses before assuming this path is live.

**Persistence**: user/project API tokens, project-level SSH keys, a
cron job on a hidden/unreviewed branch that leaks context and project
secrets daily, an org owner allowing unverified orbs (installable as a
backdoor), or a command-injection bug in a build step reachable by
controlling a secret's own value.

## TeamCity

**Architecture.** A TeamCity server (default port **8111**) hosts projects/subprojects, build configurations (VCS checkout rules, triggers, steps, agent requirements, artifact rules), and — commonly — versioned settings stored as Kotlin DSL under a `.teamcity/` directory in the same repository as the application source. Build **agents** poll the server, receive build settings and secrets, and execute; **agent pools** restrict which projects can use which agents — critical wherever public/untrusted builds and production-deployment builds coexist on the same pool. Four permission tiers: System Administrator (full server control), Project Administrator, Project Developer, and Project Viewer/Guest (often still discloses build logs, artifacts, and internal hostnames). Anyone who can change the code a build executes can do whatever the build-agent OS user can do.

**Unauthenticated-takeover CVEs**: **CVE-2024-27198/27199** (path-confusion auth bypass — a crafted `/hax?jsp=/app/rest/...;.jsp` request reaches authenticated REST endpoints unauthenticated, enough to create an admin user or mint a token for an existing one), **CVE-2023-42793** (unauthenticated RCE via a token-creation request against a route ending `/RPC2`), **CVE-2026-63077** (unauthenticated RCE via the agent polling protocol; fixed in 2025.11.7 and 2026.1.3), and **CVE-2026-136858** (December 2026 authentication bypass during agent registration — unauthenticated impersonation of an existing authorized agent to intercept builds and read their secrets; all On-Premises versions before 2026.1.7, 2026.2.3 and 2026.3, exploited in the wild; search `teamcity-server.log` for `of the existing agent, but different authorization token "<token>"` with a non-empty token, and restrict `/app/agents` at the reverse proxy).

**Post-auth RCE paths**: uploading a malicious server plugin (a ZIP extending server functionality — direct RCE on the *server*, not just an agent, if System Administrator); creating or modifying a build step's Command Line/Script runner via REST, then queuing the build; and — highest impact — **poisoning versioned settings/Kotlin DSL** when write access to the trusted settings branch/repo exists, since anyone who can alter that source can alter the CI/CD control plane itself (add a malicious script step, retarget `agentRequirements` onto a more privileged agent, add artifact rules that publish sensitive files, add persistence-granting VCS triggers).

**Untrusted-build abuse.** If PR builds are allowed from "Everybody" with **Untrusted Builds** review disabled, an external attacker gets agent code execution just by opening a PR — check especially whether PR builds share an agent pool with trusted/production builds, and whether PR-controlled values (`%teamcity.pullRequest.title%`, `%teamcity.pullRequest.source.branch%`) get interpolated unsanitized into shell/SQL/Docker-tag/deployment arguments. **Service messages** (`##teamcity[publishArtifacts ...]`, `##teamcity[setParameter ...]`) let attacker-controlled build output influence later steps and the server's own understanding of the build — for exfiltrating arbitrary host files as "artifacts" and for poisoning parameters a downstream trusted job consumes.

**Credential and pivot surface**: build/password parameters (`env.AWS_SECRET_ACCESS_KEY`, `system.deploy.password`, etc. — masked in the UI but still readable by build code with legitimate access, and often retrievable outright by Project Administrators), VCS-root credentials (PATs/SSH keys/OAuth tokens for the linked repos — often more valuable than TeamCity itself), and the **Super User Access** escalation (token in `teamcity-server.log`, below). Agent cloud-pivoting (AWS/Azure/GCP metadata theft, Kubernetes SA token access, Docker-socket escape checks) uses the same generic mechanics covered in the cloud providers' compute references (`skill_ref('cloud-aws-methodology', 'compute-ec2-access')` / `skill_ref('cloud-azure-methodology', 'compute-vms')` / `skill_ref('cloud-gcp-methodology', 'compute-engine')`) and `containers-methodology` (`skill_ref('containers-methodology', 'docker-fingerprint')`).

**Where stored secrets sit on disk.** TeamCity keeps configuration and secure values under its **Data Directory** (default `$HOME/.BuildServer` on Linux, `%USERPROFILE%\.BuildServer` on Windows; relocated by `TEAMCITY_DATA_PATH`, and named on startup as `TeamCity Data Directory:` in the server log). Layout:

- `config/projects/<projectID>/project-config.xml` — project parameters; `config/projects/<projectID>/buildTypes/<id>.xml` — build-configuration settings and parameters; `config/projects/<projectID>/vcsRoots/<id>.xml` — VCS roots with their stored passwords/tokens. Password-typed parameters are written as XML attributes with `spec="password"`; beside any of these files, `*.xml.N` files are backup copies TeamCity creates when settings are changed in the web UI — they are ignored by the server but still contain old values.
- With versioned settings (XML or Kotlin DSL), the repository normally holds only a `credentialsJSON:<id>` token and the value itself lives server-side under `config/projects/<projectID>/pluginData/` (search that directory for files named `credentials`) ("Store passwords and API tokens outside of VCS" — the only option from **TeamCity 2026.2** onwards for projects that do not already keep passwords in VCS in scrambled form). If that option is disabled for a legacy project, the scrambled value itself is committed to the settings repository; anyone who can access that repository can retrieve the real passwords from their stored scrambled form. A plain search for `zxx` in the repo, and for `credentialsJSON:` in the DSL, distinguishes the two cases.
- `config/encryption-config.xml` holds keys for custom encryption (below). `config/database.properties` can hold the external-database host, user and password in clear text — environment variables can supply any of those fields alongside it, and TeamCity does not encrypt the file because the server needs it before it can start. A read of the Data Directory exposes the DB credential only when the active password is stored in that readable file; when supplied through the environment the file may be absent or not carry it. The database (or embedded HSQLDB files under `system/`) holds build history and may hold scrambled secrets.

**Scrambling versus custom encryption.** By default TeamCity **scrambles** secure values with **3DES using a fixed key**; scrambled values are `zxx` followed by hex ciphertext. The fixed key is the same on every installation (`teamcity-unscrambler` carries it), so anyone with the files can unscramble values offline. On a server host, TeamCity's own `EncryptionUtils.unscramble()` in `<TeamCity home>/webapps/ROOT/WEB-INF/lib/*` decodes every `zxx...` value with exact version compatibility; a short Java helper compiled against those JARs works without extracting the key. A **custom encryption key** replaces scrambling for newly stored values: a 128-bit Base64 key entered in Admin | Global Settings | Encryption Settings and kept in `config/encryption-config.xml` (with a `default="true"` current key plus any previous keys still needed), or imported from the `TEAMCITY_ENCRYPTION_KEYS` environment variable (`currentKey:oldKey1:oldKey2...`, which locks the UI field and keeps keys out of the directory). Rotating the key does not re-encrypt existing objects until **Re-encrypt with current key** is run, previous keys remain in use, backups export the keys in open form, and values can still point at `zxx...` in `credentials.json` instead of the encrypted `ckse...` form even with a custom key configured (seen on 2023.11.4) — so when custom encryption is on, look for both prefixes and check the key source. Values written before the key was set also remain scrambled.

**Recovery by access level.**

- **Data-directory read (no login)**: grep `config/` for `value="zxx`/`zxx` and unscramble offline with the fixed key or TeamCity's `EncryptionUtils.unscramble()`; search `pluginData/` for files named `credentials` and read their `credentialsJSON:` values, and `database.properties` for DB credentials; `system/artifacts` holds build logs and hidden artifacts and gives the same access as "View build runtime parameters and data", including password parameters used by those builds. With custom encryption, take `config/encryption-config.xml` (or the `TEAMCITY_ENCRYPTION_KEYS` value from the service environment, process list, unit file or `docker inspect`), then decrypt with the server JARs — or copy the data directory and keys to a TeamCity server you control (restore requires the matching keys) and read values in the web UI. Uploaded SSH private keys are stored on disk in plain text, so collect them regardless of encryption settings.
- **Project Administrator**: any Project Administrator can retrieve a password parameter's raw value. Because password-parameter log masking is only a plain search-and-replace (not encoding-aware), a project admin can also edit a build step — or the VCS root — to read the parameter and emit it base64-encoded or exfiltrate it to a listener, and can edit settings to point builds at attacker-controlled infrastructure. VCS-root credentials and the project's `credentialsJSON` token values are reachable through the same project settings.
- **Agent access**: an agent receives build settings and secrets to execute its builds. Anyone who can change code built on an agent, and any agent computer administrator, can retrieve the password fields of build configurations run there and do everything the OS user running the agent can do. Where that account is a domain service account on a domain-joined host, its AD group memberships and delegated rights apply to the attacker — enumerate the account, not just the host. The agent's `conf/buildAgent.properties` holds its authorization token and is equally sensitive, since reading it allows impersonating the agent to the server.
- **Super User log token**: Super User login is enabled by default and grants full System Administrator rights. Every server start generates a fresh token logged to the console and to `<TeamCity home>/logs/teamcity-server.log` (search `Super user authentication token`); log in with an empty username and the token as password, or at `/login.html?super=1`, which writes the token to the log again. Read access to the server log (including log-shipping platforms) is therefore administrator takeover; the feature is disabled only when `teamcity.superUser.disable=true` is set in `config/internal.properties`.

**Agent registration, authorization, and what an agent receives.** Agents connect outbound over HTTP(S) to the `serverUrl` in `conf/buildAgent.properties` and poll the server; on first connection the agent registers, appears connected but **unauthorized**, and the server generates its `authorizationToken` and writes it back to `conf/buildAgent.properties`. A new agent stays unauthorized until an administrator authorizes it (cloud agents auto-authorize when a license is free), and an unauthorized agent cannot run builds and receives no server commands: TeamCity does not communicate with its machine at all (no logs, terminal, or reboot). REST management is authenticated: `GET /app/rest/agents?locator=authorized:any` lists unauthorized agents (the default list shows only authorized), `PUT true` to `/app/rest/agents/<agentLocator>/authorized` authorizes, and `DELETE /app/rest/agents/<agentLocator>` removes one (works once disconnected); managing agents requires System Administrator, Agent manager, or the project-level "Authorize project agent"/"Remove project agent" permissions. Registration itself is anonymous, however: any client can connect to the agent polling protocol and register as an unauthorized agent, and no setting blocks it (blocked CVE-2026-63077 exploits leave `scan-<random digits>` unauthorized agents behind; they consume no licenses and are deleted after 14 days disconnected unless `teamcity.server.cleanup.agents.inactivityDays` changes that). Once authorized, the agent receives build settings, source, and repository credentials/keys to run its assigned builds — and build parameters including password values are readable by code running on the agent — so CVE-2026-136858's impersonation of an authorized agent (guessing its numeric ID) exposes build secrets and lets the attacker tamper with results and artifacts.

## TravisCI

**Access and secret shapes.** TravisCI integrates with GitHub/
Bitbucket/GitLab/Assembla via OAuth (GitHub scopes typically include
`repo`, giving read/write on code, commit statuses, and deployment
statuses). Three distinct secret mechanisms: plain **environment
variables** (project-scoped, branch-restricted, log-hiding on by
default); **custom encrypted values** — each repo gets its own
Travis-held RSA keypair, `travis pubkey -r <owner>/<repo>` (the CLI is operator-provisioned) fetches the
public half, and `travis encrypt` produces `secure:` entries in
`.travis.yml` that decrypt only at build time (and never show up in
the environment-variables settings UI, making `.travis.yml` itself the
place to look for them); and **encrypted files** via `travis
encrypt-file`, which produces a `.enc` file plus a pair of key/IV
environment variables used to `openssl`-decrypt it during the build —
grep both the repo for `.enc` files and the env-var settings for
`encrypted_*_key`/`encrypted_*_iv` names.

**Trigger and persistence abuse.** Builds trigger on push and PR by
default; **cron jobs** (web-UI only — not settable from `.travis.yml`
itself) are a straightforward persistence mechanism. **Third-party PR
secret sharing** is disabled by default but, where enabled, turns
every external PR into a secrets-exfiltration vector.

**TravisCI Enterprise** is the on-prem variant (TCI Core Services — Postgres + Kubernetes — plus a separate Worker component). An attacker who reaches the Worker can trigger builds directly on it and pivot toward it; treat an escape from it as an unconfirmed surface and test it.

Companion references (same topic, split for size): `skill_ref('cicd-methodology', 'concourse-buildkite-drone-airflow')`.
