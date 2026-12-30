
# CICD SCM Supply Chain — Source Control & Dependency Compromise

Operator-provisioned tools used here: check `command -v nord-stream`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE and severity caveats: see `cicd-methodology`. Running code in a CI job: the per-platform references (`github-actions`, `jenkins`, `gitlab-azdo`, `circleci-teamcity-travisci`, `concourse-buildkite-drone-airflow`); deploying
output: `references/gitops-iac.md`.

## VCS/Source-Control Reconnaissance (do before touching any CI platform)

- **Leaks.** Check full history (`git log -p` across **every branch**) — removing
  a secret from `HEAD` never removes it from history.
- **Access.** Three paths into a VCS account: **Register** (open self-registration,
  common on self-hosted), **SSO** (any identity the org's SSO accepts), and
  **Credentials** (password/PAT/SSH key/OAuth token/stolen session cookie — MFA
  typically gates only interactive web login, not API/SSH/token auth).
- **Listings.** What a platform lists with no login, and to an account: `references/read-only-listing.md`.
- **Webhooks.** An unprotected webhook (no secret, no signature validation, or a
  secret in the URL) is directly abusable to spoof events.
- **Code compromise.** Write access (after bypassing branch protection) reaches
  three outcomes: what the code builds into, developers who run it locally, or —
  most directly — the **pipeline** that builds it (PPE, `skill_load('cicd-methodology')` § "The Poisoned Pipeline Execution (PPE) Taxonomy").

## Self-hosted SCM platforms

**Gitblit — CVE-2024-28080 SSH authentication bypass (< 1.10.0, fixed in 1.10.0).** Gitblit's embedded SSH server (Apache MINA SSHD) mishandled the RFC 4252 public-key "probe" step: offering a public key with no signature should only confirm the key is registered, not authenticate the session — but the vulnerable version attached the matching `UserModel` to session state **before** signature verification, and the password authenticator then trusted that pre-attached state, accepting **any or empty password** once a probe matched. Exploitation needs only the victim's username and a public key already registered to their account (often harvestable from `https://github.com/<username>.keys`):
```
Host gitblit-target
  User <victim-username>
  PreferredAuthentications publickey,password
  IdentitiesOnly yes
  IdentityFile ~/.ssh/victim.pub   # public half only, forces signature failure -> password fallback
```
`ssh gitblit-target` and any password at the prompt succeeds — full impersonation with no private key and no valid password. Access follows the victim's Gitblit permission level; targeting an admin extends to full repository/user/team administration. Check any MINA-SSHD-based service for the same: a public-key acceptance probe is not proof of private-key possession, and no authenticator should trust session state set before signature verification.

**Gitea.** Once any credential type is obtained, the
exploitation path depends on exactly which type it is: a stolen
**web session cookie** (`i_like_gitea`, `SameSite: Lax`) gives full
impersonation with no 2FA check at all; a **user SSH key** authorizes
Git push/pull at the user's repo privileges but **cannot**
call the Gitea REST API; a broad-scope **API token** or a
user-approved malicious **OAuth app** acts with the user's full
account privileges unless granular scopes were enforced. Branch
protection on Gitea has the same bypassable-control shape as GitHub
(see below): Enable Push, Whitelist Restricted Push, Require N
approvals, Dismiss stale approvals, and org/repo admin bypass are all
independently configurable and independently worth checking. On the
host itself, `/data/gitea/conf/app.ini` holds keys and passwords, the
file-backed `sessions/` directory reveals currently-logged-in
usernames, and the `gitea` binary itself provides direct admin
takeover once local access exists:
```bash
gitea admin user create --username newuser --password superpassword --email u@u.u --admin --access-token
```

**Gogs — unfixed Git-option-injection class.** Wherever a Git subcommand invocation includes an attacker-controlled ref/branch name **without** a `--`/`--end-of-options` separator, a branch name starting with `--` is parsed as a Git **option**, not data. Validating the ref first with `git rev-parse --verify` is not sufficient — an attacker can pre-create a real branch literally named `--exec=...`, which resolves fine under `rev-parse` and only becomes dangerous at the later, unsafe invocation. The concrete target is `git rebase`'s `--exec=<cmd>` flag (executed via `sh -c` after replaying commits): since Git refs can't contain literal spaces, `${IFS}` shell-expands to whitespace at the point Git invokes the exec command, giving a working RCE branch name like `--exec=touch${IFS}/tmp/rce_proof`. Payloads needing Git-forbidden ref characters (`:`, `~`, `^`, `*`, `\`) get base64-encoded and decoded at runtime instead: `--exec=echo${IFS}<base64>|base64${IFS}-d|sh`. Review every point a stored branch name gets reused, not just the first (safe) validation step: an initial clone/fetch may correctly use `--end-of-options`, the PR becomes mergeable on that basis, and only a **later** merge/checkout path reuses the name unsafely — code can execute even when the overall operation errors out, leaving the repo in a corrupted partial-rebase state as a forensic side effect worth hunting for.

## GitHub account and organization compromise

**Credential types and what each grants.** 2FA gates interactive web login only — API, SSH, and token auth bypass it entirely, so a stolen PAT (`ghp_...`) or SSH key is just as useful as a password regardless of MFA posture. SSH keys are correlatable to an identity via `https://github.com/<user>.keys`; GPG keys authenticate commit *signatures*, not the account itself. The highest-value credential-abuse technique here is **GitHub App private-key impersonation**: with a leaked App private key, sign a short-lived RS256 JWT (`iss`=App ID, `exp` ≤10 min), use it to enumerate the app's installations (`GET /app/installations`), then mint a full installation access token (`POST /app/installations/<id>/access_tokens`, `ghs_...`, valid ≤1h) — clone/push directly via `https://x-access-token:<token>@github.com/<repo>.git`. This token is **re-mintable indefinitely** for as long as the private key and installation both exist — a leaked App key is a durable, renewable credential, not a one-shot theft.

**A GitHub App also trusts workflows (workload federation).**
**Assumption:** an App token needs the App's private key. The settings of a private App can hold trust policies for workflows of its own organisation (public preview), each naming a repository, workflow file, branch, event types, audience and claims; a matching run with `id-token: write` gets an App token (`actions/create-github-app-token`).
**Signal:** an org App with broad installation rights.
**Test:** with App or org admin read, list the policies and ask of each who can change that workflow or trigger that event, as for a cloud role (`references/cloud-oidc-trust.md`).
**Proof:** a policy an outsider or a plain branch writer can satisfy, for an App with more rights than they have.
**Not it:** a protected branch and exact workflow.
A private key still stored in Actions secrets beside the policy keeps the old route open.

**Organization hardening review points:** base member permission level, whether forking/Pages-publication are allowed, whether repo-visibility changes are admin-gated, third-party OAuth/GitHub-App access policy, and whether Actions run from fork PRs without approval (bridges into `references/github-actions.md`'s forked-execution techniques).

## Branch, tag, and environment protection bypass

These controls gate what an attacker with write access — but not full admin — can reach; a gap in any one is effectively a permission escalation. Check independently: **required-approval count** (self-approvable if a write-capable token can call the review API), **dismiss-stale-approvals** (if off, a PR approved before malicious commits were pushed stays approved after), **CODEOWNERS misplacement** (a file in the wrong path silently disables the requirement it was meant to enforce), a **bypass-allowance list**, and whether **administrators are included** in the enforced rules at all. A subtler edge case: push restrictions gate pushes to *existing* protected branches, but **branch creation itself may not be covered** — a first push to a brand-new branch can trigger a `push`-event workflow before any protection rule applies, and the same gap applies to **deployment environment** protections (required reviewers, branch/tag restrictions) if the environment-triggering workflow uses a wildcard or dynamic branch match.

**Imposter commits.** A fork's commits remain reachable by SHA even after the PR is closed and the fork deleted, because commit objects persist in the repo's underlying network. Pinning a dependency or an Action to a specific commit SHA is **not** proof that commit came from the upstream maintainer — only that it exists somewhere in the repo network, forks included. Getting a maintainer to pin an "imposter" SHA that looks legitimate is a durable backdoor that survives normal dependency-pinning review.

**Accessible deleted data.** Because commit objects persist
independent of the ref pointing at them, three variants of "deleted"
data remain fetchable directly by URL
(`https://github.com/<owner>/<repo>/commit/<sha>`) as long as the SHA
is known or brute-forced (short SHA-1 prefixes resolve identically to
full hashes and are practically brute-forceable): commits pushed to a
fork **after which the fork was deleted**; commits pushed to a
now-deleted **upstream** repo that a never-synced fork still
references; and commits pushed to a **private internal fork** created
before the "public" release of what's now a public upstream repo —
all remain readable by anyone who already knows or can guess the SHA.

Companion references (same topic, split for size): `skill_ref('cicd-methodology', 'scm-dependency-registries')`, `skill_ref('cicd-methodology', 'scm-secret-scanning-build-context')`.
