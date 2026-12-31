# CICD SCM Supply Chain — Dependencies, Registries & Secrets in History

Scope/ROE and severity caveats: see `cicd-methodology`.

Companion references (same topic, split for size): `skill_ref('cicd-methodology', 'scm-self-hosted-protection')`, `skill_ref('cicd-methodology', 'scm-secret-scanning-build-context')`.

## Dependency and package-management supply chain

When the CI
system in play is unknown, or several CIs process the same repo, a
payload embedded directly in a build-file format that most build
tooling auto-executes travels with the repo regardless of which CI
picks it up. Concrete patterns per ecosystem:

- **npm/yarn/pnpm** (`package.json`) — the repository's own
  `preinstall`, `install`, `build` and `test` scripts run when CI
  installs and builds it. A *dependency's* install scripts are gated:
  npm v12 runs them only for packages `allowScripts` names.
- **Python** (`setup.py`) — code at module level (e.g.
  `import os; os.system(...)`) runs when the project or a source
  distribution is built; a wheel needs no `setup.py` to run code
  (`.pth` startup lines). With no `setup.py`, the build backend that
  `pyproject.toml` names runs instead. The dependency cases:
  `references/scm-package-install-publish.md` § "A Python source distribution"
  and the section on wheels before it.
- **Shell** (`*.sh`) — any repo shell script a custom pipeline
  executes is a direct payload location.
- **Maven/Gradle** — wrapper scripts (`gradlew`, `mvnw`, and their
  `.bat`/`.cmd` equivalents) are themselves just executable shell/cmd
  files; where no wrapper exists, an `exec-maven-plugin` execution
  bound to the `validate` phase in `pom.xml` achieves the same result.
- **Bazel** (`BUILD.bazel`) — a `genrule`'s `cmd` attribute.
- **Make** (`Makefile`) — the `all`/`build`/`compile`/`default`
  targets most CI configs invoke by convention.
- **Rake** (`Rakefile`) — `:pre_task`/`:build`/`:test`/`:install`
  tasks wired into the `:default` task.
- **MSBuild** (`*.csproj`) — a `<Target BeforeTargets="Build;...">`
  block, useful in particular for exfiltrating environment variables
  via an embedded PowerShell `Invoke-WebRequest`.

Review a repo's actual build files for unexpected hook/target additions, not just its CI YAML.

## Dependency confusion, scope squatting and typosquats (the public-registry side)

Operator-provisioned tools used here: check `command -v curl jq pip npm`. If a required tool is missing, hand back its exact prerequisite; workers do not install it (`rules/core.md` §5).

**The weakness**: a build resolves an *internal* package name against more than one source, and the public registry answers for a name the organisation never claimed there. Which source wins is a resolver property:
pip treats `--index-url` and `--extra-index-url` (and `--find-links`) as one pool with no priority — the best version across all of them is chosen;
a virtual/group repository in Artifactory or Nexus that falls back to the public registry for a missing name behaves the same way; an npm unscoped name goes to whatever registry is configured, and a *scoped* name (`@org/pkg`) is only safe if
`@org:registry=` maps the scope to the internal registry **and** the scope itself is claimed publicly (a scope owner can publish any package under it). Stating this in a finding needs the resolver configuration, not only the name.

**Step 1 — collect internal package names (read-only).** From manifests and lockfiles in scope (`package.json`, `package-lock.json`/`pnpm-lock.yaml`/`yarn.lock`, `requirements*.txt`, `pyproject.toml`, `pom.xml`, `*.csproj`/`packages.lock.json`, `Gemfile(.lock)`, `composer.json`),
lockfile `resolved`/index URLs that point at an internal registry, CI logs, JavaScript bundles and source maps (package names survive in bundles), error pages and internal artifact listings (`Artifactory`/`Nexus`: `references/read-only-listing.md`).

**Step 2 — find names that are unclaimed publicly.**
```bash
# one request per name of step 1 (404 = nobody owns the name on that registry)
curl -s -o /dev/null -w '%{http_code}\n' https://pypi.org/pypi/<name>/json
curl -s -o /dev/null -w '%{http_code}\n' "https://registry.npmjs.org/<name>"            # scoped: https://registry.npmjs.org/@scope%2fname
curl -s -o /dev/null -w '%{http_code}\n' https://api.nuget.org/v3-flatcontainer/<lowercase-id>/index.json
curl -s -o /dev/null -w '%{http_code}\n' https://rubygems.org/api/v1/gems/<name>.json
```
A 404 on an npm scoped name is not enough (a private scope is not publicly visible, so you must verify the scope owner yourself: if no public account or org holds the scope it is
squattable). For Maven the namespace is the `groupId`: an unclaimed `groupId` on Central (domain-verified there) is the candidate, not a bare artifact name.

**Step 3 — prove the resolver would be confused, without publishing to a public registry.** The finding is *unclaimed internal name + a resolver configuration that would prefer or fall back to the public registry*.
Evidence that needs no external asset: the client's effective configuration (`pip config list`, `.npmrc`/`.yarnrc.yml`, `settings.xml` `mirrorOf`, NuGet sources and `<packageSourceMapping>`, Artifactory/Nexus group-repository membership
and routing rules), plus a **lab reproduction** with an owned local index/registry of the same tool version: publish the lookalike name with a higher version to *your own* index, run `pip install <name> --extra-index-url <your-index> --dry-run --quiet --report -`
(or the npm/NuGet equivalent) and show which index wins. Actually publishing a package to PyPI, npm, NuGet or Maven Central is an **external asset** needing the operator's explicit approval and the client's written consent; if approved, the package is a
benign placeholder (no install hooks, no network calls, a README stating it is security research with a contact, and a canary that does nothing beyond existing), reported and removed as soon as the finding is accepted. A callback from an install-time
script is code execution on the client's build machines: never by default, only if the engagement explicitly authorises it.

**Step 4 — check whether it already happened.** For each internal name that *does* exist publicly: is the publisher the client? A public package with the internal name, a recent creation date, a higher version than the internal one, install scripts or no description is a likely
existing confusion: check the lockfiles and CI logs for the resolved URL (a public-registry URL where an internal one is expected) and for the build host's recent installs. Treat a hit as an incident lead and say so in the hand-back.

**Typosquats and brandjacks.** For the client's own published packages and for their most-used public dependencies, list lookalike names (character swaps, hyphen/underscore/dot variants, scope/namespace confusion such as `@acme-corp/x` vs `@acmecorp/x`) and check which are held by a
stranger (same existence checks). Record squats that exist; do not publish lookalikes.

**Controls that are working** (write them down rather than assuming): one index per resolver (`--index-url` only, no `--extra-index-url`), scope-to-registry mapping with the scope claimed publicly, proxy routing that never forwards internal namespaces to the public upstream
(Artifactory/Nexus routing rules, exclusion patterns), NuGet package source mapping, Maven mirror/repository ordering with the internal namespace excluded from public mirrors, Go `GOPRIVATE`/`GONOPROXY` for private modules, lockfiles and integrity
hashes enforced in CI (`npm ci`, `pip install --require-hashes`). Findings map to CICD-SEC-3 (dependency chain abuse) and SEC-8 (ungoverned third-party services).

## Package runners: bare executable fallback (`npx`, `bunx`, `dlx`)

A package runner invoked from a repository script, CI configuration, developer setup, devcontainer
or agent/MCP launcher may download and execute a public package even though the workflow meant to
run a local tool. With `npx`/`npm exec`/`bunx`, the common failure is a bare command whose local
executable is missing, so the runner reads the name as a spec to fetch remotely. `pnpm
dlx`/`pnx`/`pnpx`, `yarn dlx` and `deno run npm:` always fetch from a registry; classify those as
package-identity mismatches rather than missing-local-binary fallback.

Establish local-first fallback only when the whole set holds: some workflow invokes an ambiguous
package token or a bare executable; the intended package's name differs from the executable's, or
other evidence identifies the expected package/publisher; the workflow's real local, workspace,
global and cache context contains no such executable; the configured registry then resolves an
unintended remote spec; and the package that runs carries security-relevant authority. For
the auto-fetch runners, the evidence must show that the command either names a package or infers
one differing from the intended one (scoped-package/bin mismatch, typo, wrong publisher, generated-config mistake)
and show the exact package fetched, the binary or module chosen, its execution path, and the
authority it inherits. A public package the target does not own is ordinary third-party use, not
a vulnerability; the finding lies in the gap between the intended executable's provenance and
what the registry actually resolved.

Model npm's decision order (record the npm version — `npx` uses `npm exec` since npm 7):

```text
bare command -> executable in ancestor node_modules/.bin? -> executable in global bin?
  -> matching local/global package with a usable bin? -> matching env in the npx cache?
  -> treat the token as a package spec -> fetch its manifest from the configured registry
  -> infer one executable from package.json#bin -> install into the npx cache and execute
```

Record the working directory and workspace root, dependency tree and generated
`node_modules/.bin` links, global prefix/bin and npx cache, registry and scope-registry config,
proxy and auth configuration, the command form with its flags, package spec and version, TTY/CI
state and the `yes` policy, plus npm's inference of an executable when the package exposes zero,
one or several `bin` entries. Treat selecting the executable and finding the package as two distinct
stages: fetching a manifest may still end in failure when npm cannot single out one executable.

**Scoped package, unscoped bin.** With `"name": "@org/tooling", "bin": {"org-tool": "./bin/run.js"}`, the command `npx org-tool` finds `node_modules/.bin/org-tool` when the workspace is correctly installed, but may instead resolve the public package called `org-tool` once outside that tree.
Judge docs, bootstrap scripts and MCP configuration each in their own execution context — the
repository-local answer does not automatically apply there.

| Runner | Resolution to model | Binding / fetch control |
|---|---|---|
| `npx` / `npm exec` | Local, workspace, global and cache resolution, then package-spec fallback; executable inference from `package.json#bin` | `--package <pkg>` binds the provider; `--no` refuses an install prompt |
| `bunx` | First looks for the package installed locally, and otherwise may download it through npm to cache it in Bun | `--package <pkg>` sets the provider; `--no-install` blocks installation |
| `yarn dlx` | By default places the package named by the command into a temporary environment; this is not a fallback from local bins | `--package <pkg>` selects another provider package |
| `pnpm dlx` / `pnx` / `pnpx` | Hot-loads and fetches a package from the registry, executing its default binary; trust policy varies by version | `--package=<pkg>` selects the provider; prefer a declared dependency with `pnpm exec` |
| `deno run npm:<pkg>` | An explicit npm spec together with its cache; a subpath may pick the binary | Pin package/subpath; model lock, cache, lifecycle scripts and Deno permissions |

Treat mutable tags and ranges (`latest`, `next`, `@2`, caret, tilde) as selectors rather than
pins. Where a repeatable, privileged workflow depends on the runner, pin an exact reviewed release
and enforce lockfile/integrity checks if supported.

**Collect candidates (read-only).** Search the source/config tree, not a fixed file list: package
`scripts` and lifecycle hooks, workspace `name`/`bin` maps, husky/lint-staged hooks,
`turbo.json`/`nx.json` task definitions, `.circleci/`, composite-action `action.yml`, reusable
workflows, devcontainer `postCreateCommand`, nested workspace `package.json`s, `.cursor/`,
`.vscode/`, `.mcp.json`, READMEs and generated setup instructions.

```bash
rg -n --no-heading -g '!node_modules' -g '!**/dist/**' \
  -e '\b(npx|npm\s+exec|bunx|pnx|pnpx|pnpm\s+dlx|yarn\s+dlx)\s+[^[:space:]]+' \
  -e '\bdeno\s+run\b[^\n]*\bnpm:' \
  -e '"command"\s*:\s*"(npx|bunx|pnx|pnpx|pnpm|yarn|deno)"' \
  -e '"args"\s*:\s*\[[^]]*"(dlx|npm:[^"]+|-y)"' .
```

If the shipped or executed artefact set includes generated output, run a separate search over
that directory. Discard paths, shell variables, flags and Node built-ins not executed. Establish
the real resolution from the lockfile, dependency tree, workspace packages and `.bin` links; never
invoke `npm ci` just to answer whether a command resolves locally, since it mutates the tree and
may run lifecycle scripts. In a throwaway, version-controlled reproduction environment,
`npx --no --loglevel=http <candidate>` shows whether npm reaches the registry while preventing a
missing package from installing — a local executable may still run immediately, and an HTTP
request proves fallback only, not ownership or execution. An agent/MCP launcher inherits that
process's credentials, files and network access; record them. Publishing a package remains an
external asset needing the approvals above.

## Secrets in repository history and configuration

Beyond manual `git log -p --all` history review (checking **every
branch**, since removing a secret from `HEAD` doesn't remove it from
history), two tools drive most practical secrets-hunting across SCM
platforms: [nord-stream](https://github.com/synacktiv/nord-stream)
extracts secrets stored inside CI/CD environments by deploying
crafted pipelines against them (already covered per-platform in
the per-platform references (`github-actions`, `jenkins`, `gitlab-azdo`, `circleci-teamcity-travisci`, `concourse-buildkite-drone-airflow`)), and
[SCMKit](https://github.com/xforcered/SCMKit) drives GitHub/GitLab
search directly:
```
SCMKit.exe -s github -m searchcode -c userName:password -u https://github.example.com -o "secret_pattern"
SCMKit.exe -s gitlab -m searchfile -c apiKey -u https://gitlab.example.com -o "id_rsa"
SCMKit.exe -s gitlab -m listsnippet -c apiKey -u https://gitlab.example.com
```
covering repo listing, org/repo/code/file search by keyword, and (GitLab-specific) enumerating snippets owned by the authenticated user — snippets are a secret-leak surface distinct from repository content.

## Internal artifact repositories

These private repositories sit *inside* the network, hold every internal package and are frequently configured with anonymous read. Developers and the pipeline implicitly trust **internal packages**.

All are reachable as web apps; their listing calls are in `references/read-only-listing.md`.

Test classes, in order:

1. **Anonymous / stale-credential read** on repositories that should be
   internal-only — each readable internal package is a recon win (build
   scripts, internal hostnames, dependency topology), and a write-path
   primitive.
2. **Namespace confusion** — does the proxy/ group repo resolve a
   public package name to the **public** upstream or an internal shadow
   copy? A `pip install`/`npm install` of a public name that resolves
   internally is a client-side confusion oracle.
3. **Promote-time poisoning** — write access (compromised CI credential,
   over-permissive deploy token) to a staging/dev repository whose
   artifacts are promoted to release **without content re-verification**:
   upload a repackaged internal artifact (same name/version, modified
   `setup.py`, `.pth` or install script) into the lower ring and let the promote flow
   carry it. The promote is the trusted-but-unverified step.
4. **Retention/recall abuse** — Artifactory/Nexus versioned artifacts are
   immutable by convention, not always by enforcement: check whether
   re-upload of an **existing version** is refused (hash policy) or
   silently replaces — the latter is a one-PUT backdoor into every build
   that pins that version.
