
# Code Audit Intake — Getting the Tree, Pinning It, and Counting the Surface

Manifest tools used here: `pip-audit`, `trivy`, `cloc` (check `command -v` first; a code audit installs
them at Pod up). One that is missing is asked for by its id, `tool_request(tool="cloc", reason="…")`,
never improvised around (`rules/core.md` §5); other work continues without claiming the missing coverage.

Scope/ROE and severity caveats: see `code-audit-methodology`.

Everything here is local. The one action worth a heads-up is standing up a build environment
that pulls the lockfile's dependencies from the network.

## Scope

- Getting the source into the container, and where it lives
- Pinning: commit, branch containment, the project's own version identity
- Multi-branch work: worktrees and per-branch build environments
- Dependency inventory
- The census: how big, how much is first-party, what is vendored
- The entry-point inventory — the source set everything downstream depends on, across every layer that defines principals and endpoints
- The provenance block that every artifact carries

## Where the tree lives

In the container under `/workspace/`, alongside the analyser output, never on the host (which holds control
state and promoted deliverables only; every search over the tree runs through container exec). One directory
per branch when auditing more than one.

The rules of engagement name the commit each repository is audited at. A pinned one is
checked out exactly; an unpinned one is the default branch's head at the first clone,
and that clone fixes it for the whole audit: every later worker reuses the tree under
`/workspace/<name>` and never pulls, so all findings name one commit.

```bash
git clone --no-checkout https://github.com/<org>/<repo>.git /workspace/<name>
cd /workspace/<name> && git checkout <commit>      # pinned
cd /workspace/<name> && git checkout HEAD          # unpinned: the default branch's head
```

Clone the full history unless prohibitive: `--depth 1` costs you `patch-diff-version-matrix.md` and
`secrets-history.md` later. A large clone is a long-runner; run it as a `job_start` job.

## Pinning: three facts, not one

A commit sha alone does not say what you audited; a vendor advisory is checked against all three:

```bash
cd /workspace/<name>
git rev-parse HEAD                              # 1. the exact tree
git branch -r --contains HEAD                   # 2. which release lines contain it
git log -1 --format='%H %ad %s' --date=short    # 3. what it is
```

Then find the project's **own** version identity (a `version` file, `release.py`, `package.json`, `pom.xml`,
`Cargo.toml`, `__init__.py`): the vendor's advisory uses it, and it often differs from the branch name.

## Multi-branch: worktrees, not clones

When the audit covers several release lines (the affected-version matrix is part of the finding), use
worktrees off one clone rather than N clones:

```bash
cd /workspace/<name>
for b in <branch-1> <branch-2> <branch-3> main; do
  git worktree add "/workspace/<name>-$b" "origin/$b"
done
git worktree list
```

Each branch that will be *run* needs its own build environment, since dependency sets diverge (a venv per
branch, a per-branch Maven/Gradle build, per-branch `node_modules`). Keep naming parallel
(`/workspace/<name>-<branch>` ↔ `/workspace/venv-<name>-<branch>`) so a later spawn can derive one from the other.

**Shell gotcha when scripting cross-branch reads.** The container shell is zsh, which
applies history modifiers to `$var:something`. A revspec like `"origin/$b:path/to/file"`
gets mangled. Wrap those in bash:

```bash
bash -c 'git show "origin/${1}:${2}"' _ <branch> path/to/file.py
```

## Dependency inventory

Two questions: what does it depend on, and what of that is vendored *into* the tree.

```bash
# Manifests and lockfiles, first-party only. `rg --files` is the fast lister that IS
# installed; `fd` is not, so don't reach for it.
rg --files /workspace/<name> -g '!**/node_modules/**' -g '!**/vendor/**' \
   -g 'requirements*.txt' -g 'pyproject.toml' -g 'Pipfile.lock' \
   -g 'package.json' -g 'yarn.lock' -g 'pnpm-lock.yaml' \
   -g 'pom.xml' -g 'build.gradle*' -g 'go.mod' -g 'go.sum' \
   -g 'Gemfile.lock' -g 'composer.lock' -g '*.csproj' -g 'Cargo.lock'
```

Known-vulnerable dependencies are a different, usually lower-value finding class. Run the SCA pass (`pip-audit`, `npm audit`, `bundler-audit`,
`trivy fs` if installed); the audit is the first-party code. Every matched
advisory gets a per-CVE usage verdict with evidence, the scanner database age is recorded, and a
transitive CVE is attributed to its direct dependency: `references/dependency-reachability.md`.
A `pyproject.toml` whose `[build-system]` has a `backend-path`, or a dependency that ships only an sdist, runs code when
it is built: `skill_ref('cicd-methodology', 'scm-package-install-publish')` § "A Python source distribution".

**Vendored third-party code is out of scope by default** and must be excluded from
every later result count. Identify it now:
`static/lib/`, `_vendor/`, `vendor/`, `third_party/`, `node_modules/`, `dist/`,
bundled minified JS. Record the exclusion list as a component fact — and then, per
`taint-triage.md`, *verify the filter actually removes something*, because a filter
that matches nothing looks identical to a filter that works.

## The census

Size the thing before deciding how to attack it.

```bash
# Per-language file and line counts, first-party only (cloc if installed; job_start it).
cloc /workspace/<name> --exclude-dir=node_modules,vendor,_vendor,static,dist,tests
# Otherwise, cheap and good enough:
rg --files /workspace/<name> -g '!**/node_modules/**' -g '!**/vendor/**' \
  | sed 's/.*\.//' | sort | uniq -c | sort -rn | head -20
```

Read out the primary language (decides the `code-audit-languages` reference and CodeQL extractor), the first-party/vendored ratio,
and whether the tree is one application or a monorepo (which makes coverage rows components, not vuln-classes).

Each language cloc reports builds with its toolchain (`toolchain-c` for C and C++, `toolchain-java`,
`toolchain-node`, `toolchain-python`, `toolchain-go`, `toolchain-rust`, `toolchain-php`, `toolchain-ruby`,
`toolchain-dotnet`, `toolchain-solidity` for Solidity and Vyper). On a code audit the harness installs the toolchain of
each language the map names before the repository's first stage, and of one a session records later before the next
stage. Any other, or one still missing, is asked for with `tool_request(tool="toolchain-<lang>", reason="…")` before its
first build step, and so is anything else a build needs, such as another SDK version or the project's own
dependencies.

## The entry-point inventory

An entry point is anywhere attacker-controlled
data enters: HTTP routes, RPC methods, message-queue consumers, CLI arguments, deserialization boundaries,
webhook receivers, scheduled jobs reading external state.

The mechanics are per-framework — see the `code-audit-languages` reference for the stack, which names the
declaration form to grep for. `gate_census(repo)` lists the files that hold such a
declaration for the stacks it knows, each with its business module: start the inventory
from its rows and read each one, since it names files, not routes, and sees no in-house
router's declarations (`references/authz-mechanism-mapping.md`, "The gate census"). What
is universal is **what you record per entry point**:

| field | why |
|---|---|
| name | the route/method/symbol as an attacker addresses it; an HTTP route is `METHOD /path` as the application serves it, its parameters in braces or in a query, a JSON or form body after a space, and no `\|`. The harness asks the live target the routes named so, and no other |
| `file:line` | where it is declared, so any later claim is checkable |
| declared auth | the framework's own auth annotation — `public`, `none`, a role, a decorator |
| what it forwards | which parameters reach further in, and roughly where |
| principal | the identity its code runs as once reached (`references/authz-mechanism-mapping.md`, "What principal serves this endpoint") |

**List every layer that defines principals and endpoints**, not only the compiled tree:
the compiled/application code, procedural and SQL code stored in the tree (procedures,
triggers, functions, the roles they run under), packages and plugins loaded at run time,
and the config writers that create or change principals, routes and settings. Each layer
gets its own entry points and principals in the inventory, and a surface's path may cross
layers (a request handled in the application, acted on by a procedure under another
principal, steered by a setting a config writer owns): record the crossing, not only each
layer.

Write it into the surface map so it survives (the `auth` field carries the principal after the declared auth: `public as <principal>`):

```
record_map(components=[{"component": "<module/path>", "language": "python", "component_kind": "controller",
           "entrypoints": ["GET /download?file=1|<module>/controllers/files.py:78|public|caller-controlled field name reaches the file-serving helper"],
           "source": "<your scope_item>", "confidence": "high"}])
```

Two cautions. **Declared auth is a claim, not a fact** — confirm the interesting ones
at runtime (`dynamic-verification.md`). And **an inventory is only useful if it is exhaustive**: an
exhaustiveness claim ("these are the only two routes that forward a caller-controlled
field name") is what makes a later finding's impact statement true, so derive it
mechanically — enumerate call sites of the shared helper — rather than by sampling.

## The provenance block

Every recon artifact, finding draft and the final report opens with this block:

```markdown
## Provenance
- Source root: /workspace/<name>-<branch> (git worktree, detached HEAD)
- Commit: <full sha> (<date>, "<subject>")
- `git branch -r --contains HEAD` -> origin/<branch>, origin/staging.<branch>
- Version identity: <what the project calls itself, and the file it comes from>
- Analyser DB: /workspace/recon/<db> (built rc=0, ~<n> min, --threads=0 --ram=<n>)
- Results: /workspace/recon/<name>.sarif
- Exclusions applied: static/lib/, _vendor/, tests/, test_*
```

Record the analyser build parameters: zero results from a database that failed to extract half the tree is
a different statement from zero results from a clean build.

## Next steps

- Does the analyser model this framework at all → `references/framework-modeling.md`
- Language-specific entry-point declarations and sinks → `skill_load('code-audit-languages')`, the reference for the stack
- Secrets in the tree and its history → `references/secrets-history.md`
- Auditing several release lines against each other → `references/patch-diff-version-matrix.md`
- Source you have to acquire rather than being given → `web-recon` `skill_ref('web-recon', 'metafiles-content')`
