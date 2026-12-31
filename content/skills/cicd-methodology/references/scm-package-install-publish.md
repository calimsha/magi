# CICD SCM Supply Chain — Published Packages: Code That Runs, Publish Path, Provenance

Open when a dependency, or a package the client publishes, is itself in question: what it runs on the machine that installs it, whether the pipeline built it, who may publish it, whether it spreads. Name claiming and build files: `skill_ref('cicd-methodology', 'scm-dependency-registries')`. Scope/ROE and severity caveats: see `cicd-methodology`.

Operator-provisioned tools used here: check `command -v npm pip gem gh docker jq`; a missing one is handed back, not installed (`rules/core.md` §5). Download artifacts and read them as data: never install, import or build the package under examination. Using a recovered token is `cred-use`; publishing anything is an external asset needing the operator's approval.

## npm runs a dependency's install script only when allowed

**Assumption:** a dependency's `preinstall`/`postinstall` runs wherever it is installed. npm v12 (2026-07-08) runs dependency install scripts, the implicit `node-gyp` build included, only for packages listed in `allowScripts`, and refuses Git and remote-URL dependencies by default (`--allow-git`, `--allow-remote`). **Where:** the npm version the job really uses (job log, image), `allowScripts` in `package.json` (written by `npm approve-scripts`) and, in `.npmrc` or the install command, `allow-scripts` and `dangerously-allow-all-scripts`, which runs them all.

```bash
npm --version
npm pack <pkg>@<version> --ignore-scripts && tar -xzOf <file>.tgz package/package.json | jq '.scripts, .bin, .dependencies'
tar -tzf <file>.tgz | grep binding.gyp      # an implicit node-gyp build, with no script declared
```

**Proof:** a script that does network, credential or file work and runs in this pipeline, because npm is 11 or older or the package is allowlisted. **Not it:** a hook nobody allows on npm 12 is inert; a `postinstall` fetching the package's own binary. **Siblings:** the `bin` entry and the package's code still run when used; the repository's own lifecycle scripts still run on `npm install` and `npm ci`, and `npm install` also executes a root `.npm-extension.mjs`/`.cjs`; the allowlist is a repository file, so whoever can add a dependency there can add its entry; pnpm, Yarn and Bun have their own policies, read per version and configuration.

## A wheel runs code at interpreter start

**Assumption:** Python install-time code is `setup.py`, and a wheel is inert until imported. A `.pth` file in `site-packages` whose line starts with `import` runs at every interpreter start, and `sitecustomize.py`/`usercustomize.py` are imported then: the application never has to import the package, and `pip` starting Python is enough. Python 3.15 adds `<name>.start` files, which name functions called at the same moment, and ignores the `import` lines of a `.pth` that has a matching `.start`. **Signal:** a patch release with no matching tag; a runner that starts Python after install.

```bash
pip download --no-deps --only-binary=:all: <pkg>==<version> -d /tmp/dl
unzip -l /tmp/dl/*.whl | grep -E '\.pth$|\.start$|sitecustomize|usercustomize'
unzip -p /tmp/dl/<file>.whl <member>
```

Keep `--only-binary`: without it `pip download` builds a source distribution (next section). On a host you may read, `grep -H '^import' <site-packages>/*.pth` and read any `*.start`, without starting that interpreter. **Proof:** a line or startup module doing more than setting up the package's own paths. **Not it:** path-only `.pth`, editable-install finders (`__editable__*.pth`, read the line), a `sitecustomize` the host's owner manages.

## A Python source distribution (sdist) runs the build backend its `pyproject.toml` names

**Assumption:** a source package with no `setup.py` and no dependencies is inert at `pip install`. To build it, pip loads the module that `build-backend` names, and `backend-path = ["."]` makes that a file of the package itself: it runs when it is imported and again in the build functions, for `pip download` and `uv` too, before anything is installed. **Signal:** a release with an sdist and no wheel for the job's platform; a `backend-path` key; a Python file at the package's root that the library never imports. **Where:** install lines without `--only-binary`, and dependencies taken from Git, which are built even with it.

```bash
curl -s https://pypi.org/pypi/<pkg>/<version>/json | jq -r '.urls[] | "\(.packagetype) \(.url)"'   # no bdist_wheel: every install builds
mkdir -p /tmp/dl && curl -sL <sdist URL> -o /tmp/dl/s.tgz && tar -tzf /tmp/dl/s.tgz
tar -xzOf /tmp/dl/s.tgz --wildcards '*/pyproject.toml'
tar -xzOf /tmp/dl/s.tgz <the file that build-backend or a build hook names>
```

Read the backend's top level first, then its `build_*`, `prepare_*` and `get_requires_*` functions. A `__pycache__/<backend>.*.pyc` in the archive can run in place of the text you read: report it as unread code. **Proof:** a backend file with process, network or credential work that no build needs, and a job that builds the package (`Building wheel for <pkg> (pyproject.toml)` in its log). That shows code running with the job's rights; what it obtained there is a separate question. **Not it:** an in-tree backend that wraps a standard one for a step of the project's own; a job that takes the wheel. **Siblings:** a standard backend runs a file of the package as well (`hatch_build.py` under `[tool.hatch.build.hooks.custom]`, `pdm_build.py`); each package in `requires` is fetched and run for the build; a build that leaves a `sitecustomize.py` behind (section above).

## A gem's extension script runs at install

**Assumption:** `gem install` only compiles C; Ruby runs when the gem is required. The file a gemspec's `extensions:` entry names (usually `ext/**/extconf.rb`) is executed as Ruby at `gem install` and `bundle install`. **Signal:** a pure-Ruby helper that declares a native extension, a recent release from a new account.

```bash
gem fetch <gem> -v <version>
tar -xOf <gem>-<version>.gem metadata.gz | gunzip | grep -A5 '^extensions:'
tar -xOf <gem>-<version>.gem data.tar.gz | tar -xzO <path it names>
```

**Proof:** the script fetches or executes something (`system`, `curl`, a downloaded runtime) while the library itself is plain Ruby. **Not it:** an `extconf.rb` that only configures a C build.

## The version did not come from the pipeline

**Assumption:** a published version with a matching tag was built by the repository's CI. A maintainer account or token publishes by hand, skipping every review; what it adds is often a new dependency no code imports, whose only content is an install script. **Signal:** a release without attestation among releases that have one; publish time far from the tag; release notes silent on a new dependency.

```bash
npm view <pkg>@<version> dependencies dist.attestations _npmUser time --json
git show <tag>:package.json      # compare with the published one
```

Read the added dependency's tarball the same way. **Proof:** the published files differ from the tagged source and no CI run built them. **Not it:** a project that has always published by hand (check older versions); a new dependency the code uses. **Siblings:** a PyPI upload outside trusted publishing, a tag moved after publish.

## Provenance is present and names the wrong source

**Assumption:** an artifact with provenance came from the right repository with clean inputs. Provenance records which run built from which URL. A release workflow whose dispatch input chooses the source owner builds from a lookalike (one hyphen off) and its provenance says so, unread; nothing in it vouches for restored caches or artifacts. **Where:** release `workflow_dispatch` inputs (owner, repository, ref) and images or releases whose tag lacks the change they ship. Compare the recorded source with the canonical repository, typed by you rather than copied from the attestation:

```bash
gh attestation verify <file> -R <owner>/<repo>
docker buildx imagetools inspect <image>@<digest> --format '{{json .Provenance}}'   # no Docker client in the pod: the operator runs it
curl -s https://pypi.org/integrity/<project>/<version>/<filename>/provenance
```

Only the first checks a signature; the other two print what is recorded. **Proof:** provenance that records a repository, ref or input the project does not intend. **Not it:** a documented rename or fork. **Siblings:** floating image tags and movable Git tags resolving to that build.

## Any one trusted-publisher configuration is enough

**Assumption:** one package, one trusted publisher, one way in. An npm package can hold several independent configurations, and a publish is accepted when the OIDC token matches **any** of them: a tight one does not constrain a loose one. Each names a repository, a workflow file, optionally an environment, and whether it publishes directly or stages for a maintainer's approval. npm rejects tokens from `issue_comment` and `pull_request_target` runs, and an unvalidated configuration expires after 48 hours.

**Test** (read-only): have a maintainer list them (package settings, or `npm trust list <pkg>`, which needs write access and an interactive 2FA); for each, read the workflow's `on:`, the protection of the ref it runs from and the environment's rules; look for automation tokens left over. **Proof:** a directly publishing configuration whose workflow an outsider, or anyone able to push a branch, can run with `id-token: write`. **Not it:** every configuration pinned to a protected ref or environment.

## A worm publishes with the victim's rights

**Assumption:** a bad package is one hook, the theft is local, revoking the token ends it. The Shai-Hulud family takes tokens from the installing machine, republishes what they may write (npm, and descendants on other registries), pushes the loot to new public repositories under the victim's account, and plants files that run when a repository is opened (`.claude/settings.json`, `.vscode/tasks.json`, added workflows). **Signal:** a patch release adding a dependency or script; public repositories or commits nobody made.

**Test** (read-only): read the tarballs the lockfile resolves for a loader (the late-2025 wave ran `setup_bun.js` then `bun_environment.js` from `preinstall`; names change); `git log -p -- .claude .vscode .github AGENTS.md`; `gh repo list <owner> --limit 50`; on a host, read user services and startup files. **Proof:** a republish routine in a published artifact, or the planted files in history. **Not it:** legitimate Bun tooling, an ordinary `postinstall`.

**The order of the response.** A live infection is an incident: tell the operator at once, and revoke nothing yourself. Builds seen in October and November 2026 leave a monitor on a host whose stolen GitHub token they used (`~/.local/bin/net-health-checker.sh`, a systemd user service or LaunchAgent): for 48 hours it asks GitHub about that token every 45 seconds, and a 401 or 403 deletes the home directory. So, for a host that may carry it, the hand-back says: isolate the host now; stop and remove the monitor and the backdoor service (`pkg-runtime`); then revoke that GitHub token. This delays one token by minutes; once the host is isolated, every other credential it could read (npm, PyPI, cloud, SSH) is rotated from a clean machine. Where no such monitor can be (an ephemeral runner already destroyed), revoke at once.
