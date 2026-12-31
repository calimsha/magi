# Dependencies, Names and Build Pipelines

Code from a package runs at install (`setup.py` and build backends, npm `preinstall`/`postinstall`), at
import, and at every interpreter start (`.pth` lines starting with `import`, `sitecustomize`), all before
any model file is touched. Check which of these the target's CI and agent environments allow, and whether
egress rules would stop such code from calling out. Reading each of them in a package without running it:
`skill_ref('cicd-methodology', 'scm-package-install-publish')` § "A Python source distribution" and the sections beside it.

## Dependency confusion

An internal package name absent from the public registry is taken by whoever publishes it there with a
higher version, when a build also reads the public index (`--extra-index-url`, a proxying registry, no
scope binding). Collect internal names from requirements files, lockfiles, CI logs and build scripts, then
ask the public registry for each (`https://pypi.org/pypi/<name>/json`, `https://registry.npmjs.org/<name>`).
**Proof:** a `404` for the name beside the build line or registry setting that reads the public index;
nothing is published. **Not it:** a scope or index pin that sends the name to the private registry only.

## A name the model invents

**Assumption:** a package an assistant names exists and is the one meant. A name a model
invents, and gives again in other runs, could be registered in advance: check both.
**Where:** install commands in generated code, READMEs, `AGENTS.md`, rules files and skills;
agents that run `pip install`, `npm install` or `npx` with no approval.
**Test:** in an owned sandbox, give the assistant the project's usual tasks several times and collect every
name it installs or imports; resolve each in the registry.
**Proof:** the transcript or file line naming a package the registry does not have. Do not register it.
**Not it:** an import name that differs from its distribution name, or a private package the
build resolves from the private index.

## A name nobody owns any more

**Where:** unpinned `npx -y` and `uvx` entries in `.mcp.json` and agent configs, `curl | sh`
URLs, `git+https://github.com/<owner>/…` dependencies of deleted or renamed owners, expired domains,
released cloud subdomains in scripts and docs.
**Test:** resolve each read-only (registry metadata, account page, DNS).
**Proof:** the line that fetches it and the evidence it is claimable.
**Siblings:** skill and plugin dependencies → `skill_ref('llm-testing-agent-skills', 'malicious-supplychain')`.

## Build and release pipeline

Write access to a CI runner, build server or release job backdoors every artifact after code review, with
the source repository left clean.

- Are build definitions reviewed at the bar of application code, and can a job for one component write to
  another's release channel?
- **Who can start a release?** A trusted-publishing or OIDC setup proves which workflow published, not
  that its trigger was reviewed: a bot account or token able to push to the release branch or create a tag
  publishes a genuine-looking release. Proof is the branch and tag rules beside the publishing workflow.
- Does a published artifact trace to a source commit and build (provenance, attestation), and does any
  consumer verify it?

## Next steps

- Write access to, or a token for, a CI runner or build system → `skill_load('cicd-methodology')` for the
  platform-specific techniques (GitHub Actions, Jenkins/GitLab, GitOps).
- Install-time exfil returns a cloud key → `skill_load('cloud-methodology')`; a source-control token →
  `skill_load('cicd-methodology')`.
- The artifact the pipeline publishes is a model file → `references/deserialization.md`.
