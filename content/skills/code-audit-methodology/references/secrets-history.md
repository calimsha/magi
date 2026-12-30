
# Code Audit Secrets & History — What Is in the Tree, and What Used to Be

Scope/ROE and severity caveats: see `code-audit-methodology`.

**Verified secret scanning authenticates:**
`trufflehog --results=verified` tries each candidate credential against whatever service issued it, an outbound
authentication attempt against a third party from your address. Decide that is acceptable before running it;
never as a reflex on an unfamiliar tree.

## Scope

- Sweeping the working tree
- Sweeping history, including deleted content
- Reading a hit: is it live, is it scoped, is it already public
- What to do with a credential you did not want
- The boundary with the CI/CD corpus

## The working tree

```bash
# job_start — both of these walk the whole tree.
gitleaks dir /workspace/<name> -v --report-path /workspace/recon/gitleaks-tree.json
```

Then the targeted grep pass for project-shaped things a generic detector misses (default credentials in
installer/fixture code, a hardcoded token in a test that is the staging environment's real one, a signing key
checked in "for development", an API base URL plus a key in one config block):

```bash
rg -n --no-heading -i \
  -e 'secret[_-]?key\s*[:=]' -e 'api[_-]?key\s*[:=]' -e 'password\s*[:=]\s*[^\s"'"'"']' \
  -e 'BEGIN (RSA|EC|OPENSSH|PGP) PRIVATE KEY' -e 'aws_(access|secret)' \
  /workspace/<name> -g '!**/node_modules/**' -g '!**/vendor/**' -g '!**/*.min.js'
```

Most hits are placeholders. Discriminators: entropy (a real key is high-entropy; `changeme` is not), whether
the value is referenced elsewhere, whether the file is a template or example, whether the string appears in
the project's public documentation.

## History

A clean tree says nothing about the tree six months ago, and a rotated-looking secret is often not rotated.

```bash
cd /workspace/<name>
gitleaks git . -v --report-path /workspace/recon/gitleaks-history.json   # job_start
# Everything ever deleted — the highest-yield single command here:
git log --all --diff-filter=D --name-only --format='%H %ad %s' --date=short | head -100
# When you suspect a specific string ever existed:
git log --all -S'<fragment>' --oneline
# Recover it:
git show <sha>^:<path>
```

`--diff-filter=D` is the one to run first: a file deleted in a "remove config" commit is still in every clone.

Branches and tags other than `HEAD` are history too (`--all`); a shallow clone makes all of this impossible
(`references/intake-provenance.md`: clone fully).

## Reading a hit

Four questions, in order; the first two need no contact:

1. **Is it already public?** A key in a published OSS repo has been public since the commit landed and is
   likely indexed by scrapers: that makes it urgent ("treat this credential as compromised"), not a
   non-finding.
2. **What is it for, and what is its scope?** A read-only analytics key and a cloud root credential are the
   same regex hit; the surrounding code says which service it addresses.
3. **Is it live?** Prefer *not* authenticating.
   Report a credential requiring rotation, with `file:line` and commit.
4. **Does it reach anything?** If the program's rules permit validating scope, do the minimum (one metadata
   call, never a data pull or write); more is testing a live production system with a stolen credential.

## A credential you did not want

Treat it as a finding, not as access. Do not use it to reach further into the target or store it outside the
container; a looted credential's *use* is operator-gated even where the secret gate is off. On a code
audit the deliverable may quote the `file:line` and enough of the value to be actionable; that is not
permission to authenticate with it.

A plainly live third-party credential belonging to someone outside the engagement (a customer's key committed
into a vendor's repo) is a disclosure question, and disclosure is gated: raise it rather than deciding it.

A **framework secret** (`APP_KEY`, `SECRET_KEY`, `secret_key_base`, a machine key, a JWT HS secret) is also a
forge capability: what it signs and how to tell a placeholder from a real key are in
`references/framework-secrets.md`; how the finding is handed to a live skill without exercising the key:
`references/source-to-live-routing.md`.

## Boundary with the CI/CD corpus

The audit-side sweep only. Everything adjacent belongs to `cicd-methodology`
`skill_ref('cicd-methodology', 'scm-secret-scanning-build-context')`: secret-scanning counter-testing, build-file and
dependency poisoning, webhook and SCM account-access paths, the pipeline-trust-boundary model, and any
question that turns from "is there a secret here" into "what can I do with the pipeline that holds it".

For secrets that reached the web root rather than the repo — an exposed `.git`, a
source map, a backup file — the acquisition side is
`web-recon` `skill_ref('web-recon', 'metafiles-content')`.

## Next steps

- Pinning the commit a secret was introduced or deleted in → `references/intake-provenance.md`
- Whether the secret is still present on other release branches → `references/patch-diff-version-matrix.md`
- Pipeline and supply-chain exploitation of what you found → `cicd-methodology` `skill_ref('cicd-methodology', 'scm-self-hosted-protection')`
- Source that leaked to the web rather than being given to you → `web-recon` `skill_ref('web-recon', 'metafiles-content')`
