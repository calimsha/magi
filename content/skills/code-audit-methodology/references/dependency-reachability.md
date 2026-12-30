# Code Audit Dependency Reachability — Per-CVE Verdicts, Scanner Database Age, and Transitive Attribution

Scope/ROE and severity caveats: see `code-audit-methodology`.

A pinned dependency carrying a known CVE is a finding in its own right. Prove it from
the lockfile entry, scanner output and published advisory; a dynamic PoC is not needed. Record the dependency finding together
with its code-path verdict and the basis for it. Should you additionally exercise the vulnerable path or build a
working exploit from it, report that as an ordinary dynamic finding.

## Scope

- The scan pass and the scanner database age
- The three verdicts, and the evidence each needs
- Attributing a transitive CVE to its direct dependency
- The four-step usage analysis (import, affected symbol, source-to-sink trace, Go first)
- What goes in the finding, and what the verdict is not

## Scan first, and record the database age

`pip-audit` and `trivy` are in the code-audit pod (`references/intake-provenance.md`, "Dependency
inventory"). Check `command -v` before scanning; a missing tool is handed back with its exact prerequisite
and the lost coverage named in the report.

Before matching anything to a CVE, record the scanner database age:

```bash
trivy version --format json > /workspace/recon/trivy-version.json
# inspect .VulnerabilityDB.UpdatedAt and .VulnerabilityDB.NextUpdate
```

A best-effort refresh first is fine when the pod has egress; if the update fails, fall back to the cached DB
instead of failing the scan. `--offline-scan` keeps per-package advisory lookups offline, and
`--list-all-pkgs` emits the package graph (`Relationship`, `DependsOn`) the attribution step needs:

```bash
trivy fs --scanners vuln --timeout 30m --offline-scan --list-all-pkgs \
  --format json --output /workspace/recon/trivy-sca.json /workspace/<name> \
  || trivy fs --scanners vuln --timeout 30m --offline-scan --skip-db-update --list-all-pkgs \
       --format json --output /workspace/recon/trivy-sca.json /workspace/<name>
```

Where `.VulnerabilityDB.UpdatedAt` predates the scan by several weeks or more, note it among the
assumptions on the dependency findings as a coverage limitation. A repository with dependencies that
yields zero vulnerabilities deserves suspicion: verify that the vulnerability database exists and that
lockfiles were identified before declaring it clean. Partial results from an outdated database still pass
that zero-result check, so the timestamp is the sole signal of staleness.

Name the missing low tail in the scan summary and work in severity order (critical and high before the
rest), so a truncated pass loses only the low-severity end. For every advisory the scanner returned, either
file it under a verdict or list it in the summary as not analysed; nothing matched may disappear silently,
and no unfinished analysis gets a guessed verdict or a `not_applicable` label.

The scanner matches upstream versions, over-reports on distribution backports and under-reports on
vendored copies; range and backport reading is `skill_ref('cve-research', 'version-matrix')` and
`skill_ref('cve-research', 'sources')`.

## The three verdicts, per CVE

Attach to each matched CVE both a verdict and the evidence behind it. The underlying question: **does the
vulnerable code execute in this codebase?** Three answers exist; there is no "unknown". Evaluate every advisory against its own affected functions and never borrow a verdict or
its supporting evidence for another CVE.

- **`reachable`** — the vulnerable code actually executes here: either the application, or a library it
  invokes for the application, calls the affected function, feature or mode. Cite the calling line
  as `file:line` and include the step 3 source-to-sink trace as evidence.
- **`not_reachable`** — the shipped program does load the package, yet the vulnerable code path for this
  CVE stays dead in this deployment. Evidence: record what you examined and why the path cannot fire — a
  complete search found nothing that calls the affected API; the sole call site sits behind a condition
  untrue here (a polyfill for a different runtime, a disabled flag, a command restricted to development);
  no code in the dependency chain's intermediate package references the affected API; the defect lies in a
  mode or option that no code here invokes; or the argument that triggers it is fixed in this code.
- **`not_applicable`** — this advisory cannot concern the codebase: no shipped code loads the package; it
  exists only as build, test or development tooling that the shipped artifact never runs; the installed
  release already carries the fix or is otherwise unaffected; the issue is limited to a platform this
  deployment does not target; or the only possible caller is opaque (a private bundle without source, a
  compiled blob) with no inspectable path reaching it. Evidence: state the searched scope
  and the negative result.

Of the steps below, the import check is the sole part that can be shared among a package's CVEs. Refrain
from writing "not exploitable": `reachable` is not an exploit, nor does `not_reachable` or
`not_applicable` establish safety, because dynamic `import()`, reflection and framework wiring escape
static search. Record what you examined.

## Attribute a transitive CVE to its direct dependency

With `--list-all-pkgs`, each `.Results[].Packages[]` entry carries `ID` (`name@version`), `Relationship`
(`direct`/`indirect`), and a `DependsOn` list holding the `ID`s it pulls in. For each indirect vulnerable package, walk
the `DependsOn` graph backwards to find every `direct` entry whose closure includes the vulnerable one. When the ecosystem's
lockfile gives trivy no graph, derive the chain with the package manager: `npm ls <pkg>`, `yarn why <pkg>`,
`go mod graph`, `mvn dependency:tree`. For pnpm or Python, check `command -v pnpm` / `command -v pipdeptree`
first and use `pnpm why <pkg>` / `pipdeptree --reverse -p <pkg>` when present; otherwise walk the lockfile
(`pnpm-lock.yaml`, or the Python lockfile/requirements set) to name the direct parent and note in the report
that automated attribution was unavailable. Should this with the lockfile fail as well, omit the chain fields instead of guessing.

Record in the finding: the direct dependency as `name@version` (if several pull it in, name the primary and
list the rest), the shortest chain joined with ` > ` (for example `express@4.18.1 > body-parser@1.20.0 >
qs@6.10.2`), and the repo-relative manifest path pinning the vulnerable version. For a direct vulnerable
dependency, leave the chain fields out.

Fix the problem in the **direct dependency**. State which direct dependency to raise to a release whose dependency
closure carries the fixed version, or the mechanism that forces resolution (`overrides` / `resolutions` /
`pnpm.overrides` / Maven `dependencyManagement` / a Gradle resolution strategy / `go mod edit`) — not
simply "upgrade <transitive package> to <fixed version>".

## The four-step usage analysis

1. **Import check.** Use `rg` or an AST pattern matching `import`/`require`/`from X import` to look for
   the vulnerable package's ecosystem import name (`PyYAML` → `yaml`) in application code, skipping
   lockfiles, vendored dependencies, `node_modules`, and build artefacts. For a **transitive** dependency,
   application code itself never imports it; instead, follow every chain that introduces it from the
   lockfile (for example `express > body-parser > qs`), inspecting the package immediately above the
   vulnerable one on each chain — read that package's jar for class references or check its installed sources. No import and
   no loading chain ⇒ `not_applicable`, citing the scope searched. Loaded ⇒ continue.
2. **Per-CVE affected-symbol check.** For each CVE, read its advisory (GHSA/NVD/OSV
   `affected[].ecosystem_specific.imports`, the advisory wording, or the fix commit where the wording is
   vague) to list the triggering functions, options, modes, and classes. Look for them in application code
   and in the parent of a transitive dependency (`rg -n` or an AST pattern; sibling CVEs can share
   a search with several patterns per package). If a complete search turns up no caller ⇒ `not_reachable`,
   naming the symbols searched along with what scope you covered. Finding a caller ⇒ step 3. If the flaw concerns code that runs on every use
   of the package (the parser that is the package's reason to exist), treat the import as the call site and
   go to step 3.
3. **Source-to-sink trace.** Begin at the sink line that invokes the affected function and work backwards,
   hop by hop, to the entry point from which the input arrives (CLI argument, HTTP route, config value,
   uploaded file, queue or webhook payload). Examine each intervening function; if an intermediate hop merely wraps
   another, follow it one level further rather than halting at the first caller. Inspect what actually
   arrives at that function: if the argument is a constant unable to hold the trigger pattern, a feature
   flag left off, a version gate at runtime, or a path only a development tool takes, the vulnerable code
   cannot run ⇒ `not_reachable`, citing that condition. Otherwise ⇒ `reachable`. Express the chain as
   `entry point -> intermediate call -> package call`. For every hop give a repo-relative `file:line` and
   state the evident controls (authentication, role checks, validation, size or type limits) and who
   controls the input. The verdict does not soften just because the source is trusted or operator-only: the code runs,
   so it is `reachable`; the trace says who can reach it.
4. **Go — `govulncheck` first when installed.** `skill_ref('code-audit-languages', 'lang-go')` names
   `govulncheck` as optional. When it is installed and the module's dependencies build,
   `govulncheck -format json ./... > /workspace/recon/govulncheck.json` builds an actual call graph: when a finding is
   backed by a call stack it is `reachable` and that call path becomes the trace; if the module is affected
   but no reachable symbol exists, the verdict is `not_reachable` provided application code imports it
   (cite both the tool result and the import), and `not_applicable` if nothing imports it. Should
   `govulncheck` fail on the module (build errors, missing dependencies), fall back to steps 1–3 rather
   than speculate. If the tool is absent, state that as a coverage gap.

## Report it

- Report each CVE separately with its verdict and the evidence above; do not batch several CVEs into one
  finding, and do not duplicate a `(CVE, package, manifest)` row across workspaces — two manifests in a
  monorepo are two findings, one per manifest.
- Put every usage site found in the finding with its repo-relative `file:line` and the line quoted from the
  file, plus the manifest line pinning the vulnerable version. For `not_applicable`, the manifest line is
  the only site.
- Fill package name, installed version, fixed version (empty only when no fix is published), ecosystem
  (lowercased: `npm`, `pypi`, `go`, `maven`, `rubygems`, `cargo`, `composer`, `nuget`) and manifest path.
- **The verdict is a code-path verdict, not a severity.** Report the CVE with the advisory's published
  score and do not suppress or downgrade it because the path is unreached. A contextual score derived from
  the trace must never serve to silently lower a CVE's rating while its analysis is unfinished.
