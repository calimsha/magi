
# Code Audit Framework Modelling — Packaging, Running, the Semgrep Alternative, and the Calibration Harness

Scope/ROE and severity caveats: see `code-audit-methodology`.

The second half of `references/framework-modeling.md`, entered once the sources, sinks and
barriers are drafted there. Every command here runs against a local tree and touches nothing external. The
tree-walking ones are long-runners — run them as `job_start` jobs with output to a log file, then `job_wait`
and read the log (`rules/core.md` §4). If `codeql` is missing (`command -v codeql`), hand back its exact
prerequisite and continue with Semgrep and manual review, recording the limits.

## Scope

- Packaging: `qlpack.yml`, running a pack, batching queries
- The semgrep-level alternative, and when it is the right tool
- **The known-positive calibration harness**

## Packaging and running

```yaml
# /workspace/recon/ql-<name>/qlpack.yml
name: local/<name>-model
version: 0.0.1
library: false
dependencies:
  codeql/python-all: "*"
```

Queries live beside the `.qll` and `import <Name>`. Run one:

```bash
# job_start: codeql query run q.ql --database=/workspace/recon/db \
#   --additional-packs=/workspace/recon/ql-<name> --threads=4 \
#   --output=/workspace/tmp/q.bqrs   (output: /workspace/tmp/q.log via job_tail/job_wait)
codeql bqrs decode /workspace/tmp/q.bqrs --format=csv     # instant; plain exec is fine
```

Batch them into one combined CSV with the rule name in column one, **skipping the inventory queries** (those
listing sources or endpoints):

```bash
#!/bin/bash
DB="$1"; OUT="$2"; QLDIR="${3:-/workspace/recon/ql-<name>}"
: > "$OUT"
for q in "$QLDIR"/*.ql; do
  n=$(basename "$q" .ql)
  case "$n" in *Sources|*Endpoints) continue;; esac
  codeql query run "$q" --database="$DB" --additional-packs="$QLDIR" \
      --output="/workspace/tmp/_$n.bqrs" --threads=4 >/dev/null 2>>"$OUT.err" \
    && codeql bqrs decode "/workspace/tmp/_$n.bqrs" --format=csv 2>>"$OUT.err" \
       | tail -n +2 | sed "s/^/\"$n\",/" >> "$OUT"
done
echo "ROWS=$(wc -l < "$OUT")"
```

Query metadata: `@kind path-problem` gives the full source→sink trace; `@id` and `@tags` group results per
rule; `@security-severity` is what a SARIF consumer sorts on.

## The semgrep alternative

Semgrep is the right tool when the pattern is **syntactic and local** (a dangerous call with a literal
argument, a field declared with a particular option, a decorator present or absent): no database build,
seconds to run.

```yaml
rules:
  - id: framework-field-with-groups
    languages: [python]
    message: field restricted by groups= — check whether the restriction is enforced on read
    severity: INFO
    pattern: fields.$T(..., groups="...", ...)
```

Use it for inventory-style questions ("every field declared with a group restriction", "every route with no
auth argument") and **check semgrep before hand-rolling an AST walk**. Use CodeQL when the question is
**interprocedural**; semgrep's taint mode is shallow and anything crossing module boundaries wants CodeQL.

## The calibration harness

**Never run a model on the real tree first.** Build a small file with planted positives *and* negative
controls, build a database from just that file, and require every positive to fire and every control to stay
silent.

```bash
mkdir -p /workspace/recon/ql-<name>-knownpositive/src
cat > /workspace/recon/ql-<name>-knownpositive/src/controller.py <<'FIXTURE'
from framework import route, db, model, eval_expr, trusted, escape

class C:
    # --- positives: each must be reported, by the query it was written for ---
    @route('/p1', auth='public')
    def sqli(self, q):         db.execute("SELECT * FROM t WHERE a='%s'" % q)
    @route('/p2', auth='public')
    def code(self, q):         eval(q)
    @route('/p3', auth='public')
    def sandbox(self, q):      eval_expr(q)
    @route('/p4', auth='public')
    def xss(self, q):          return trusted(q)
    @route('/p5', auth='public')
    def filter_full(self, f):  return model('m').find(f)
    @route('/p6', auth='public')
    def filter_literal(self, v):
                               return model('m').find([('name', '=', v)])

    # --- second-order: the write and the read are different handlers ---
    @route('/p7', auth='public')
    def store(self, note):     model('m').create({'note': note})   # request only writes
    @route('/p8', auth='user')
    def render(self, rid):     return trusted(model('m').get(rid).note)  # read -> sink

    # --- negative controls: each must stay SILENT ---
    @route('/n1', auth='user')
    def escaped(self, q):      return trusted(escape(q))         # barrier works
    @route('/n2', auth='user')
    def parameterised(self, q): db.execute("SELECT * FROM t WHERE a=%s", (q,))
    def not_a_route(self, q):  eval(q)                           # no decorator: no source
    @route('/n3', auth='user')
    def constant(self):        return model('m').find([('active', '=', True)])
    @route('/n4', auth='user')
    def server_written(self, rid):
                               return trusted(model('m').get(rid).created_at)
                               # field no handler ever writes: second-order must stay quiet
FIXTURE
# job_start: codeql database create /workspace/recon/ql-<name>-knownpositive/db \
#   --language=python --source-root=/workspace/recon/ql-<name>-knownpositive/src
#   (read /workspace/tmp/kp.log via job_tail/job_wait)
```

Then run the whole pack against it and read the result table by hand. The bar:

- **Every planted positive fires, in the query you intended.** A case caught by the wrong rule is a modelling
  error.
- **Every negative control is silent.** A barrier that does not suppress, or a non-routed function that still
  counts as a source, means the model over-reports.
- **The structure partition is right.** `/p5` classifies as full-structure and `/p6` as value-in-a-literal.
- **The second-order pass connects `/p7` to `/p8`, and `/n4` stays silent.** These fail independently: no
  `/p7`→`/p8` path means the stored-data source set is not wired to the sinks, so every second-order zero is
  meaningless; a hit on `/n4` means the source set is "every field read" rather than "every field a handler
  writes".

Record the outcome (planted count, fired count, controls silent) as a component fact before running on the
real tree. **Re-run the harness whenever the model changes.**

## What to expect on the real tree

A calibrated model on a mature codebase mostly returns zeros: each is now reportable as a
decisive negative. A rule with a long result list dominated by the weak structure class and a few genuine
candidates is normal, not a sign the model is broken.

## Next steps

- The sources, sinks and barriers to package, and the guard-versus-writer check → `references/framework-modeling.md`
- Turning a big result set into a shortlist → `references/taint-triage.md`
- Proving a survivor is real → `references/dynamic-verification.md`
- The model or its known-positive harness is an engineering job beyond an inline edit → the `generator` hand-off in `references/framework-modeling.md`, "Next steps"
