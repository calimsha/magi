
# Code Audit Framework Modelling — Teaching the Analyser What an Entry Point Is

Operator-provisioned tools used here: check `command -v codeql`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5).
For unavailable CodeQL analysis, continue Semgrep/manual review and record its limits.

Scope/ROE and severity caveats: see `code-audit-methodology`.

Every command here runs against a local tree and touches nothing
external. The tree-walking ones are long-runners — run them as `job_start` jobs with
output to a log file, then `job_wait` and read the log (`rules/core.md` §4).

## Scope

- Diagnosing whether a stock pack models the target framework
- Writing a CodeQL library: sources, sinks, barriers, framework-native sink classes
- **Stored data as a source** — the second-order pass, and what it costs
- Whether a protected-setting guard agrees with the reader or writer it protects
- Packaging (`qlpack.yml`), running a pack, the semgrep-level alternative and **the known-positive calibration harness** → `references/model-packaging-calibration.md`

## Step 0: find out whether you are modelled

Do this before anything else. Build a database, then ask the analyser how many *sources* it
found — not how many findings.

```bash
# job_start: codeql database create /workspace/recon/db \
#   --language=python --source-root=/workspace/<name> \
#   --threads=0 --ram=16384   (output: /workspace/tmp/dbbuild.log via job_tail/job_wait)
```

Then a query whose only job is to count the source set:

```ql
import python
import semmle.python.dataflow.new.RemoteFlowSources

from RemoteFlowSource s
select s, s.getSourceType()
```

- **Non-empty** — the framework is modelled. Run the stock security pack, triage per
  `references/taint-triage.md`, and add custom sinks only where the stock sink set is
  visibly short of the framework's own dangerous operations.
- **Empty, or implausibly small** — the taint graph is disconnected. Every injection
  query will return zero, and that zero means *nothing was connected*, not *nothing was
  wrong*. Do not report a clean; model the framework.

Record the answer as a component fact:

```
record_map(components=[{"component": "<path>",
           "facts": ["stock CodeQL source coverage=zero RemoteFlowSource; framework unmodelled, custom model required|codeql query run"],
           "confidence": "high"}])
```

Do the same for sinks: a pack that models `os.system` but not the framework's own evaluator, query builder or
template escape hatch returns zero on the classes the framework most likely gets wrong.

## The three things a model declares

A framework model is usually one `.qll` file with three kinds of declaration.

### Sources — where attacker data enters

Find the framework's route/handler declaration and lift it into the analyser's own
"this is a request handler" concept. In CodeQL for Python, extending
`Http::Server::RequestHandler::Range` makes *every parameter of the handler* a remote
flow source: declare the decorator once, get the source set.

```ql
/** Holds if `dec` is the framework's route decorator call, e.g. `@route(...)`. */
predicate isRouteDecorator(Call dec) { /* match the call target by name/qualifier */ }

/**
 * A controller endpoint: a method carrying the framework's route decorator.
 * Implementing RequestHandler::Range makes every routed parameter attacker-controlled.
 */
class RouteHandler extends Http::Server::RequestHandler::Range {
  RouteHandler() { exists(Call dec | isRouteDecorator(dec) and dec = this.getADecorator()) }

  /** Every parameter except `self` carries attacker-controlled data. */
  override Parameter getARoutedParameter() {
    result = this.getArg(_) and result.getName() != "self"
  }

  /** Keep the decorator reachable so queries can inspect auth=/type=. */
  Call getRouteDecorator() { ... }

  /** The declared auth level, e.g. "public", "none", "user". */
  string getAuthLevel() { ... }

  predicate isUnauthenticated() { this.getAuthLevel() in ["public", "none"] }
}
```

Expose the **declared auth level** from the model; it drives the triage ranking.

**Be precise about what is tainted.** The params bag is attacker-controlled; the ORM environment, database
cursor and session store on the same request object are server state. Modelling the whole object as a source
floods the results with false paths.

**Stored data is a source: the second-order pass.** A model sourced from "the request" cannot find a bug where
the request only *writes*: the input lands in a column, cache entry or queue payload and a later handler reads
it into a query, template or shell.

So declare a **second source set** and re-run the same sink queries against it: ORM reads
(`objects.get/filter`, `find/findOne`, `Repository.find*`, raw `SELECT` result access),
cache reads (`cache.get`, Redis `GET`/`HGETALL`, memoization), queue payload
deserialization at the consumer, config and feature-flag reads an admin or tenant can
write, and file reads from any directory an upload handler can write to.

**Same sinks, different sources, second pass.** In CodeQL, a second `TaintTracking::Configuration` over the same
sink classes; in semgrep, the same rule with `pattern-sources` swapped.

Check for sanitization at the wrong lifecycle stage (escaped on render rather than on store, so an export
job, PDF generator or admin email template gets the raw value). This pass is the only way to reach a sink whose sole caller is a background job
(`references/entrypoints-async-operational.md`). Most stored data is server-written, so it over-approximates
hard: apply a partition before reading anything (`references/taint-triage.md`).

### Sinks — where it becomes dangerous

Two kinds; the second matters more.

**Generic sinks the pack already knows about** — extend the analyser's existing sink
concept and you inherit every stock query that uses it. Modelling the framework's
sandboxed evaluator as `CodeExecution::Range` means the stock code-injection query
starts finding it, with no new query written:

```ql
class FrameworkEval extends CodeExecution::Range, DataFlow::CallCfgNode {
  FrameworkEval() {
    this = evaluatorModule().getMember(["eval_expr", "const_eval", "render_expr"]).getACall()
  }
  override DataFlow::Node getCode() { result = this.getArg(0) }
}
```

**Framework-native sink classes, which no generic taxonomy contains.** A stock pack structurally cannot
produce these. The pattern: *a structured value the application accepts from outside and compiles into
something executable.*
Call it a **structured-filter sink**: an object (not a string, so no injection query looks at it; not code, so
no code-execution query looks at it) compiled into a query, policy decision or traversal. Control over the
*structure* lets an attacker choose fields and operators, including traversal into relations the access rules
confine them to. Instances: a query document built from request JSON, a GraphQL filter argument, a search
DSL, a rules engine's condition tree, an ORM filter expression, a policy document.

Model it as its own sink and **partition by how much control the attacker has**:

```ql
class StructuredFilterSink extends DataFlow::MethodCallNode {
  StructuredFilterSink() { this.getMethodName() in ["find", "find_all", "count"] }
  DataFlow::Node getFilter() { result = this.getArg(0) }

  /**
   * Holds if the filter is written as a literal list/dict at the call site — the
   * attacker controls a VALUE inside a structure the developer fixed, not the
   * structure itself. Far weaker, and usually not a finding.
   */
  predicate hasLiteralStructure() { ... }
}
```

The query then reports the two classes distinctly:

```ql
where
  Flow::flowPath(source, sink) and sink.getNode() = s.getFilter() and
  (
    s.hasLiteralStructure() and structure = "a VALUE inside a literal filter"
    or
    not s.hasLiteralStructure() and structure = "the FULL filter structure"
  )
```

**Do not over-constrain the receiver.** In a dynamically typed ORM the receiver often cannot be resolved to a
class; match on method name plus argument shape and accept some over-approximation. Say so in a comment.

### Barriers — where it stops being dangerous

Without barriers a model reports every path that flows through the escaping function,
and the results are noise. Model the framework's escape/sanitize calls as taint
barriers — and model its "trusted HTML" wrapper as the *sink*:

```ql
/** An escaping call — the escape/sanitize helper and any alias the framework re-exports. */
class EscapeCall extends DataFlow::CallCfgNode { ... }

/**
 * A trusted-markup construction. The template engine auto-escapes on output, so the
 * only way to get raw HTML out is to wrap the value as already-trusted — which makes
 * the wrapper, not the output, the sink.
 */
class TrustedMarkupConstruction extends DataFlow::CallCfgNode { ... }
```

## Does the guard agree with the writer

A barrier or a protected-setting guard (a list of names a caller may not set, a check
before a config write) is defined by what it compares, and the code it protects compares
something else.

- **Reading step.** For every guard of a protected setting, read the guard and the reader
  or writer it protects side by side, and compare how each treats the key: case folding,
  canonical form (separators, whitespace, normalisation, aliases, a prefix or a path
  form), and encoding (percent, Unicode, quoting). Any value the writer resolves to the
  protected setting that the guard does not match is a bypass.
- **Control.** Where the spine puts the proof, write the protected setting through the guard's own
  spelling (refused: the negative control) and through each differing spelling; the
  effect on the reader is the evidence.

## Next steps

- Turning a big result set into a shortlist → `references/taint-triage.md`
- The declaration forms to model, per language → the `code-audit-languages` reference for the stack
- Packaging and running the model, the semgrep alternative, and the calibration harness that gates it → `references/model-packaging-calibration.md`
- Proving a survivor is real → `references/dynamic-verification.md`
- Mapping the enforcement points a structured-filter or authz sink slips past → `references/authz-mechanism-mapping.md`
- Getting the tree and the database built in the first place → `references/intake-provenance.md`
- The framework model or its known-positive harness is an engineering job beyond an inline edit (several declaration forms, a second-order pass, a semgrep rule set) → the handler hands it to a `generator` helper with the framework, the declaration forms found and this reference; it writes `recon/ql-<name>/` and `recon/ql-<name>-knownpositive/` and reports planted/fired/controls-silent. An uncalibrated model comes back as a dead end, not a deliverable.
