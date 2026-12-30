# Reproducing an audit's findings on a live target

The accepted findings of the audit of this target's source code, each with its root cause, fix site and preconditions,
are read with `row_read("source-findings")`; the stages the audit kept for this target, each with its objective and stop,
with `row_read("kept-live")`. Work each kept stage that the findings and your row's notes do not show as done. Reach each
finding's entry point and prove it with the least intrusive request that shows the flaw.

Record each live reproduction with record_finding giving that finding's root_cause and fix_site exactly and the page or
route it went through in `affected`: the first is filed as that finding's instance on this target, each further one
through another page as that instance's entry point, never a new finding. One whose preconditions need a login waits for
a provided credential: with none provided, it is an access you lack (`rules/core.md` §7). One that does not reproduce: record what
was tried and why it is unreachable here.
