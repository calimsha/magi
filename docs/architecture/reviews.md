# Reviews and findings

A finding is a claim a worker records about a target. A review decides what the claim is worth: a reviewer session reads the draft and the output that is meant to prove it, and answers accept, revise or reject. The reviewer comes from another model family than the author's unless the operator allows otherwise. A review that reaches no verdict never counts as an acceptance; its subject stays owed for a later pass, or is settled as UNREVIEWED.

![From a lead to the report: written up, its proof looked up, reviewed, a second opinion, the operator's word](../images/finding.svg)

The same code runs four kinds of review: of a row's finding drafts, of an accepted high or critical finding (the confirmation), of the coverage verdict a row is about to close with (the verdict review), and of each document of close-out.

## Findings and severity

A finding is one root cause on one host. Its text is a draft the worker writes in the pod under `/workspace/findings/`, and `record_finding` refuses a record that names no draft, no severity or no root cause, or whose evidence is no file of the pod's evidence directory. The addresses recorded for one machine are one host here, whichever of them have a row. When a live target runs source code that the engagement also audits, both count as the same host here, so a flaw found in the code and then shown on the running application is one finding.

A later draft of the same flaw does not open a second finding. It is the same flaw when, on that host, it declares the finding's root cause or its fix site. The ledger then files the draft under the finding, in one of two ways:

- as an *entry point*, `F-n.e1`, when it is on the same host or repository and at the same fix site as a draft already there: another page or route into the same broken place;
- as an *instance*, `F-n.1`, otherwise: the same root cause at another place of the code, for example.

Five callers of one vulnerable helper are therefore one finding with entry points. An instance and an entry point each have their own draft, proof and review.

A reviewer can correct this filing. Accepting a draft with `duplicate_of` makes it an instance of the finding named. `detach` takes an instance or an entry point off its finding, and its draft becomes a pending finding of its own. The first acceptance of a flaw that the host already holds accepted is refused unless it names that finding, so two reviews running side by side cannot accept one flaw twice.

The author's record gives the first rating. A finding's severity is the highest among its own draft and the instances and entry points a review has accepted. After the first record only a review or the operator rates a draft: an accept may carry a new severity, and a confirmation can only lower it. The finding's severity also moves when an instance is accepted, detached or merged, since the highest may then be another one.

*In the code:* `state/fold/findings.py` (`same_flaw`, `_new_id`, `_occurrence`, `_merge`, `verdict_refusal`, `accepted_twin`, `_rollup`), `state/tracks.py` (`finding_host`, `handler_host`), `mcp/tools_ledger.py` (`_finding_tool`), `content/roles/reviewer.md`; ADR-0016 defines the finding, ADR-0015 the severity rule of a code audit.

## Leads

A lead is a claim that still owes its proof. The operator adds one with `lead add` or imports the accepted findings of another engagement as leads; a session records what it could not settle with `record_lead`; the planner hands one on from what the ledger holds. A session may record 40 leads in all and the planner 20 for one host, those that have since ended included, while the operator has no limit. A lead that names a site already recorded on the host is refused.

Two sessions can ask the same question in other words, so the author of a lead is first shown what is open beside it. When the target has open leads on the same subject, `record_lead` and the planner's `lead` record nothing yet and answer with the five newest: the id, the row that owes it, whether a session is at work there, and the claim. The subject is the lead's topic on a host, where `other` counts as none, and the class it is for or the file of its site on a repository, where the planner names no class and only the file is compared. The author decides. If one of them asks the question, the lead is left out; if not, the same call with the ids in `apart` records it, and the ledger keeps which leads were read. The operator's leads are recorded at once.

A lead is kept in the same table as the findings, under the review state `lead`, but it is not a finding. No reviewer judges it, and it enters no finding count, chain or document as one. The debrief and the views list leads apart.

It becomes a finding when a worker records the same flaw with a proof the harness has checked. The record takes the lead's id, and from then on the finding is reviewed like any other. The checked proof is needed whatever the severity: a record that matches a lead without one is refused.

Every lead owes an answer. Besides a finding, that is an attempt under the lead's id that achieved it or exhausted it, a dead end without a condition that names it, or a ruling that rules it out. Until it has one, the row that owes it does not close as covered. On a host, a lead is worked on a row of its own ([`tracks.md`](tracks.md#a-hosts-rows)); on a repository it goes to the audit surface that recorded it, or to the surface of the class it names. While no such surface is open, the repository's own row holds it.

An import copies the title, severity, root cause, fix site, affected place and preconditions of a finding, and none of its files. A finding whose text looks like a secret, or names an evidence file or a credential, is left out whole, and so is one that no row of this engagement stands for.

*In the code:* `state/leads.py`, `state/picks.py` (`leads`), `state/facets.py` (`owing`, `settled`, `proves`), `state/fold/findings.py` (`claimed_lead`, `_proven`, `_address`, `_cap_refusal`), `mcp/proofcheck.py` (`lead_refusal`), `mcp/leadcheck.py` (`alike`, `asked_first`), `commands/ops.py` (`_findings_import`, `_lead_add`); ADR-0023.

## Versions

A review judges a version of a draft: its content at one moment, known by its hash. When a handler session ends, however it ends, the coordinator reads the row's drafts from the pod, records any content it has not seen as a new version, and copies it to a directory under `reviews/` that is named by the hash. The reviewer reads that copy. The handler can therefore go on editing its draft while the review runs, and neither writes the other's file.

A version owes a review once a hand-back names its draft. A draft that no hand-back named still gets one if its finding is pending when the row is finished. What is owed is read from the ledger at each pass, so a restart loses none of it.

A verdict counts for the version the reviewer was given and for no other. A draft rewritten meanwhile is a later version, which owes a review of its own; for a finding's own draft, the reviewer of that one is shown the earlier verdict. When a draft is accepted, the copy is promoted, with the review written after it, never the draft as it stands by then.

Each version also records who wrote it: the bindings of the handler sessions that ran on the row since the last reading, or of the scouts on a picked host's row, and any other model that served them. A session that hands back a draft it did not change counts as a writer too.

*In the code:* `coordinator/reviews.py` (`Reviews.sweep`, `_see`, `_wrote`, `record_verdict`, `recall_unreviewed`, `copy_key`), `state/fold/findings.py` (`_draft_version`, `_judge_version`).

## The reviewer dispatch

Each pass starts the reviews that rows owe, at most 4 at a time. A review is a task of its own beside the row's handler. The pass builds the assignment, the task runs the reviewer sessions and returns their verdicts, and a later pass records them. The task itself writes nothing to the ledger.

One review covers one part of what the row owes: up to `roles.reviewer.max_drafts_per_session` drafts (5 by default), with the row's coverage verdict beside the last of them where that verdict is reviewed; or, when no draft is left, findings to confirm. A row that still owes something is reviewed again at a later pass.

Reviews hold up very little. The row's next stage starts at once, and the row may close with its drafts still under review; only the verdict review keeps a row open. No review starts once the run is stopping or finishing, outside the hours the rules of engagement allow, or while the spend holds the run ([`run.md`](run.md#while-it-ticks)); it then stays owed. Close-out's own reviews are the exception to the finish and the spend.

Promotion copies the accepted version into the engagement's `findings/` directory. Where the target owner gates secrets, the text is searched first for anything that looks like a secret and for the values of the registered credentials that the coordinator can read. A blocked promotion is journaled for the operator with its reason; the finding stays accepted and its file stays in the pod. Close-out tries again for each finding's own draft and for those of its instances and entry points, whose review block then names the rating without the reviewer's words.

*In the code:* `coordinator/reviews.py` (`Reviews._start`, `_assign`, `_next`, `ended`, `_take`, `promote`, `promote_accepted`), `coordinator/review_dispatch.py` (`walk`, `Subject`, `Assignment`), `coordinator/admission.py` (`refusal`), `state/holds.py` (`REFUSES`).

## Authors and families

A reviewer's model family must differ from every author's. Who the authors are depends on what is reviewed:

| Review | Authors whose families are excluded |
|---|---|
| a row's drafts | the writers of the versions under review |
| a confirmation | the writers of the draft, the session that recorded the finding, and each reviewer whose accept its rating rests on |
| a document of close-out | the reporters of every recorded round of it, and for a rendered view also everyone who recorded report text the ledger holds |

A handler session that hands the same version back while its review runs joins the authors, and a verdict from its family is then not recorded. `coordinator.reviewer_exclude_author_family: false` turns the exclusion off for every review, and the operator can lift it for one ([No family left](#no-family-left)). The bindings of the reviewer chain therefore need more families than a review excludes ([`../models.md`](../models.md)).

*In the code:* `coordinator/policy.py` (`author_families`, `second_opinion_chain`), `coordinator/reviews.py` (`Reviews._authors`, `_joined`), `coordinator/closeout.py` (`_authors`, `_text_writers`).

## Sessions

A review has two attempts. The first reviewer session runs on the first usable binding of the chain; if it brings no verdict that counts, a second runs on another binding. After that the subject is settled UNREVIEWED: nobody judged it and it is not accepted. A finding draft left so is reviewed again by the next run. If the chain runs out of bindings while author families are excluded, the operator is asked instead.

Which verdicts count depends on how the session ended. In every review, a session in which another model than the binding's answered even one call counts for nothing. Beyond that:

- The verdicts on finding drafts count one by one, even from a session that a limit cut short, but not from one whose model refused, answered nothing or was refused by billing.
- The verdict on a row's coverage counts only from a session that finished and judged every draft it was given.
- The verdicts of a confirmation or of a document's review count only from a session that finished.

A review that judged some of its drafts leaves the others owed. One that settles UNREVIEWED settles every draft the row owed when it was assigned, including those left over for a next session.

Three endings are not failed attempts of a row's review: the infrastructure failed, the operator stopped the run, or the run would start no reviewer. The review then stays owed. When a review cannot even be prepared or recorded, because the pod does not answer for instance, it is tried again at a later pass, and a second failure in a row settles it UNREVIEWED; a confirmation is then given up and the first review stands. A review that holds a coverage verdict is not settled that way: it is tried again after 15 and after 30 seconds, then held for the operator.

*In the code:* `coordinator/review_dispatch.py` (`ATTEMPTS`, `walk`, `_kept`, `_conclusive`), `coordinator/reviews.py` (`Reviews.MAX_DISPATCH_ERRORS`, `BACKOFF`, `_failed`, `_not_run`, `_unreviewed`), `runtime/ending.py` (`Ending.stopped`, `WorkResult.served_verified`).

## Revise stage

A `revise` sends the draft back to the row's handler with the reviewer's note. The coordinator keeps one note per draft file, and all the notes of a row are worked in one handler stage, the revise stage. The drafts its hand-back names are then reviewed again. A finding takes at most 2 revisions from its reviewers, 1 in the `ctf` mode; after that the reviewer has to accept or reject.

If a handler session of the row is running when a revise or a reject is recorded, it is also shown the review at its next tool result, in a block marked `[review feedback]`. A session that reads it and names the corrected draft in its hand-back has answered the note, and no revise stage follows for it. The block is not an order of the operator's, and it releases no hold.

A revise stage is about a text, not about the target. It opens no CVE stage and does not count as a stage without progress. The attempt ceiling, the spawn breaker and the stall hold do not stop it.

## The operator's word

A review's accept is the last word of the reviewers, not of the operator. On a live run or an ended one he can change what became of an accepted finding in two ways, each with his reason, and each recorded as the verdict it amounts to.

`finding rate` accepts the same version again at the severity he names. It takes a finding, or an instance or entry point its review holds. The rating belongs to that version: a confirmation, or a review that comes back to the same text after its proof changed, keeps it, and only a later version of the draft is rated by its own review. The first reviewer stays the one named, so the confirmation of a high or critical finding is still held outside his family, and a confirmation given before is owed again. A severity the proof floor covers needs a checked proof, as it does from a reviewer. The rating stands on the proof the command read: if the finding was recorded with another one by then, it is refused.

`finding send-back` is a `revise` of the accepted version. The accept, the confirmation and the promotion are withdrawn, and the row works its revise stage and has the draft reviewed as after any other `revise`: an open row when the order of its steps comes to it, a finished one in place, a picked host's by a new scout. The session that runs meanwhile is not told; one that hands the same text back unasked has it reviewed with the operator's note as its earlier verdict. A later version of the draft may be under review at that moment. Its reviewer read nothing of the note, so the verdict is not recorded, and the version is reviewed again with the note in the brief. The cap on rounds bounds the reviewers alone. It does not refuse the operator, but his round counts, so the reviewer who comes next may have to accept or reject. An instance or an entry point has no such state and is not sent back.

The receipt says when the draft is worked. Once a run drains or closes out it starts no handler, so the next run works it. On a row that a gate holds, or a finished one whose last session the operator cancelled, nothing starts until he reopens it.

What was already written follows at once where it can. The promoted draft states the new severity. The promoted draft of a finding sent back, and every document of an earlier close-out that may report the finding, open with a `NOT CURRENT` banner until a close-out writes them again. A close-out that is at work gives the same banner to what it publishes. It compares what the ledger said of the findings when a document was written, for a view when it was rendered, with what it says once the file is there.

*In the code:* `commands/ops.py` (`_finding_rate`, `_finding_send_back`, `_worked_when`, `_overtaken`), `coordinator/reviews.py` (`Reviews._rated`, `_sent_back`), `coordinator/closeout.py` (`_ratings`, `_overtake`), `engagement/deliverables.py` (`naming`, `rewrite`), `state/fold/findings.py` (`rerated`, `revise_capped`, `Drafts.rated`, the `withdraws` stamp), `coordinator/owed.py` (`lost_revisions`, `revising_findings`, `waived`).

## Finished rows

A finished row whose draft is sent back runs its revise stage once no review of the row is owed or running, and the row stays finished. The row of a host the operator picked has no handler, so there the row opens again for its scout ([`tracks.md`](tracks.md#a-picked-host)), unless the operator has set it aside.

*In the code:* `coordinator/stages.py` (`revise_stage`, `brake`), `coordinator/owed.py` (`KINDS`), `coordinator/reviews.py` (`Reviews.record_verdict`), `coordinator/inbox.py` (`verdict_feedback`, `SessionInbox.answered`), `state/fold/findings.py` (`revise_capped`), `state/modes.py` (`ModeFacts`).

## Confirmation

A finding whose own draft is accepted at high or critical owes a second review, by a reviewer of a third family: neither an author's nor the first reviewer's. Where an instance or an entry point is rated as high as the finding, the rating rests on that accept too, and its reviewer's family is left out as well. Instances and entry points owe none. The confirmation is due once the row owes no other review.

The confirmer reads the same version. Its accept leaves the first review in place, records the confirmer beside it, and sets the lower of the two ratings, unless the operator rated that version. Anything else it answers is a `revise`, which spends one of the finding's rounds; the review that follows is a first review again.

Findings of a row that exclude the same families are confirmed together, five at most. The bindings come from `roles.confirmer` when it is configured, else from the reviewer chain. The session is a reviewer's in every other respect.

A confirmation never asks the operator. When none can be had, because no other family is left or both attempts failed, the finding stays accepted on its first review, a journal line says so, and the debrief marks it `unconfirmed`.

*In the code:* `state/findings.py` (`unconfirmed`, `rated_by`, `confirmation_word`), `state/fold/findings.py` (`confirmation_refusal`, `_confirm`), `coordinator/reviews.py` (`Reviews._confirmations`, `_unconfirmed`), `coordinator/policy.py` (`second_opinion_chain`); ADR-0020.

## Claim check

A proof is *checked* when the harness has found the marker the worker cited in the output the worker cited. That shows the output exists, not that it supports the claim. The claim check closes the gap inside the ordinary review: whoever accepts a draft with a checked proof must say what the output shows, and the ledger refuses the accept otherwise.

The reviewer reads the cited output and answers `claim: supported`, or `claim: overstated` with two corrections: `shown`, the grade the output does support, and `observed`, one sentence that says what is seen in it. There is no answer for a proof that supports nothing, since such a draft is to be revised or rejected. A later review can lower the grade further but never raise it.

An accept is bound to the proof the reviewer was shown. The coordinator reads the proof's file again when the draft is assigned, when the accept is recorded and when close-out starts. If the file changed, the proof is no longer checked, the accept is withdrawn, and the draft owes a review. The same happens when the worker cites another proof. A pod that does not answer, or that no longer holds the file, changes nothing.

*In the code:* `mcp/tools_ledger.py` (`verdict`, `_claim_check`), `coordinator/reviews.py` (`Reviews.proof_held`, `hold_proofs`, `record_verdict`), `state/fold/findings.py` (`claim_refusal`, `proof_binding`, `_withdraw`); ADR-0021.

## Verdict review

On a pentest, an external surface, a code audit and a bug bounty, a row does not close on its handler's word alone. A hand-back can carry a coverage verdict, such as `clean`. Once the row's work is done, a reviewer reads what was tried, what is still open and the last hand-back, and accepts or rejects that verdict. An accept closes the row. A reject clears the verdict, records the reason for the handler's next session, and leaves the row open.

The review is bound to the hand-back that carried the verdict. If a later hand-back carries another, the earlier review neither judges it nor closes the row on it.

A verdict nobody could review stands in one case only: the operator denied the family gate that named its hand-back. A denial that named another hand-back leaves the row open, and the next review of it asks again. In every other case the row stays open and the review is held for the operator; this run does not start it again, and the next one does.

*In the code:* `coordinator/stages.py` (`close_settled`), `coordinator/owed.py` (`verdict_owed`, the `review` and `close` steps), `coordinator/reviews.py` (`Reviews._verdict_on_row`, `_unreviewed`, `_hold`), `state/fold/coverage.py` (`review`, `_review_current`), `order.steps` in `content/work/`; ADR-0019.

## Deliverable review

At close-out each document a reporter wrote is reviewed, and so is each rendered view that prints a reporter's text. The internal ledger document and the inventory have no author and no review. A document has two rounds: it is written and reviewed, and if it is sent back it is rewritten and reviewed once more. The second reviewer is told the defects the first recorded. The bindings come from `roles.deliverable` when it is configured, and each limit that role sets replaces the reviewer's.

The outcome decides how the document ships:

| Outcome | What is promoted |
|---|---|
| accepted | the text that was accepted |
| sent back in its last round | the last text, under a `NOT ACCEPTED` banner |
| no verdict (UNREVIEWED) | the last text, under an `UNREVIEWED DRAFT` banner that gives the reason |
| never written | nothing, unless an earlier round accepted a text, which then ships |
| holds an internal name, in a document for a client | nothing: the outcome is `refused`, and the log and the debrief name what was found |
| holds a secret, or cannot be read from the pod | nothing, and the run ends `stopped` |

A document that a reporter left unwritten when it finished counts as sent back; one whose reporter did not finish is left UNREVIEWED. There is one exception: a bug bounty report its reporter finished without attempting leaves the set, and the index lists its finding in the appendix ([`run.md`](run.md#bug-bounty-reports)).

Between a document's acceptance and its promotion the ledger may move on. A view that would now read differently then ships as the text that was accepted, under an `ACCEPTED, NOT CURRENT` banner. If its findings would also be numbered differently, it ships as rendered now, as an unreviewed draft, because its old numbers would point at the wrong findings.

*In the code:* `coordinator/closeout.py` (`ROUNDS`, `_track`, `_judge`, `_appendix`, `_stale`, `_promote_one`, `_refusals`), `engagement/deliverables.py` (`Doc.reviewed`, `held`), `config/defaults.py` (`with_limits_of`); ADR-0024.

## No family left

When the chain runs out of usable reviewers outside the authors' families before the two attempts are made, the review waits behind an `operator` gate of kind `family`. Approving it lets a reviewer of the author's family judge, for this review only, with two attempts of its own. Denying it settles the review UNREVIEWED. The answer covers the families the gate named; if the authors change, the operator is asked again. A confirmation opens no such gate.

An attended run goes on with its other work while the gate is open, and only close-out waits for the answer. An unattended run pauses at it ([`gates.md`](gates.md#unattended)) or, once the goals are met or the operator has said `finish`, ends `stopped` before close-out starts. The next run then takes the answer.

The review of a document is asked about inside close-out. There an unattended run does not wait: it promotes the document UNREVIEWED and ends `stopped`. How a gate is asked, decided and told is in [`gates.md`](gates.md).

*In the code:* `coordinator/gate_kinds.py` (`family_gate`), `coordinator/review_dispatch.py` (`asked`, `review`, `_decided`), `coordinator/reviews.py` (`Reviews._gate`), `coordinator/closeout.py` (`_await_target_gates`).

## Operator cancel

The operator cancels a review by its worker key, `reviewer:<row>` or `reviewer:deliverable:<document>`; the row's own name cancels its handler instead. A cancelled review is not tried on another binding. The verdicts already given on a row's drafts are recorded, the rest stays owed, this run starts that row's review no more, and it stops before close-out. A document whose review is cancelled is promoted UNREVIEWED, and the run ends `stopped`.

*In the code:* `coordinator/review_dispatch.py` (`Result.CANCELLED`), `coordinator/reviews.py` (`Reviews.cancelled`, `held_why`), `coordinator/closeout.py` (`_close_end`).

*Read next:* [`stages.md`](stages.md), [`ledger.md`](ledger.md).
