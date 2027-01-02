# Run properties

A run property says how a run should go: close-out ends it, a decision reaches its session while it still matters, the
money and the operator's attention go to the work. Each property below has a number and, but for RP-29, an
**invariant**, a check that reads the ledger and reports every place where the property does not hold.

`magi state invariants` prints the readings of a finished run or of one still running, and the debrief lists the
invariants that found something. A breach fails nothing. It is evidence for the operator, located by ledger positions
and by the row, host or worker it is on.

Beside its breaches an invariant prints figures over the whole run. The figures of one run are what the next is compared
with. Some properties have figures only and no breach: their row says "measured", and the operator judges the number.

An invariant compares records and judges no text's meaning. What the ledger cannot settle is counted apart under a word
of its own, such as `pending`, `ambiguous`, `unknown` or `unrecorded`, and is neither a breach nor a zero. The
commonest cause is the clock: a record's time holds whole seconds, so the order of a session's start and a record of
the same second is often unknown.

These words recur in the tables:

- A **stage** is one objective of a row, with a stop condition. A **stage aside** is one outside the row's own plan, such
  as the revision of a draft or a stage for owed records, and is not counted as one of the row's stages.
- A **part** is the stretch of a session from its start or resume to its next return, such as a hand-back, a park at a
  gate or an error.
- A **work call** is a tool call that does the row's work. A part **does work** when it makes two or more. Two is a
  chosen threshold.
- A **facet** is a thing a row must settle, such as a declared step or a lead.
- A row is **set aside after failed sessions** when the coordinator puts it off by itself and every session since the
  row's last hand-back or park ended with neither.

*In the code:* `state/invariants.py` (`INVARIANTS`, `recorded`, `read`, `render`), `state/store.py`
(`EventStore.replay`), `cli/state_cmd.py` (`state_invariants`), `coordinator/closeout.py` (`write_debrief`),
`tests/test_run_invariants.py`.

## A run's end

Close-out begins when the first reporter session starts.

| Id | Property | Invariant | What the check cannot tell |
|---|---|---|---|
| RP-1 | No handler session starts once close-out has begun. | `close-out-terminal` | A start in the same second as the reporter's is ambiguous. A handler that starts because the operator reopened a row after close-out is a breach too. |
| RP-2 | No close-out begins while a row stands set aside after failed sessions. | `close-out-over-failed-row` | Every reporter's start is read as the beginning of a close-out, though one close-out may start several. A set-aside that began or ended in that same second is ambiguous. |
| RP-3 | No row is set aside for a session that failed for no fault of the work's. | `failure-not-charged` | The cause is read as the harness recorded it with the return, a wrong one too. A return that names none is counted as `unrecorded_returns`. |

## Sessions and stages

Sessions are grouped by the stage they work. Where no start of the row recorded which stage it began, the text of the
objective stands in for it, so two stages with the same text count as one. The figures say how many were grouped so.

| Id | Property | Invariant | What the check cannot tell |
|---|---|---|---|
| RP-4 | One fresh session at most works a stage; later parts resume it. | `stage-started-once` | A second session is a breach even when the first had no room left, which RP-19 counts. |
| RP-5 | A stage takes few fresh sessions, measured as fresh sessions per stage, with the reason each was fresh and the number of resumed parts. | `fresh-sessions-per-stage` | A start that records no reason is counted as `unrecorded`. Fresh sessions of stages aside are counted apart. |
| RP-6 | Every part that does not end in an error does work. | `parts-do-work` | A session resumed only to read a decision may make fewer than two work calls, and is then a breach. A part cut by a restart has no count of its calls and is counted apart. The `parts` figure counts every part, errors and parks included, so the breaches over the parts are no measure of how much was worked. |
| RP-7 | No session's hand-back is refused. | `hand-back-accepted` | Refusals are counted per session, without their time. |
| RP-8 | No session is cut in the middle of a turn, by the context ceiling or by the turn's time limit. | `no-mid-turn-cut` | A wrap-up turn that runs out of time leaves the same mark and is a breach too. |

## Decisions

A gate's decision is over when its gate closes: a session read the decision, or the decision was no longer needed.

| Id | Property | Invariant | What the check cannot tell |
|---|---|---|---|
| RP-9 | A decision of the gate policy is over within ten seconds. | `policy-decision-prompt` | Ten seconds is a chosen threshold. A decision younger than that at the last record is `pending`. A question asked again before anyone was told the first answer is a breach. |
| RP-10 | No decision arrives too late to be of use: another part of the row began without it, and the part that at last read it did no work. | `delivery-not-stale` | The other part may be a stage aside, which had no use for the decision. Where the work of the part that read it is unknown, the decision is counted and not reported. |
| RP-35 | No session is told a decision while the run holds it back: after a stop or the operator's finish, outside the testing window, or past the spend ceiling. | `no-decision-under-a-hold` | A read is recorded after the text reached the session. When the hold may have begun in between, the read is listed as `unplaced` and is no breach. |
| RP-36 | One gate at most holds a row, and no session starts on the row until that gate is decided or closed. | `one-hold-a-row` | Only handler sessions are read: the ledger does not record a scout's start. |

## The planner, the operator and the spend

The run **advances** when an attempt achieves or advances its facet, or when a worker records a finding or a credential.

| Id | Property | Invariant | What the check cannot tell |
|---|---|---|---|
| RP-11 | Every turn of the planner's session gives a directive. | `planner-turn-yields` | A turn that only answers the operator well is a breach too. |
| RP-12 | The operator has to act seldom, measured as the operator's records by channel: messages to the planner, steers, gate decisions, settings changed once the work had begun, reopened facets, and everything else under `commands`. | `operator-actions` | `commands` is what the other channels leave over, not the number of commands typed. A setting changed before the work began is in no channel. The coordinator's own journal lines for the operator are counted apart, outside the total. |
| RP-13 | Review and reporting take a modest share of the spend, measured as their cost, the run's cost and the share. | `review-share` | The cost is the recorded one, which for a subscription is the list-price equivalent. |
| RP-14 | The run does not go long without an advance, measured as the longest stretch between two advances and what was spent in it. | `advance-stretch` | The time before the first advance and after the last is not measured. |

## Knowledge

| Id | Property | Invariant | What the check cannot tell |
|---|---|---|---|
| RP-15 | Skill material that a steer attaches is opened by a session of the row after the steer. | `material-opened` | The ledger does not say when a session opened a page, so one opened by a session already running at the steer is ambiguous. A name that could mean two pages is `unresolved`. |
| RP-16 | No host holds one fact under two names. | `one-key-per-fact` | Only spellings are compared: names that differ in case, spaces, dashes or underscores. Two words for one fact are not found, and two URL paths that differ in case are reported although they are two facts. |

## Starts and the planner's reading

When a row's stage has ended, the planner may read the record before the row starts again. The start then records what
that reading came to, why its session is fresh or resumed, and who asked for the stage. A stage the hand-back named does
not wait for the reading, outside `supervised` mode, and records none when it started first.

| Id | Property | Invariant | What the check cannot tell |
|---|---|---|---|
| RP-17 | A row's next stage waits for the planner's reading of the last one, unless the hand-back named it. | `start-follows-reading` | It breaches when the wait ran out. A run in which no planner directs has no breach. Starts that did not wait are counted as `unrecorded`, with those of ledgers that record no reading. |
| RP-18 | Every fresh session records why it is fresh. | `fresh-for-a-reason` | Whether the reason was the right one is not checked. |
| RP-19 | A stage keeps its session while there is room, measured as the sessions that were fresh because the stage's binding changed or its session was too full, over the stages begun. | `stage-keeps-session` | Only the recorded reason is read. |
| RP-20 | A turn of the planner's reads something that is still open. | `turn-reads-a-batch` | A breach is a turn that read only hand-backs, each of which its row had already acted on when the turn started. A stage the hand-back named may start before a turn that is held up, and that turn is a breach although it can still steer the session. Turns that read anything else are not judged. |

## Facets

| Id | Property | Invariant | What the check cannot tell |
|---|---|---|---|
| RP-21 | No facet is left open or waiting when the run has ended. It also measures the stages that worked a facet and recorded nothing on it, and how long a "does not apply" waited for its ruling. | `facets-disposed` | No open facet is reported while the run goes on. A facet reopened after the run ended is a breach. |
| RP-22 | The coordinator closes no row as covered while a facet that must be settled is open or waiting. | `no-close-over-owed-facets` | The store refuses such a close already, so a breach means a fault in the store. Closes by the operator are counted apart. |
| RP-23 | A stage the planner writes in place of another names the facets it is for. | `replaced-stage-names-facets` | It is read when the stage starts. One that never starts is not checked. |
| RP-24 | The planner's directives stay within their bounds. A breach is one of three things: the coordinator closed as covered a row whose facets were all ruled out, which is the operator's to close; the planner wrote a stage in answer to a record that a newer one had replaced; or a start followed the planner's queue or stage while no planner directed. | `directive-bounds` | A standing order or a rank that was followed while no planner directed leaves no record. |

## Steers, limits and the context

| Id | Property | Invariant | What the check cannot tell |
|---|---|---|---|
| RP-25 | A steer of the planner's or the harness's ends with the stage it was written for: it was read, or it is recorded as lapsed. | `steer-lives-with-stage` | Only stages that end at a hand-back are checked. |
| RP-26 | A limit names where it comes from, measured as the standing orders by author, the planner's orders the operator lifted, and the planner's limits by their source. | `limits-by-source` | A restriction written into the text of a steer or an objective is not found. |
| RP-27 | A wrap-up turn, the last turn a session gets, ends in a hand-back. | `wrap-up-hands-back` | A wrap-up turn that was interrupted is counted apart. |
| RP-28 | No row that could be worked waits long, measured as the longest time a row had nothing in course before its next stage began, and the rows still waiting at the last record. | `eligible-rows-served` | A wait during which a gate of the row stood open is counted apart. A wait for an account, for the scope order, for a free handler slot or for the row's first look is not told from any other. |
| RP-29 | A brief holds what its stage needs. | — | No invariant checks it: the ledger does not record the size of a first message's parts, or which section a session looked up later. |

## Research, accounts and the cost of the method

| Id | Property | Invariant | What the check cannot tell |
|---|---|---|---|
| RP-30 | Every product with an exact version is researched, and once. It also measures the lookups per product, the repeated ones, and the time to the first. | `products-researched` | Only products that a facet names are read: one that is only on the map is not found. A product whose row is still open while the run goes on is `pending`. |
| RP-31 | Every helper that was booked has an end when the run ends. | `bookings-end` | A booking left open over several run ends is reported once. |
| RP-37 | Every start of a handler has one return, and every return has a start. | `starts-returned` | A start still open is counted, and is a breach only once the run has ended. |
| RP-38 | When the run has ended, a row that is closed with a verdict or was cancelled holds no session whose work in the pod was not cleared, and no listener but one that a tunnel of other rows listens on. | `ended-rows-hold-nothing` | It reads the record of the clearing, not the pod. The cause may be a pod that could not be asked, a process that would not end or a run that was killed. |
| RP-32 | Every user of a credential is recorded as a typed account. | `accounts-typed` | A name the store could not read as one account stays untyped and is a breach. |
| RP-33 | A CVE that a row exploited, or found it is not vulnerable to, is not put to that row again. | `cve-not-staged-again` | A CVE settled on another row of the host, or only ruled out, is not read. |
| RP-34 | The checklists cost little beside the work, measured as the facets closed per `record_answer` call and the spend of the stages started for open facets. | `method-cost` | Only recorded or refused calls are counted, not one that failed otherwise. |
