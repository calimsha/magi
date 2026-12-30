# Effect Proofs — From a Mechanism to a Demonstrated Effect

A mechanism is a defect you can point at (a missing check, a reachable evaluator). An effect is what it does to the
system. A finding needs both, and the report must say which one it has. Scope and gates stay as in `rules/core.md`.

## The three grades

| Grade | Meaning | Typical evidence |
|---|---|---|
| reached | The endpoint answered: the route exists and your session got to it. | A 200, or an error naming the object. |
| accepted | The request was taken: validation passed and the server acted on the input as a request. | A success message, a changed redirect, a different error than for bad input. |
| effect | What the flaw gives, shown against a control (`rules/core.md` §7). | The control lacks the value; the proof shows it. |

Record the grade the evidence supports, not the one the mechanism suggests. A page that answers is reached; a form
that says "saved" is accepted; only a control and a proof make an effect. With only reached or accepted, say "present,
effect not shown" and why (no test object, rule forbids the write).

## Read, change, read again

1. **Read** the object and keep that read as its own command and its own output file. The earlier read is the
   evidence that the marker was absent; folded into the same command as the change, it proves nothing.
2. **Change** it, once, with a recognisable marker (`proof-7f3a`, `421337`).
3. **Read again** through the path an ordinary user would use, and show the marker.

## Control, then read

For a flaw that reads what must stay closed (a file, another customer's record, the rows of an injected query):

1. **Control**: send the request without the flaw, as its own command with its own output, and change that one thing
   alone: no session or another account's, the plain value in place of the payload. It is refused, or answers without
   the marker. Another page, another object or a request that fails for its form shows nothing about the flaw.
2. **Proof**: send it with the flaw. The marker is one line of what must not be readable: as little as shows it.

Before each response, print the request line and the acting account label (`echo "== POST /orders/12 as tester-a"`)
so the file shows who sent what.

## An error on an unknown object is not a write

Posting to an id that does not exist and getting "not found" or a database error shows a lookup, and often a
*missing* ownership check, but nothing was written. A foreign-key error shows the statement ran and the row was
refused; a 500 shows a crash. None is an effect. Log them as reached or accepted, and look for the success path.

## Build your own test object first

Test effects on an object you created: your own account, order, record. Your brief's `ENVIRONMENT` lines say, per
business object type, whether the run can create one here
(`roles/handler.md` "What the environment lets you create"); what you learn of a type they do not settle goes on the
map the same way. Where one can be created, register it as a fixture (`record_fixture`, before it exists:
`rules/core.md` §2), create it, then run the three steps on it. Where creation is refused for the role you hold and
an accepted finding proves the missing right (it lets you grant yourself the right to create it), register the
object with `capability=<that finding's id>`: the use is decided once per finding (`rules/core.md` §2). Where the
environment cannot build one (the demo loads no template for it, no second account exists), say so in the finding
and leave the grade at accepted; do not substitute someone else's object.

## Bypass budget

A candidate that ends with no effect is either ruled out by a named control, an open proof gap, or a target block
handled under `rules/core.md` §1; the closure states, what does not rule a candidate out and negative controls are
`skill_ref('code-audit-methodology', 'closure-discipline')`. Do not record an unsettled gap as clean.

The budget below is for a target that answers normally and rejects the input on a validation or authorization path,
within the engagement's rate limit and permitted techniques:

- **Initial confirmation:** at least 3 distinct payload attempts before concluding a parameter is not injectable or
  not accepting the input. "Distinct" means different classes or positions, not the same request with cosmetic
  strings; three identical errors from the same check are one result (`rules/core.md` §9).
- **Trying past a filter:** when the application filters the input, a verdict of "defended" needs around ten
  attempts that differ in kind: encodings, alternative syntax, comment forms, another content type, a stored value
  read later, a second consumer of the same field. Count them and keep the responses as evidence.
- **Budget stop:** if a single candidate passes 10–12 meaningful tool calls without progress, stop and either script
  the loop or record the gap in the hand-back. For a service-impact (DoS) proof, keep the verification burst small (5–10 concurrent requests) and never
  scale up without operator approval (`skill_ref('web-injection-other', 'dos-misc')`).

Classify only after the attempts, through the closure states in `closure-discipline`, and put the attempts, the
control and the answer in the record.

## Recipes for evaluator and injection classes

- **In-band channel for a server-side evaluator.** When the evaluated result is not in the page, find where the
  server echoes something derived from input: a redirect `Location`, a response header, an error text, a
  validation message. Evaluate a harmless expression there (`7*191`) and look for `1337`.
- **A value one character at a time.** With no echo, ask a yes/no question through a count or a boolean: "is the
  first character of X greater than `m`", or "how many rows match". Two responses that differ in length, status or
  content are the channel. Establish a known-true and a known-false pair first; if they do not differ, stop.
  Read only a value you are allowed to read, and only enough characters to prove the channel (a few).
- **Inside a length or shape budget.** A field may cap length or allow only some characters. Shorten the proof to
  fit (a one-character function, an arithmetic form, a shorter name for a variable) and test the cap with a
  harmless string before the real one. If no form fits, say the budget blocks the proof.
- **XPath 1.0 compares strings as numbers.** With `<`, `>`, `<=`, `>=` both operands become numbers, so a string
  comparison never discriminates (it yields false for non-numbers). Use `=`, `starts-with()`, `contains()`,
  `substring()` and `string-length()` for characters; use `count()` for rows.
- **Server-side fetches: loopback name fails, public name works.** A fetcher that refuses `localhost` or
  `127.0.0.1` may still reach the server's own public host name, or the reverse. Try both, and the name the
  application itself uses; a difference in answers shows what the filter blocks. Test with a host you control or
  the target's own public name, never an internal address outside scope.

## Query-language injection: paired broaden/narrow controls

Fields used for search, filtering, selection and authorization are likely compiled into a query language (`JSONPath`, `JMESPath`, `XPath`, `LDAP`, OData `$filter`, Lucene-style search, Cypher, an application filter DSL). Before spraying quotes, NoSQL operators or wildcards at such a field, run a four-cell control matrix per candidate scalar.

1. Pick a value `V` matching at least one record, plus a value you know matches none; record the transport path and the record property it compares.
2. Hold everything else steady — the same session/credentials, method, page and sort order, and the other fields of the request. A nested request field (`filters.status`) still addresses the leaf record property (`@.status`) unless the response shows the object itself is nested.
3. Send each of the four expressions in the field itself, with `V` and the property substituted, no bare quotes or placeholders:
   - single-quote true: `V' || @.<property> == @.<property> || 'V`
   - single-quote false: `V' && @.<property> != @.<property> && 'V`
   - double-quote true: `V" || @.<property> == @.<property> || "V`
   - double-quote false: `V" && @.<property> != @.<property> && "V`
4. Compare returned object identities (not only counts or status): a structural injection usually makes the true cells broaden beyond the baseline and the false cells narrow to empty or a subset. Record all four transmitted values, status, count and identities.
5. Do not read an empty result as rejection: a predicate that is simply false and a parser error the server swallowed produce the same page. Run a second value, watch for a syntax error or a change in shape, and include a false control that parses cleanly. Seeing a parser error confirms your characters got as far as the grammar — it does not make the expression yours to control. Until a row has all four cells, or a named control shows the value never becomes part of the expression, leave it open rather than writing "exact match/safe".

Adapt the same true/false pair to the grammar the errors and behaviour reveal rather than spraying unrelated payloads:

| Grammar | Structural pieces to balance | Pair to compare |
|---|---|---|
| JSONPath | `$`, `@`, filter brackets, comparisons in quotes | build a valid comparison, swap in a predicate that holds and one that cannot, then restore the quoting and brackets at the end |
| JMESPath | filters, projections, backtick literals, pipes | altered filter/projection: broadened vs empty |
| XPath | steps, `and`/`or` predicates, literals in quotes | node-set predicate that is true vs one that is false |
| LDAP | parenthesized filter groups, `&`, `|`, `!`, wildcards | balanced groups: match-all vs match-none |
| OData `$filter` | `eq`, `ne`, `and`, `or`, single-quoted literals | true clause vs false clause with valid escaping |
| Lucene-like | quotes, clause fields, parentheses grouping, `AND`/`OR`/`NOT` | one escaped term matching broadly vs a clause that contradicts |
| Cypher | quoted values, `WHERE`, boolean operators, comments | tautological vs contradictory predicate |

Authorization predicates (tenant, owner, role, classification, visibility) are the highest-value sinks: show that the injected query hands back a record the principal's ordinary selector would not return, and note which object it was along with the protected field. An empty result or a changed count is not yet an authorization bypass; check whether the predicate also controls a write, export or downstream operation.

The same matrix applies wherever the value enters: query parameters or form bodies, headers, arguments in a GraphQL operation, a message over a WebSocket, or a value queued for a worker to use later. A dropdown rendered by the browser — or a fixed list of options — is client-side and carries no server-side guarantee.

## Safe proofs of code execution

Prove that the evaluator runs code, not that you can run a shell.

- **Arithmetic** in the evaluator's own syntax, with an unlikely product, and the product read back.
- **A type check or version read**: the language's own type name of a literal, or its version string.
- **An object that starts no process and touches no file** (a new empty list, a string built in memory).
- **A marker file** only where the rules of engagement allow a write, with a unique name in a directory you
  created, registered as a fixture before you write it, and read back.
- **Never a shell**, a reverse connection, a read of credentials or configuration, or a command that lists others'
  data. Stop at the first result that shows execution.

## Cleanup

Remove only the fixtures the run registered, each exactly as registered and after a dry run that shows what the
removal names. Never delete by pattern, by date, by a directory listing or by "everything that looks like a test".
An object that was never registered stays where it is: list it for the owner,
or ask for its removal with a `destructive` gate (`rules/core.md` §2).
