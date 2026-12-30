# What a type of business object lets its users do

An order that is made, approved and confirmed answers each request as it should, so no probe of an input reports it. What
opens the work is the type of the object (an order, a coupon, a member) and five questions, the same for every type.

## The five questions

Sort them by reading alone, as each account and as nobody; nothing is sent that changes a record.

| Question | Asks | Applies when |
|---|---|---|
| `rights` | who may create, read, change and delete one: its owner, another account of the role, another role, nobody | a request names one, or makes one, and not everybody is meant to |
| `server-values` | does a field the server sets (a price, a status, an owner) take the value a caller sends | a read of one shows a field that its forms and scripts do not send |
| `steps` | what a step does when it is skipped, repeated or sent twice at once | it has a status, or one request works on what another left |
| `amounts` | what zero, a negative and a huge number do | a request takes a price, a quantity, a balance or a limit |
| `one-use` | does a value that is good once work again | it is, or takes, a coupon, a code, an invitation |

The marks stand here:

| Where | What it shows |
|---|---|
| The inputs tables of the runs as an account, `q="POST"` | the requests that change something; several on one path (`/orders/new`, `/orders/{n}/cancel`) are steps of one type |
| `access.tsv`, the accounts and nobody compared (`skill_ref('web-recon', 'input-tables')` § access.tsv) | who reads what: `owner's` is another's record, and `refused` on every line of a place answers its reading, never its change. A difference the brief or the pages give a role is by design |
| A list or a page of an object with a status (`draft`, `open`, `approved`) | the states, and which step leads from one to the next. A step a page does not offer is still a step: its request stands on the page of an object in another state, or in a script |
| Terms, help, news and the text beside a form | the rules, in the application's own words: once a customer, up to an amount, after an approval, before a date, by whom |

Write one block for the type in a file under `evidence/`: its requests and who may make each, its states, the rules with the
page that states each, and each question with the mark that makes it apply or what rules it out. A question that a lead, a
finding or a dead end of the host already works for the type is left out, and the block names that record. Then record
one lead for the type (`rules/core.md` §7), of topic `operation` and with no `site`: the claim names the type, the questions
left and the rules you doubt, `saw` names the file. Answer the step with those questions' names; with none left there is no
lead, and the answer is the empty list.

## Working one

The lead's session works the questions its claim names on objects it made itself: each is registered first and its creation
asked for (`rules/core.md` §2). A record the run did not make is read, never changed: a question that needs such a change asks
its own `state-change` gate, which names that `object`, and is left when it is not approved.

1. Take one object through its steps as intended, and write down each answer and the state read back after it. This is the
   control.
2. Break one rule at a time, each on a fresh object, and read the state back as the owner after every request.

| Question | Try |
|---|---|
| `rights` | the other account, the other role and nobody each read, change and delete your object, and make the step that is not theirs (`skill_ref('web-authz', 'access-control')`) |
| `server-values` | the request that makes or changes one, with the omitted field added (`references/validation-integrity.md`); then a value changed after the step that checked it |
| `steps` | a later step without the one before it, from a state whose page does not offer it; a step made twice; the operation stopped midway: what stays credited, held or usable (`references/limits-workflow.md`). Two at once only for a rule that held in turn (`references/timing-race.md`) |
| `amounts` | zero, a negative, a huge number, and one just over a stated limit: does it go through without what the limit calls for |
| `one-use` | the value again on the same object, on the next one and by the other account (`references/limits-workflow.md`) |

The state read back decides, never the status of the answer: a page may say yes and change nothing, or say no and have done it.

A rule that breaks is a finding of its own; go on with the other questions. The lead ends with a dead end whose
`failure_signature` names each question and what was tried on it, the ones left untried with the reason (a change the gate
refused, a step only another role can make): that text is what the report's "Not tested" shows.
