# Code Audit Entry Points — Async and Operational Surfaces

Scope/ROE and severity caveats: see `code-audit-methodology`.

Handlers with **no caller and therefore no principal** (queue consumer, scheduled job, webhook
receiver, actuator endpoint). They run under the worker's own identity, usually broader than whoever put the
work there. The question: **whose authority is this running under, and who could put this message, record or
trigger here.**

## Scope

- Queue consumers and event handlers: the confused-deputy shape, redelivery, dead-letter replay
- Webhook receivers: verification ordering, and which bytes the signature covers
- Scheduled jobs
- Operational surfaces the route census structurally misses (actuator, pprof, health, metrics)
- Admin and CLI commands

Every surface here is declared outside the route table (a decorator the analyser does not model, a YAML
schedule, a broker topic binding, a **dependency's own initializer**), so the inventory is built by hand; the
second-order source set in `references/framework-modeling.md` covers queue payloads and the rows a job reads.

## Queue consumers and event handlers

**The worker is a confused deputy.** The publisher had some principal; the consumer has
the worker's service credentials, its database connection, and usually no tenant scope.
Read it asking which of the API's checks it re-does and which it inherits by assumption.

**Who can publish.** Find producers by topic name, not by reading the consumer. If any
route can cause a publish with attacker-influenced fields, the consumer is transitively an
unauthenticated entry point and should be recorded as one.

**Whether the payload is trusted as authority.** The high-yield shape: a message field
*is* the authorization decision or the money. `markPaid(msg.orderId, msg.amount)` trusts
the amount instead of re-deriving it from the payment record; an envelope `tenant_id`
selects the scope instead of being checked against it.
→ `references/business-logic-invariants.md`

**Whether tenant and state rules are re-enforced.** The API rejects `shipped → pending`;
the consumer calls the model directly and does not. Compare the consumer's write path
against the API's for the same entity — two implementations, and the divergence is the
finding.

**Redelivery and replay.** At-least-once is the broker default, so every consumer must be
idempotent whether or not anyone designed it to be. Check whether the event id is stored
and consumed atomically with the state change, or in a separate statement a retry can
interleave with. → `references/business-logic-invariants.md`

**Dead-letter queues.** A DLQ holds already-failed messages, usually with a console that
lets an operator edit and re-drive them — a path that frequently skips the original
publish's validation and runs with the worker's authority. Ask who can reach it and
whether re-drive re-validates.

**Deserialization of the payload.** The message body is untrusted input reaching a
deserializer — pickle, `ObjectInputStream`, `Marshal`, `TypeNameHandling`.
→ `web-injection-deserialization`, and the `code-audit-languages` reference for the stack

```bash
rg -n --no-heading \
  '@(shared_)?task|@app\.task|@KafkaListener|@JmsListener|@RabbitListener|@SqsListener' \
  /workspace/<name> -g '!**/vendor/**' -g '!**/node_modules/**'
rg -n --no-heading \
  'perform_async|ActiveJob|include Sidekiq|Bull\(|new Worker\(|consume\(|subscribe\(|on_message' \
  /workspace/<name> -g '!**/vendor/**' -g '!**/node_modules/**'
```

## Webhook receivers

An unauthenticated public route; its security rests on signature verification.

**Ordering is a bypass** (`references/authz-mechanism-mapping.md`).
Find where verification sits relative to the first thing with an effect. A handler that
parses JSON and looks up the order *then* verifies has already run a parser and a query on
unauthenticated input; one that upserts first has already written.

**Which bytes the signature covers.** The signature is over the raw body. A framework that
parses first and hands the handler a dict forces a re-serialize to verify, and
re-serialization is not byte-identical (key order, unicode escaping, float formatting).
Grep for whether the raw body is retained — `request.get_data()`, `req.rawBody`,
`@RequestBody byte[]`, `ctx.Request.Body` read before model binding.

**Comparison and window.** Non-constant-time compare (`==` on the digest rather than
`hmac.compare_digest`/`MessageDigest.isEqual`/`crypto.timingSafeEqual`), and no timestamp
or nonce, so a captured request replays forever.

**The unverified sibling** — the highest-yield check here. Grep for *other* routes reaching
the same handler: a legacy `/webhook/v1`, a debug `/webhooks/test`, a route registered by a
second blueprint. One of them commonly skips the verification decorator.
→ the cross-caller sweep in `references/poc-bar-sweep-recording.md`

## Scheduled jobs

Three questions:

It runs as a service principal with no request context, so authorization inside it is absent or hand-rolled
(a second implementation of the policy in `authz-mechanism-mapping.md`'s table).

It reads state an attacker wrote, so it is a second-order consumer: run that pass
(`references/framework-modeling.md`) and check whether the job's sinks are in it.

And a job *also* invokable from a route — a "run now" button, a `/tasks/run` handler a
cloud scheduler pokes — is an ordinary HTTP entry point. Record the trigger route's auth,
not the job's.

```bash
rg -n --no-heading '@scheduled|@Scheduled|cron|CronTrigger|celerybeat|schedule\.every|sidekiq-cron' \
  /workspace/<name> -g '!**/vendor/**' -g '!**/node_modules/**'
```

## Operational surfaces

Actuator, `/debug/pprof`, health, metrics, debug toolbars belong in a census file because **they are not
declared in the application's route table**: `spring-boot-starter-actuator` registers them,
`import _ "net/http/pprof"` registers handlers on `DefaultServeMux`, a debug toolbar registers when `DEBUG`
is truthy. Grep the dependency manifest and the imports:

```bash
rg -n --no-heading 'actuator|management\.endpoints|net/http/pprof|_ "net/http/pprof"' \
  /workspace/<name>
rg -n --no-heading 'DEBUG\s*=\s*(True|true|1)|APP_DEBUG|debug_toolbar|Whoops' \
  /workspace/<name> --glob '!**/test*/**'
```

Record which sit on the application's port rather than a separate management port, and
which are state-changing rather than read-only (`/actuator/shutdown`, POST to
`/actuator/env`, heap dump, `/debug/pprof/profile` as a resource sink). What they *leak* is
`web-recon`'s subject; the finding here is that the census missed them.

## Admin and CLI commands

One question: is the command reachable from anything other than a shell? A management
command a route, consumer or job can invoke with caller-influenced arguments is an entry
point, and its argument reaches `subprocess`/`Runtime.exec` shapes more often than a route
parameter does. A command only ever run by an operator with a shell is local privilege and
usually out of scope — say so rather than inventorying them all.

## Recording it

Rows in the same entry-point inventory as the HTTP routes, with the same four fields
(`references/intake-provenance.md`). The declared-auth column carries the *trigger's*
authority — for a consumer, whoever can publish to the topic; for a job, the service
principal:

```
record_map(components=[{"component": "<module/path>", "language": "python", "component_kind": "consumer",
           "entrypoints": ["queue:order-paid|<module>/tasks/billing.py:41|worker service principal; any producer on the topic|msg.amount trusted as the charge authority"],
           "source": "<your scope_item>", "confidence": "high"}])
```

State the exhaustiveness claim too ("these are the only three consumers that write to the orders table"),
from enumerating producers and consumers per topic, not sampling.

## Next steps

- The other half of the non-HTTP census, where a caller *is* present → `references/entrypoints-rpc-realtime.md`
- Wiring stored data and queue payloads in as sources → `references/framework-modeling.md`, then `references/taint-triage.md` to partition the result
- Payload-as-authority, replay and idempotency as invariants → `references/business-logic-invariants.md`
- The policy a consumer re-implements or skips → `references/authz-mechanism-mapping.md`
- Proving a consumer path locally, and sweeping the other writers → `references/dynamic-verification.md`, `references/poc-bar-sweep-recording.md`
- Broker credentials and who can publish from CI → `cicd-methodology`
- Exploiting a confirmed class → `web-injection-deserialization`, `web-business-logic`, and the rest of the `web-*` family
