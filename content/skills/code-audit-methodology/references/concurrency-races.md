
# Code Audit Concurrency — Check-Then-Act, One-Time Tokens, Shared State, Races

Scope/ROE and severity caveats: see `code-audit-methodology`.

Find the interleaving an attacker controls, find what makes the check and the action atomic, and **measure on
a local instance inside a hard cap**. The database-level read-check-write race and idempotency live in
`references/business-logic-invariants.md`; this file covers in-process state, filesystem, caches and one-time
tokens. It never runs against a hosted instance: the finding is the broken invariant, shown at a safe scale.

## Scope

- Check-then-act, one-time tokens, in-process and multi-worker state, filesystem races, cross-request state leakage, cache keys
- Safe local proof of a race

## Part 2 — Concurrency

### 2.1 Find the check-then-act sites

A check and the action it authorizes are separated by an `await`, a query, an `if`, or a function call
that another request can interleave. Sweep:

```bash
rg -n --no-heading -i 'get_or_create|firstOrCreate|first_or_create|find_or_create_by|FirstOrCreate|updateOrCreate|\.exists\(\)|if not .*exist|ExistsAsync|already|used_at|redeemed|consumed|remaining|balance\s*[-+]?=|stock|quota|attempts\s*[<>]' \
  /workspace/<name> -g '!**/node_modules/**' -g '!**/vendor/**' -g '!**/test*/**'
```

Then, per hit, read for the bound that makes it atomic:

| Idiom | Atomic only when |
|---|---|
| `get_or_create`, `find_or_create_by`, `firstOrCreate`, `FirstOrCreate` | a **unique constraint/index** exists on the lookup columns and the unique-violation is handled; without it two requests create two rows |
| read balance → compare → write | one statement with the guard in the `WHERE` and the row count checked, or `SELECT ... FOR UPDATE` (Django `select_for_update`, Laravel `lockForUpdate`, JPA `@Lock(PESSIMISTIC_WRITE)`, Rails `lock!`), inside a transaction |
| optimistic locking | a version column is compared on every write (`@Version`, EF `[ConcurrencyCheck]`/`[Timestamp]`, Rails `lock_version`) **and** the concurrency exception is surfaced (`DbUpdateConcurrencyException` swallowed is a finding) |
| `@Transactional` / `transaction.atomic` | the isolation level is stated: the databases' defaults (READ COMMITTED on PostgreSQL, REPEATABLE READ on MySQL InnoDB) do not stop a lost update on a read-modify-write that holds no lock |

### 2.2 One-time tokens

Reset links, magic links, invite acceptance, email confirmation, MFA recovery codes, coupons: validation and
consumption in two statements lets two requests both pass. Safe forms: `UPDATE tokens SET used_at = now()
WHERE token = ? AND used_at IS NULL` and test the affected-row count; `DELETE ... RETURNING`; Redis `GETDEL`
or `SET NX`. A "consume" that deletes after the privileged action has run is the same bug.

### 2.3 In-process and multi-process state

- **Node is single-threaded but not atomic across `await`.** `if (!seen.has(id)) { await work(); seen.add(id) }`
  interleaves; check-then-act around any `await` is a race.
- **Python threads and `x += 1`.** The GIL does not make read-modify-write atomic (and free-threaded builds
  remove the cushion); module-level dicts/lists shared between requests need a lock.
- **Go.** Data races on shared maps and slices; `concurrent map writes` is a fatal, uncatchable crash from a
  request-reachable path (a DoS); `go test -race` and `go build -race` find the in-process variant
  mechanically (`skill_ref('code-audit-languages', 'lang-go')`).
- **Java.** Shared `HashMap` in a singleton bean, `SimpleDateFormat` as a static field, double-checked locking
  without `volatile`. **.NET:** a mutable `static Dictionary`, `HttpContext`/`DbContext` captured by a background task.
- **Multiple workers or replicas.** An in-memory rate limiter, nonce cache, one-time-token set, lockout counter
  or "already processed" set protects nothing when gunicorn/PM2/Kubernetes runs N copies; the state needs
  a shared store with an atomic operation. Read the production process manager config before rating.

### 2.4 Filesystem and symlink races

`exists`/`access`/`stat` followed by `open`/`write`; a resolved-path containment check followed by a later
open (a symlink swapped in the window); predictable temp names (`/tmp/<pid>`); `mkdir` then permission change.
The safe forms: `O_CREAT|O_EXCL` / `mkstemp` / `open(..., 'x')`, `O_NOFOLLOW`, operate on the descriptor
(`fstat`, `fchmod`). Reachable by an attacker only when the directory is attacker-writable (upload and tmp
directories, shared volumes): name that precondition (`skill_ref('code-audit-languages', 'lang-c-cpp')`, TOCTOU).

### 2.5 Cross-request state leakage and cache keys

- **Per-request data in per-process storage:** the current user in a module-level variable (Node `let
  currentUser`, a Go package variable, a Python global), a Django thread-local never cleared, a singleton
  service holding scoped data (ASP.NET singleton capturing a scoped service), a memoized query result
  not keyed by principal. Under concurrency one request reads another's identity.
- **Cache keys without the principal or tenant:** `@Cacheable` with a key of just the id, an HTTP cache that
  varies on nothing while the response depends on a cookie, a framework data cache keyed by a request
  parameter only. Next.js `use cache` advisories of this shape:
  `references/next-rsc-advisory-triage.md`.

### 2.6 Safe local proof of a race

Seeded state, parallel clients, the invariant read from the **database**, repeated runs:

```bash
# seed: coupon ONCE with 1 redemption available; two accounts; record the database state first
seq 1 30 | xargs -P 30 -I{} curl -sS -o /dev/null -w '%{http_code}\n' -b victim.jar \
  -X POST http://localhost:8000/coupon/redeem -d 'code=ONCE' | sort | uniq -c
# then read the invariant: SELECT count(*) FROM redemptions WHERE code='ONCE';   (expected 1)
```

- **Repeat 5-10 times** and report the hit rate, not one lucky run.
- **Negative control:** the same 30 requests issued one at a time yield exactly one success. **Positive control
  for the harness:** a seeded fixture handler with a known two-statement debit must double-spend under your
  parallel run; if it does not, the harness cannot conclude "clean".
- Widening the window with a `sleep` inserted between the check and the write in a **scratch copy** proves the
  logic is racy but is a `stand-in` in the PoC's fidelity statement (`references/poc-bar-sweep-recording.md`):
  say so, and still run the unmodified build.
- Local concurrency only. Racing a hosted instance, and single-packet or HTTP/2 timing techniques, belong to
  the live skill and its gates (`web-business-logic`, `skill_ref('web-business-logic', 'timing-race')`).
- **A kernel race repetition will not show** can be forced on a lab kernel you build: put an `mdelay()`, conditional
  on the test thread's name, at the access that opens the window. Proof is a different outcome under the forced
  order; control, the same test unforced or with the lock fixed. MAccConc finds the access and forces the order, but needs
  its author's patched kernel: ask for it with `gate_request(kind="operator")`.

## Calibration, caller-side evidence, impact, completion

- **Known-positive calibration.** Seed a fixture with a `get_or_create` with no unique index and a
  two-statement debit; confirm the sweeps list them and the measurement harness shows the effect.
- **Caller-side evidence.** The entry point and its authentication level, the code that performs the
  check-then-act (`file:line`), and every guard found on the path (lock, constraint, transaction isolation).
  The count of callers decides one finding or several (`references/poc-bar-sweep-recording.md`, cross-caller sweep).
- **Impact.** The invariant broken, by how much per run, and the precondition (a valid account, a single token).
- **Done** when every check-then-act hit is *atomic* (with the constraint named), *racy* (with a repeated-run
  result) or *not request-reachable*, and each negative has its harness control.

## Next steps

- Read-check-write inside the database, idempotency keys, money handling → `references/business-logic-invariants.md`
- Input bounds, algorithmic cost and amplification (Part 1) → `references/resource-exhaustion.md`
- Exploitation → `web-business-logic` (`skill_ref('web-business-logic', 'timing-race')`, `skill_ref('web-business-logic', 'limits-workflow')`)
