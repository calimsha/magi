# Authorised Offline Audit — Scope, the Crack Gate, Running, Evidence, Reporting

Format work: `references/hash-identification.md`; attack plans:
`references/attack-budgets.md`.

## In scope or not

Cracking is a technique on material the engagement is entitled to hold. Answer from the brief and the rules of
engagement first:

| Hash or protected file | Verdict |
|---|---|
| From the in-scope host or domain you reached through the engagement (shadow, SAM/NTDS, a roast of an in-scope account, a service's stored hash, an encrypted file or key found on it) | In scope; the gate decides |
| A captured handshake or challenge response from an in-scope network (`skill_ref('wireless-methodology', 'wifi-recon-enterprise')`) | In scope; the gate decides |
| Your own test account's hash on a bug bounty program, to show weak hashing | In scope; one account, the weakness shown, no other user |
| Other users' hashes from a bug-bounty application (a SQL injection dump, an exposed backup) | Never cracked. Prove the exposure with one record and stop: a bounty pays for impact on your own accounts, not recovered third-party passwords (`skill_ref('bugbounty-methodology', 'impact-first-prioritisation')`) |
| Hashes in a breach corpus or paste on an OSINT engagement | Never cracked: credential validity is assessed, not recovered (`skill_ref('osint-methodology', 'breach-credential-exposure')`) |
| A hash from a host or domain outside `scope.in`, or one the brief does not name | Out of scope: record the existence and stop; an unknown destination is a `scope` question |
| A source-audit repository's hard-coded hash | Cracking is the operator's call; report the weak hashing from the code |

A hash found does not carry the right to crack it; when the kind of work is unclear, ask.

## Before the gate: what `tried` must hold

The gate is refused when `tried` is empty. Settle and record, for your target:

- the local configuration files, scripts, environment, shell history and application configs read, and the
  secrets or lack of them they showed;
- the credential stores checked (browser and application stores, keychains, vault files, key files without a
  passphrase, cached credentials) and the foothold facts recorded (`record_map foothold.<check>=…`);
- a recovered password already tried on the host's and domain's other accounts, where policy and the lockout risk
  allow (`roles/handler.md`);
- what you did not check and why.

A plaintext found by these steps is reuse, which needs no cracking. The gate is for what is left.

## The gate request

```
gate_request(kind="crack",
  target="<the hash or hash file as it will stand in the command: /workspace/evidence/ntds-hashes.txt>",
  tried="<what you read and checked first, and what it showed>",
  next_step="<the exact command, the mode, the lists/rules/masks, the --runtime cap, why this attack>")
```

Then follow its reply (`rules/core.md` §2). The operator alone decides, in every mode; no auto-approval or planner decision covers it. What he decided
in advance, a word list the rules of engagement name, needs no gate (`SKILL.md`, step 5). An approval covers cracking that target, as often as the approved command runs; another hash file or a wider attack
than `next_step` described (new rule set, longer mask, bigger list) is a new gate. A denial bars that target;
hand back what the operator can do instead (their own rig, a different foothold route).

## Running the job

- A job, not a foreground command (`rules/core.md` §4). Leave the tool's status on the job's own output, with neither
  `--quiet` nor a redirection: the harness reads there whether the run went through all its guesses and how far it came
  (`--status --status-timer 60` for hashcat, `--progress-every=60` for John).
- Keep results out of the user-level default locations (a shared default potfile carries plaintexts between
  engagements): `--potfile-path /workspace/evidence/<name>.potfile`, `-o /workspace/evidence/<name>.cracked
  --outfile-format 1,2` (hash and plaintext), `--session <name>`, `--runtime <seconds>` at the plan's cap.
- One command at a time; stop on the plan's stop rule (`references/attack-budgets.md`). Cracks already in
  the potfile are read with `--show`; `--left` lists what is still uncracked; neither needs a gate.
- No GPU or too slow: measure with `hashcat -b -m <mode>`, say so in the hand-back, and offer the hash file for
  the operator's hardware.
- A job that hits its runtime without a crack is a result: "not recovered within <plan>".

## Evidence and secret handling

- Hash files, potfiles and cracked outputs are evidence files under `/workspace/evidence/` (`rules/core.md` §7/§8).
  The hand-back and every document a client or platform reads name the file and carry counts, never a plaintext.
- A recovered credential is `record_cred` with its evidence reference; using it anywhere is `cred-use`
  (`rules/core.md` §2) and the harness refuses it until decided.
- Do not paste a hash, a plaintext, a ticket blob or a key into a chat, a ticket, an issue or an online service.
  Sending a hash to an online cracking service discloses it to a third party; only the operator decides that.
- A private key or archive recovered open (passphrase cracked) stays in evidence; its use is gated as any credential.
- Plaintexts of third-party personal accounts (employees' personal reuse) are recorded as existence and count.

## A strong algorithm at a weak cost

**Assumption:** bcrypt, scrypt, Argon2 or PBKDF2 in the store means offline guessing is infeasible. The cost
parameters set the price, and they sit in the hash line.

**Signal:** small `m=` or `t=`, a low bcrypt cost, a store whose old hashes were never rehashed. **Where:** the
dump, the application's hashing call, a KeePass database's KDF settings, `ENCRYPT_METHOD` in `/etc/login.defs` and
the `pam_unix` line of the PAM stack.

**Test** (no gate, nothing cracked): read `$argon2id$v=19$m=…,t=…,p=…`, `$2b$<cost>$`, `SCRYPT:N:r:p:` and
compare with OWASP's minimums:
Argon2id 19 MiB, t=2, p=1; scrypt N=2^17, r=8, p=1; bcrypt cost 10; PBKDF2-HMAC-SHA256 600,000 iterations.
`hashcat -b -m <mode>` gives this hardware's rate at the module's own default cost: scale it to the line's.

**Proof:** a policy finding, that the stored values are cheaper to attack than current guidance.
**Not it:** a mode existing for the format; a legacy line for a disabled account.
**Siblings:** bcrypt reads only the first 72 bytes of input; unsalted fast digests are the larger finding.

## What the report says

The deliverable is what the cracking shows about the password programme, with individual passwords left out:

- **Coverage**: hash count, distinct accounts, hash type (and its cost: salted? slow?), what was attacked and for
  how long, on what hardware, at what measured speed.
- **Result**: accounts recovered within the budget as a number and a percentage, split by privilege tier (named by
  account reference, never by password). An unrecovered account is "not recovered within this budget", not "strong".
- **Patterns** (from the cracked set, as classes): length distribution, share found in the top-N of the common
  wordlist, shared passwords across accounts (reuse), the base-word-plus-year-or-season shape, passwords equal or
  close to the user name, the company or product name, default and service-account passwords.
- **Policy findings** from those patterns: minimum length and complexity versus what cracked, no blocklist, the hash
  algorithm and cost (fast unsalted NT or MD5 versus bcrypt/argon2), reuse across privilege tiers, no lockout or
  MFA on the exposed interface.
- **Severity** follows the credential's reach: a privileged or service account cracked in minutes outranks a
  standard account cracked at the end of a large budget.
- **Fix**: blocklist and length-first policy, a slow salted algorithm for new hashes, rotation of what cracked, MFA.

## Cleanup

At the end of the engagement window: the working copies of wordlists, candidate files and sessions in `/workspace`
that are not evidence are removed (`record_cleanup`); potfiles and cracked outputs stay as evidence until the
operator says otherwise (retention is theirs). Nothing is left in a shared location.

## Next steps

- Credentials recovered → `cred-use` decisions and reuse in the owning skill (`SKILL.md` Next steps).
- Plan wider than the approved command → `references/attack-budgets.md`, then a new gate.
