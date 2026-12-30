---
name: password-auditing-methodology
description: "Offline password auditing starts with the operator's approval, a crack gate or a word list his brief names, then hash identification and a bounded attack plan. Method for recovered hashes, captured handshakes and challenge responses, and protected files or keys under an authorised audit: identifying the format and the verified hashcat or John mode, estimating keyspace and time before any run, wordlist, rule and mask budgets, targeted wordlists from provided context, running the job, and handling cracked material as evidence (never in prose). Use when a shadow or NTDS dump, NetNTLM, Kerberoast or AS-REP roast, WPA capture, DCC2, application database hashes or an encrypted KeePass, Office, archive or SSH key is in hand and the question is whether and how to crack it; online guessing and spraying are not this skill."
cwe: [CWE-521, CWE-916]
---

# Password Auditing Methodology — Gate, Identify, Budget, Run, Report

Offline cracking turns a recovered hash into a credential, so the harness holds it behind the operator: **every
`hashcat` or `john` run that cracks needs his approval, in every mode, on every engagement**. He gives it in advance
for the word lists the rules of engagement name (`roe.crack_lists`), and at a `crack` gate for any other guess
(`rules/core.md` §2, `roles/handler.md`). No gate is needed for identifying the hash, listing modes and example
hashes, estimating keyspace and speed, previewing candidates, or reading a potfile.

## Reference index

| Reference | Covers |
|---|---|
| `references/hash-identification.md` | A hash or protected file of unknown type, or a mode the tool rejects: structure, source, tools, the verified mode table (hashcat v8 numbers and the renumbered PBKDF2 family), John formats, converters (incl. `pfx2john` / `--format=pfx` for a `.pfx`/`.p12` passphrase — no hashcat mode), input-line pitfalls |
| `references/authorised-offline-audit.md` | Whether cracking is in scope, what `tried` holds, the gate request, running as a job, secret handling, the report's metrics, cleanup; a strong algorithm at a low cost (`m=`, `t=`, bcrypt cost) |
| `references/attack-budgets.md` | The mode is known and a run must be sized: keyspace and time arithmetic, the wordlist/rules/mask ladder by hash speed, targeted wordlists from provided context, stop rules |

## Order of work

1. **Settle the foothold checks first.** Brute force is the last resort: read the local configuration files, binaries,
   history and credential stores of your target and record what they showed. A plaintext secret found there ends
   the need to crack (`rules/core.md` §2, `roles/handler.md`).
2. **Confirm the hash is yours to crack** (`references/authorised-offline-audit.md`, "In scope or not"). A third
   party's hash, a breach corpus and a hash from outside scope are never cracked.
3. **Identify the format** (`references/hash-identification.md`) and confirm the mode against
   `hashcat --example-hashes -m <mode>` or `--hash-info`. Completion: one mode (or one John format), with the
   source the hash came from named, and a sample line that the tool accepts.
4. **Budget** (`references/attack-budgets.md`): measured speed (`hashcat -b -m <mode>`), keyspace of each planned
   attack (`--keyspace`, candidate counts from `--stdout`), the resulting time, and the stop rule. Completion: a
   written plan whose total time fits the engagement window.
5. **Try a list the rules of engagement name first**: `-a 0` with the pod's own copy of it, any rule files, needs no
   gate. The harness refuses such a run for a hash or an account that the same list and rules went through already, and
   any word list for an account whose password a system made. For another list, a mask or a combination **ask the
   operator**: `gate_request(kind="crack", target=<the hash file as it stands in the command>,
   tried=<what you read and what it showed>, next_step=<the exact command and why>)` and follow its reply
   (`rules/core.md` §2, `references/authorised-offline-audit.md`). The approval covers that target; a different file, or a wider attack
   than `next_step` named, is a new gate; a denial bars the target.
6. **Run as a job** (`rules/core.md` §4), cracked hashes to evidence files and the tool's status on the job's own output,
   an approved command bounded by its `--runtime`; work on beside it (`roles/handler.md`).
7. **Report** the outcome as counts, patterns and policy findings with the plaintexts held in an evidence file and
   recorded with `record_cred` (`rules/core.md` §7/§8); using a cracked credential is `cred-use`.

## Tools

`hashcat` and `john` (Jumbo) with its `*2john` converters, the pod's wordlists and rule files (`ls` before
assuming any), `hashcat-utils`, and `name-that-hash` or `haiti` where installed. Check each with `command -v`; a
missing tool or a missing GPU is a prerequisite to hand back (`rules/core.md` §5), and handing the hash file to
the operator's own cracking rig is a normal outcome of step 5. Nothing is sent to an online cracking service:
that discloses the hash to a third party, which is the operator's decision alone.

## Next steps

- Hash source and its extraction → the owning skill: `skill_ref('ad-methodology', 'kerberos')`,
  `skill_ref('ad-methodology', 'credential-access')`, `skill_ref('linux-host-methodology', 'linux-cred-stores')`,
  `skill_ref('windows-host-methodology', 'windows-cred-stores')`, application hashes `skill_ref('web-crypto', 'primitives')`,
  WPA captures `skill_ref('wireless-methodology', 'wifi-recon-enterprise')`, controller and project passwords
  `skill_ref('ot-ics-methodology', 'safety-and-scoping')`.
- Cracking finished with credentials recovered → the owning skill's reuse steps; a recovered password is tried on
  the host's and domain's other accounts before any variation is guessed (`roles/handler.md`).
- Online guessing or spraying against a live service → not here: `skill_ref('ad-methodology', 'credential-access')`
  (password spraying), `skill_ref('cloud-azure-methodology', 'initial-access')` for a cloud directory's sign-in, and
  the harness's brute-force rules.
