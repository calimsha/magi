# Attack Budgets — Keyspace, Time, and the Wordlist/Rules/Mask Ladder

Measuring and previewing commands (`-b`,
`--keyspace`, `--stdout`, `--show`, `--left`) are not cracking; the run needs the operator's approval
(`references/authorised-offline-audit.md`). Check `hashcat --version` and `--help` for the build's attack modes.

## Measure, then compute

1. **Speed**: `hashcat -b -m <mode>` gives candidates per second on this hardware for that mode; repeat for the
   exact mode. CPU-only pods run slow hashes at
   rates too low for any mask: say so and offer the hash file to the operator's rig.
2. **Candidates per attack**:
   - mask: `hashcat -m <mode> -a 3 --keyspace '<mask>'` (the mask's count; `?l?l?l?l?d?d` = 26⁴ × 10² = 4.6 × 10⁷);
   - wordlist with rules: lines in the list × rules in the file (`wc -l list rules`);
   - hybrid (`-a 6`, `-a 7`): wordlist lines × mask count;
   - a preview of the first candidates, to see that the plan generates what you intend:
     `hashcat -a 0 list.txt -r rules/best66.rule --stdout | head`.
3. **Salted hashes multiply the work**: time ≈ candidates × distinct salts ÷ speed (2,000 unique salts = 2,000
   attacks). Unsalted fast hashes (NT, raw MD5) test every candidate against every hash at once.
4. **Time** = candidates ÷ speed, per attack. Example (assumed rates): 95⁸ ≈ 6.6 × 10¹⁵ candidates at 10¹⁰/s is
   about 7.7 days; at a slow hash's 2 × 10⁴/s about 10,000 years. Use the measured rate.
5. **The plan** lists each attack in order: mode, list, rules or mask, candidate count, estimated time, and the
   running total against the engagement window. A plan that does not fit is cut by the ladder below, not squeezed.

Completion: every attack has a measured speed, a candidate count and a time, and the total is inside the window.

## The ladder, cheapest first

Cost grows down the list; stop at the first attack that meets the audit's question, and drop to the next only
while yield justifies it.

| Step | Attack | Notes |
|---|---|---|
| 0 | Reuse and defaults, no cracking | A password already recovered, a vendor default, the account name: tested as `cred-use`, not as a crack; `--show` against the engagement potfile |
| 1 | A small targeted list, `-a 0` | Context words (below) and the account's own name forms; seconds on fast hashes |
| 2 | A large common-password list, `-a 0` | The pod's lists (`ls` the install; rockyou-class and SecLists passwords); one pass, no rules |
| 3 | List plus a rule file, `-a 0 -r` | `rules/best66.rule` that ships with hashcat (`best64.rule` in older builds; `ls` the directory) is the first pass; larger sets (`rockyou-30000.rule`, `dive.rule`, community sets such as OneRuleToRuleThemAll where provisioned) only on fast hashes |
| 4 | Hybrid, `-a 6` / `-a 7` | word + `?d?d?d?d` or `?d?d` + `?s`: the year, season and punctuation habit |
| 5 | Mask by policy, `-a 3` | Built from the known password policy (min length, complexity), not from 95⁸; `--increment` over lengths; custom sets `-1 ?l?u -2 ?d?s`; keep to ≤ 8 positions on fast hashes |
| 6 | Combinator `-a 1`, PRINCE `-a 10` (built in from v8.1) | Passphrases and word chains; large keyspace, so bound by lists of a few thousand words |
| 7 | Account-aware association, `-a 9` (where the build has it) | One candidate stream per account from its user name and passwd-record data; needs one salt per hash; WPA mode 22000 supplies the network name |
| 8 | Grammar and token attacks (hashcat v8) | PCFG `-a 4` (v8.1 adds `contains` fragments and keyboard-walk rulesets), table `-a 5`, wordlists inside a mask `-a 12` (`?w`, `?q`), token mask `-a 13` (v8.1; non-Latin and emoji passwords), feed plugins `-a 8`. v8 applies rules in every attack mode. Read the build's `--help`, preview with `--stdout` ([release notes](https://github.com/hashcat/hashcat/releases)) |

**By hash speed**:
- *Fast* (NT `1000`, raw MD5/SHA-1/SHA-256, NetNTLMv1/v2 `5500`/`5600`, Kerberos etype 23 `13100`/`18200`): steps
  1–5 are affordable; step 5's masks up to 8 characters bounded by policy.
- *Medium to slow* (md5crypt `500`, sha256crypt/sha512crypt, DCC2 `2100`, Kerberos etype 17/18 `19600`/`19700`,
  WPA `22000`): steps 1–4; masks only for known short patterns. Measure each: these differ by orders of magnitude.
- *Slow by design* (bcrypt `3200`, scrypt, Argon2, PBKDF2 families, KeePass, LUKS, BitLocker, VeraCrypt): steps 1–3
  with the small targeted list and that first rule file on a few accounts; no masks. A large run on a slow hash is a request to
  the operator for a rig, not a pod job.

## Targeted wordlists from context

Source material is what the engagement already holds: the brief, the dossier, public pages already collected, the
account names and display names in the dump, the product and host names seen. A site is never crawled for words
as a collection step of this skill; crawling is web reconnaissance under that skill's gates
(`skill_ref('web-recon', 'attack-surface-mapping')`).

Build the list offline:
1. **Seeds**: company and product names, locations, founding year, sports teams and brands the dossier names, the
   account name forms (`jsmith`, `john.smith`, `JSmith`), the host naming scheme.
2. **Shapes the audit usually finds**: seed + year (the current and last two), seed + season + year, seed + `!`
   or `1`, capitalised first letter, keyboard walks. Express them as rules or hybrid masks rather than expanding by
   hand: `-a 6 seeds.txt '?d?d?d?d'`, a rule file with `c`, `$!`, `$1`, `$2 $0 $2 $5`.
3. **Preview** with `--stdout` and count; remove the duplicates (`sort -u`) before measuring. Build candidates from the seeds, rules and grammar modes, not from
   a general-purpose LLM's guesses.
4. **Learn from the run**: from the potfile's plaintexts (kept in evidence), derive the observed masks and rules
   (`statsgen.py` and `maskgen.py` from PACK where provisioned) and plan the *next* attack from them; the next attack
   is a new gate if it exceeds the approved command.

## Stop rules

Write them into `next_step` for the gate and obey them:
- `--runtime <seconds>` per attack at the plan's allocation;
- stop an attack when no new crack has appeared for the interval the plan states (for example one third of its
  time) unless the keyspace is nearly done;
- stop the whole audit when the questions are answered (the privileged accounts, or a representative share),
  not when the budget runs out;
- `-O` (optimised kernels) caps candidate length at the module's limit (often 31 characters or fewer): a longer
  password is invisible to such a run, so note it in the result.

## Next steps

- Plan fits the window → the gate request in `references/authorised-offline-audit.md`.
- A format question → `references/hash-identification.md`
- Ask the operator for hardware when a slow hash needs more than the pod gives.
