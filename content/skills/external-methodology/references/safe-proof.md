# Safe Proof on the Perimeter — Tiers, Benign Detections, Negative Controls

Scope/ROE: how far an external finding is proven. It follows the ledger's grading
(`shows`: `reached` / `accepted` / `effect`, `rules/core.md` §7): a proof says what it shows and no more. Proof is the
least invasive evidence that settles the question.

## Proof tiers

| Tier | What it shows | Examples | Gate |
|---|---|---|---|
| 0 Inventory | The asset exists and answers | DNS record, port/banner, portal page | none |
| 1 Version + advisory | Product, exact build and a matching advisory; prerequisite known | `show version` from provided access, portal fingerprint + advisory table | none — grade `reached` |
| 2 Benign detection | The vendor-documented, non-exploiting check says "present" | Cisco IOS XE implant check; an advisory's "is the vulnerable feature enabled" command run by the owner; a template tagged `detect`/info that only reads a version or feature marker | none for a read-only request to an in-scope host; `noise` if it is a sweep |
| 3 Marker effect | A value you planted on a fixture you own is read back | a test account/object created through a gate, read back | `state-change` on the registered fixture |
| 4 Exploit run | Code execution or auth bypass actually achieved | exploit/PoC against the device | `state-change` (or `destructive`), an ROE line naming the device, a window, owner on call; **not run** on a production edge device unless all four exist |

Tier 4 is rarely the right answer on an edge device: Tier 1–2 evidence plus KEV status supports a critical
finding. When the ROE requires it, the
PoC comes only from the quarantine path (`rules/core.md` §3: vetted by the CVE helper, built by a generator, run by
the handler behind its gate).

## Benign-detection rules

1. One request per check, to the device's own path, from your pod; the request line and the identity (anonymous)
   are printed before the response and the output is saved (`| tee evidence/<host>-<check>.txt`).
2. A detection template runs with its tag set (`-tags tech,detect` or info severity) and `-rate-limit` at the ROE
   rate; an exploit-class template (RCE, auth-bypass payloads) is a Tier 4 action, not a scan.
3. Memory-disclosure and session-leak bugs (the NetScaler "bleed" class) return other users' data. Confirm the
   class with one bounded request, keep the output as an evidence file, stop. A leaked session token is third-party
   material: replaying it is `cred-use` and is out of ROE unless the engagement names it.
4. Never POST, upload or write to prove reachability of a writable endpoint (for example an upload endpoint is
   proved by an unauthenticated GET that shows the component is installed and reachable, plus the vendor note —
   not by uploading a file).

## Negative controls (run before reporting a "present" or "affected")

| Risk of a false positive | Control |
|---|---|
| Version banner belongs to a reverse proxy/WAF, not the appliance | Compare TLS certificate and headers with a direct appliance fingerprint |
| Vendor hotfix leaves the banner unchanged | Compare the full build string with the advisory's fixed-build table; ask the owner for `show version` |
| Vulnerable feature disabled | Check the advisory's prerequisite (feature/license/port) with provided access or the owner |
| Cached scanner data | Re-confirm with your own in-scope probe; record the date |
| Honeypot/tarpit | Hundreds of ports, identical banners, impossible product mixes → record, do not escalate |
| Mitigation applied (feature restricted by ACL, OID view) | Re-read the advisory's workaround; a mitigated device is `affected-mitigated`, a finding of lower severity |

Run each detection twice: once as written and once with the trigger removed (or against a known-good in-scope
sibling when one exists); the difference is the evidence.

## Verdict vocabulary (used in finding drafts)

`not-affected (reason)`, `affected-unverified (what would confirm it)`, `affected-detected (Tier 2 output)`,
`affected-mitigated (control named)`, `proven (Tier 3/4 outcome)`, `compromised-indicator (stop, escalate)`.

## Cleanup

Tier 0–2 leave nothing behind. A Tier 3 fixture is registered before creation (`record_fixture`) and removed
exactly as registered (`rules/core.md` §2, Fixtures and clean-up). Anything an exploit run wrote is a loose end
recorded with `record_cleanup`; removal waits for its gate.

**Completion**: each finding names its tier, quotes the evidence file that shows it, lists the negative controls
run, and states in one sentence what the evidence does **not** show (for example "version and feature enabled;
exploitation not attempted").
