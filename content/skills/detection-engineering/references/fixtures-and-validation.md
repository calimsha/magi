# Fixtures and Validation — Prove the Rule Before Anyone Trusts It

Fixtures are small, synthetic or labelled records kept beside the rule: **positives** must fire, **negatives** must stay silent, and the harness itself must be able to fail. No target host is touched at this stage.

## 1. The fixture set per rule

| Kind | Purpose | Example for a `whoami /priv` rule |
|---|---|---|
| Positive, per procedure variant | Each way the behaviour is carried out | `whoami /priv` from cmd; upper-cased image and flags; `/PRIV` |
| Negative, plain benign | The rule's own subject without the malicious property | `whoami` with no flag |
| Negative, lookalike | Near-miss on the key field | `C:\Temp\xwhoami.exe /priv` (an `endswith '\whoami.exe'` must not match) |
| Negative, filtered | A documented false positive the filter handles | `whoami /priv` whose parent is the inventory agent |
| Evasion variant (known bypass) | What the rule is *known* not to catch, recorded as such | renamed binary: expected silent, listed as a gap in the matrix |
| Regression | A false positive or miss seen in production, frozen as a file | |

Sources of records: hand-authored events in the real field schema; events captured from a lab host after an approved atomic (`references/atomic-validation.md`); public labelled corpora (EVTX-ATTACK-SAMPLES <https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES>, OTRF Security-Datasets <https://github.com/OTRF/Security-Datasets>); the estate's own benign logs as the **baseline** corpus for false positives (client data stays in the pod).

Layout: `detections/<rule>.yml`, `fixtures/<rule>/pos/*.json`, `fixtures/<rule>/neg/*.json`.

## 2. Harness A — Sigma logic on JSON events (pySigma → SQLite)

Needs `sigma` with its `sqlite` backend: `command -v sigma`, else `tool_request` id `sigma-cli`. It proves **rule logic** against flat field/value events; it does not prove field mapping or backend case rules.

```python
# run_fixtures.py <rule.yml> <fixtures_dir>   (pos/ must match, neg/ must be silent; exit code = failures)
import json, pathlib, sqlite3, subprocess, sys
rule, fxdir = sys.argv[1], pathlib.Path(sys.argv[2])
sql = subprocess.run(["sigma", "convert", "-t", "sqlite", "-s", rule], capture_output=True, text=True, check=True).stdout.strip().splitlines()[-1]
db = sqlite3.connect(":memory:")
cols = {k for f in fxdir.rglob("*.json") for k in json.loads(f.read_text())}
db.execute(f"CREATE TABLE logs ({', '.join(c + ' TEXT' for c in sorted(cols))})")
failed = 0
for f in sorted(fxdir.rglob("*.json")):
    ev = json.loads(f.read_text())
    db.execute("DELETE FROM logs")
    db.execute(f"INSERT INTO logs ({', '.join(ev)}) VALUES ({', '.join('?' * len(ev))})", list(ev.values()))
    hit = bool(db.execute(sql).fetchall())
    want = f.parent.name == "pos"
    print(("ok  " if hit == want else "FAIL"), f.parent.name, f.name, "matched" if hit else "silent")
    failed += hit != want
sys.exit(failed)
```

Events are flat: `{"Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami /priv", "ParentImage": "C:\\Windows\\System32\\cmd.exe"}`. Run `python3 run_fixtures.py detections/proc_creation_win_whoami_priv_listing.yml fixtures/whoami` and keep the output in `evidence/`.

## 3. Harness B — the rule on real EVTX (Chainsaw)

When the behaviour is a Windows event with a labelled sample, run the rule over native EVTX files in `pos/` and `neg/` directories:

```bash
chainsaw hunt fixtures/syslog_cleared/pos -s detections/win_system_eventlog_cleared.yml --mapping mappings/sigma-event-logs-all.yml   # expect: 1 Detections found
chainsaw hunt fixtures/syslog_cleared/neg -s detections/win_system_eventlog_cleared.yml --mapping mappings/sigma-event-logs-all.yml   # expect: 0 Detections found
```

With the EVTX-ATTACK-SAMPLES files `Defense Evasion/DE_104_system_log_cleared.evtx` (pos) and `DE_EventLog_Service_Crashed.evtx` (neg), a rule `logsource: {product: windows, service: system}` with `selection: {Provider_Name: 'Microsoft-Windows-Eventlog', EventID: 104}` gives one detection and zero. Chainsaw's `--mapping` is its own, so the SIEM backend is still verified separately (section 6).

## 4. YARA harness

Fixture generator and classic/YARA-X loops are in `references/yara-authoring.md` § Safe fixtures.

## 5. Mutation check: the harness must be able to go red

After green, break the rule two ways and confirm the matching fixture turns red, then restore it:

```bash
sed "/CommandLine|contains/d" rule.yml > /tmp/weak.yml      # dropped condition → a negative (plain whoami) must now FAIL
sed "s#'/priv'#'/privX'#"   rule.yml > /tmp/strict.yml      # over-tightened → every positive must now FAIL
```

A suite that stays green under both proves nothing: fix the fixtures or the harness first.

## 6. Last mile: the target backend, one real event

1. `sigma convert -t <target> -p <pipeline> rule.yml` → saved query.
2. Ingest one positive event into the target's **test** index through the real forwarder or API (lab SIEM, or a client test index the ROE names; an insert into a client SIEM is a state change and needs its gate).
3. Run the saved query: it must return that event. Then ingest a negative: it must not.

## 7. False-positive baseline

Run the rule over a benign corpus from the estate (a representative week, all host classes) and count hits per host-day. Read every hit; each becomes a filter with a reason, a lower `level`, or a reason to drop the rule. Record the corpus window, size and hit count in the matrix; `experimental` → `test` happens here.

## Completion

For each rule: fixtures in all five kinds with run output saved; both mutation variants went red; target-backend query returned the positive and not the negative; baseline hits are dispositioned; and the gaps (evasion variants) are written into the coverage matrix.
