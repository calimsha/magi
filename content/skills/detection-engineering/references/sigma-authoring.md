# Sigma Authoring — Spec 2.1.0, Logic, Conversion

Sigma is a vendor-neutral rule format for log events. Specification: rules v2.1.0. SigmaHQ rule repository for house style <https://github.com/SigmaHQ/sigma>. Tool: `command -v sigma` (sigma-cli on pySigma), else `tool_request` id `sigma-cli`.

## 1. Anatomy (required: `title`, `logsource`, `detection` with `condition`)

```yaml
title: Whoami Privilege Listing From Interactive Shell
id: 3b1f6c8e-5a0d-4c53-9d3c-2f6a7d1e9b10          # random UUIDv4; new id for a materially different rule
status: experimental                               # stable | test | experimental | deprecated | unsupported
description: Detects whoami.exe asked for token privileges, a discovery step common after intrusion and rare in routine administration.
references:
    - https://attack.mitre.org/techniques/T1033/
author: lab
date: 2026-12-03                                   # ISO 8601 YYYY-MM-DD; add `modified:` when logic/level/title change
tags:
    - attack.discovery
    - attack.t1033
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\whoami.exe'
        CommandLine|contains: '/priv'
    filter_inventory:
        ParentImage|endswith: '\corp-inventory.exe'
    condition: selection and not filter_inventory
falsepositives:
    - Helpdesk or inventory tooling that audits privileges
level: medium                                      # informational | low | medium | high | critical
```

House style from the spec: UTF-8, LF, 4-space indent, lowercase keys, single-quoted strings, unquoted numbers; file name 10–70 chars, lowercase letters/digits/underscore, `.yml` (SigmaHQ convention: `proc_creation_win_<behaviour>.yml`). `sigma check` flags a short name.

## 2. Detection logic you must get right

- **Map = AND, list = OR.** `Image|endswith` + `CommandLine|contains` in one map means both; a list of values under one key means any. A list of maps is OR between maps.
- **Case-insensitive by default**; `cased` makes a value case-sensitive. Regex (`re`) is case-sensitive unless the `i` sub-modifier is added; the spec's regex dialect is a restricted PCRE subset (`.` `^` `$` `* + ? {n,m}` `[...]` `|` `()`), so write `[0-9]` for digits and avoid look-arounds.
- **Modifiers** chain left to right: `contains`, `startswith`, `endswith`, `all` (values AND-ed; invalid on a single value), `windash` (all permutations of `-` `/` and Unicode dashes in Windows flags), `base64`/`base64offset`, `utf16le`/`wide`, `cidr`, `re`, `exists`, `neq`, numeric `lt/lte/gt/gte`, `fieldref`, `expand` (placeholders resolved by pipeline).
- **Backslashes**: `\` is literal unless it precedes `*` or `?`; to end a value with a literal backslash-wildcard use `\\*`. Prefer `endswith: '\whoami.exe'` over `*\whoami.exe` so intent survives conversion.
- **null and empty**: `''` is empty, `null` is null; `null` cannot sit in a value list. "Field present and not null" is its own selection negated in the condition.
- **Conditions**: precedence from loosest `or`, `and`, `not`, `1 of`/`all of` patterns, `( )`. Prefer `1 of selection*` and `not 1 of filter*`; `all of them` blocks downstream filtering and the spec discourages it. Names starting with `_` are excluded from `them`.
- **Repeated-event logic** (threshold, sequence) is a *correlation rule* (own spec), not part of the 2.1.0 condition grammar. Backend support is uneven: check the target before depending on it.
- **Keywords** (a bare list) search the whole event: slow and noisy, last resort.

## 3. Rule design that survives evasion

1. Start from the **behaviour invariant** the attacker cannot drop: a parent-child relation, an access mask on `lsass.exe`, a service `ImagePath` pointing into a user-writable directory, a flag that changes semantics. Tool names, file names and hashes are the cheapest evasions.
2. Anchor on **two weakly independent fields** (image + command line; parent + child) rather than one broad string; add the legitimate lookalike as a `filter_*` selection with a named reason.
3. State `falsepositives` honestly; assign `level` by analyst action (medium = review; high = prompt review; critical = near-certain incident, per the spec's definitions).
4. Keep `status: experimental` until the rule has fixtures and a baseline run (`references/fixtures-and-validation.md`), `test` after a clean baseline, `stable` after production time without tuning.
5. Tag `attack.<tactic>` and `attack.tNNNN[.NNN]` only for what the rule detects (`references/attack-telemetry.md` § mapping honesty). Tactic names are hyphenated (`attack.privilege-escalation`). Since ATT&CK v19 the SigmaHQ rules carry `attack.stealth` or `attack.defense-impairment` where older ones, and the specification's own tag list, say `attack.defense-evasion`; log clearing is `attack.t1685.005`. pySigma checks tags against the ATT&CK bundle it downloads, so a check without network can fail on that and not on the rule.

## 4. Conversion

```bash
sigma check rules/                                              # spec/validator issues (names, ids, tags, logic)
sigma list targets ; sigma list pipelines                       # installed backends and pipelines
sigma convert -t splunk -p splunk_windows rules/proc_creation_win_whoami_priv_listing.yml
sigma convert -t sqlite rules/proc_creation_win_whoami_priv_listing.yml     # no pipeline needed: used by the fixture harness
```

The pod's `sigma` has the `splunk` and `sqlite` backends; for another target hand back its `pysigma-backend-<name>` as the missing prerequisite. Most backends need a **pipeline** that maps `logsource` to the index/sourcetype and renames fields (`Image` → `process.executable`, `NewProcessName`, …). A rule that converts without error can still query a field the SIEM never fills: the field mapping is verified by running the converted query on one ingested positive event in the target.

Case sensitivity differs by backend and field type (SQLite `LIKE` and Splunk are case-insensitive; Elasticsearch `keyword` fields are not): re-run the positive fixture in the target.

## 5. Tool-specific engines (running Sigma without a SIEM)

Chainsaw (`chainsaw hunt <evtx dir> -s rule.yml --mapping /opt/tools/chainsaw/mappings/sigma-event-logs-all.yml`) converts and applies Sigma to EVTX directly: this is how a rule is checked on real Windows event logs (`references/fixtures-and-validation.md`). It applies its own field mapping and supports a subset of modifiers and correlations: a rule that works there is a data point, not proof for the production backend.

## Common authoring errors

| Error | Result |
|---|---|
| `contains` on a short, common substring | Floods; use `endswith`/`startswith` or anchor with a second field |
| Logsource category the estate does not collect | Rule never fires: `no-telemetry`, not "quiet" |
| `all` on a one-value list, or `null` in a list | Invalid for some backends; `sigma check` reports |
| Filter missing for a known admin tool | FP storm; add `filter_*` with the reason in a comment |
| Same id on a rewritten rule | Detection history lost; new id + `related: type: derived` |

## Completion

`sigma check` is clean; the rule has id, status, level, tags, falsepositives and a logsource the estate collects; conversion for the target backend ran with the pipeline named; fixtures pass (`references/fixtures-and-validation.md`).
