# Cisco IOS / IOS XE / NX-OS / ASA-FTD — Read-Only Config Review, Password Types, Advisories

Scope/ROE: A2/A3 access (`SKILL.md` matrix). Use provided CLI accounts or an exported configuration; run `show`
commands only and stay out of configuration mode (entering it is a `state-change`). Output goes to `evidence/`
through the command that produced it. Findings map to Cisco's *Harden IOS Devices* and the CIS/DISA STIG
checklists.

## 1. Capture (provided access)

```bash
# via ssh with the provided account; one command per line, paging off
ssh <user>@<ip> 'terminal length 0' 'show version' 'show running-config' 2>&1 | tee evidence/<dev>-show-run.txt
```

Useful follow-ups (IOS/IOS XE): `show ip ssh`, `show ip http server status`, `show users`, `show aaa servers`,
`show snmp`, `show ntp status`, `show logging`, `show archive log config all` (config-change history when archive
logging is on), `show cdp neighbors detail`, `show interfaces trunk`, `show ip interface brief`.
The running-config contains reversible secrets (type 7) and hashes: treat the file as loot (`rules/core.md` §8).

## 2. Config checks (verdict from the line or output, not from memory)

| Area | Secure state | Red flag (IOS/IOS XE syntax) |
|---|---|---|
| Remote access | `line vty 0 15` with `transport input ssh`, `exec-timeout`, `access-class <mgmt-acl> in` | `transport input all/telnet`, no `access-class`, no timeout |
| SSH | `ip ssh version 2`; RSA ≥ 2048-bit host key; `ssh-audit` clean | `ip ssh version 1` or mixed; weak kex/ciphers |
| HTTP management | `no ip http server`; HTTPS only where needed with `ip http access-class`; `ip http active-session-modules none` / `ip http secure-active-session-modules none` where the web UI is unused | `ip http server` on an Internet- or user-reachable device (CVE-2023-20198 precondition) |
| Privileged password | `enable secret 9 …` or `8`; `username <u> privilege 15 secret 9 …` | `enable password …`, `username … password 0/7 …`, type 4 or 5 where 8/9 is available |
| AAA | `aaa new-model`; `aaa authentication login default group tacacs+ local`; `aaa authorization exec/commands 15`; `aaa accounting` | no `aaa new-model`; local-only; no authorization or accounting |
| Brute-force friction | `login block-for 120 attempts 3 within 60` | absent |
| Smart Install | `no vstack` | `vstack` enabled, 4786 open |
| Discovery protocols | CDP/LLDP off on untrusted/edge ports (`no cdp enable`) | CDP/LLDP on user-facing or Internet-facing interfaces |
| SNMP | `references/snmp-assessment.md` | communities `public/private`, RW, no ACL |
| IP hardening | `no ip source-route`; `no ip proxy-arp` on edge interfaces; `ip verify unicast source reachable-via rx` on edges | present defaults left on |
| Time/logging | `ntp authenticate` + keys; remote `logging host`; `service timestamps log datetime msec` | no remote logs, no NTP authentication |
| Banner | legal notice, no platform/owner detail | banner discloses model, location or contacts |

`service password-encryption` only obscures plaintext with type 7; it is not protection.

## 3. Password and secret types

| Type | What it is | Strength | Hashcat mode (verify: `hashcat --help \| grep -i cisco`) |
|---|---|---|---|
| 0 | plaintext | none | — |
| 4 | SHA-256, unsalted, flawed implementation; deprecated | weak | 5700 |
| 5 | MD5-crypt `$1$` | legacy | 500 |
| 7 | reversible Vigenère-style obfuscation | none: decodes instantly | not a hash |
| 8 | PBKDF2-HMAC-SHA256 `$8$` | recommended | 9200 |
| 9 | scrypt `$9$` | recommended | 9300 |

A type 7 string is **decoded**, not cracked; decoding is credential recovery: record the output in an evidence
file as a credential reference, and its use against the device or elsewhere is `cred-use`. Hashes of types 4/5/8/9
are attacked offline only behind the `crack` gate (`rules/core.md` §2); try the other foothold checks first.
Existence of type 7 or type 4/5 secrets where a stronger type is available is the configuration finding.

## 4. NX-OS

`show version`, `show feature` (look for `telnet`, `nxapi`, `bash-shell`, `scp-server`), `show running-config | include username|snmp|aaa|role`,
`show running-config aclmgr` (management ACLs). Checks:
`feature telnet` off; `feature nxapi` only with HTTPS and an ACL (NX-API listens at `/ins`); roles follow least privilege
(`role name`, `rule` lines; `network-operator` is read-only); `username … password 5/…` hashes and
`snmp-server user … auth sha priv aes-128`. NX-OS is not affected by CVE-2025-20352 or the IOS XE web-UI CVEs;
confirm other CVEs with the Software Checker.

## 5. ASA / FTD

`show version`, `show running-config | include webvpn|http|ssh|telnet|management-access|aaa`, `show ssl`.
Look for management access on the outside interface (`http <net> <mask> outside`, `ssh … outside`,
`management-access`), `telnet` enabled, `webvpn` on a public interface, default `enable password`, weak ASDM
exposure. ASA/FTD advisories CVE-2025-20333/CVE-2025-20362 and CISA ED 25-03 (V1, 2026-04-23): version and
feature mapping is the agent's part; the core-dump-and-hunt procedure **reloads the device** and is the asset
owner's operation (`skill_ref('external-methodology', 'edge-appliance-assessment')` §4).

## 6. Advisory mapping

1. Exact release from `show version` (for example `15.9(3)M2`, `17.3.3`).
2. Cisco Software Checker (`https://sec.cloudapps.cisco.com/security/center/softwarechecker.x`): advisories
   affecting that release and their first-fixed releases.
3. For each advisory, the prerequisite check from the owner's CLI (feature enabled, auth level, port). Example for
   the IOS XE web UI: `show running-config | include ip http server|secure|active` — present means the web UI is
   on; `…active-session-modules none` removes exploitability on that listener.
4. KEV and exploitation status (`skill_ref('external-methodology', 'edge-appliance-assessment')` §2).
5. Verdict vocabulary: `skill_ref('external-methodology', 'safe-proof')`.

IOS XE implant check (CVE-2023-20198/20273) — the unauthenticated, vendor-documented request and its limits are in
`skill_ref('external-methodology', 'edge-appliance-assessment')` §4; a positive reply is an incident: stop, preserve,
escalate to the operator.

## 7. Findings and completion

Each finding quotes the config line or command output, the device, the release, and the standard it maps to
(Cisco hardening guide section, CIS control). **Completion**: every row of the §2 table has a verdict for the
device (`ok`, `finding`, `not-applicable`), the advisory table has a verdict per applicable advisory, and the
secrets present in the file are accounted for as evidence references.
