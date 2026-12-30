# Juniper Junos — Read-Only Config Review, `$9$` Secrets, RE Protection, Advisories

Scope/ROE: A2/A3 access. Use provided CLI accounts or an exported configuration; operational-mode `show`
commands only. Entering configuration mode (`configure`) and committing is a `state-change` (`commit confirmed`
still modifies a production device). Output is saved to `evidence/` through the command that produced it.

## 1. Capture

```bash
ssh <user>@<ip> 'show version' 'show configuration | display set | no-more' | tee evidence/<dev>-junos-set.txt
```

Follow-ups: `show system users`, `show configuration system services | display set`,
`show configuration system login | display set`, `show configuration snmp | display set`,
`show configuration firewall | display set`, `show system alarms`, `show system connections | match LISTEN`,
`show configuration system authentication-order`, `show cli authorization` (what the current login class may do).
`display set` output is easy to grep and to diff against a baseline.

## 2. Config checks

| Area | Secure state | Red flag |
|---|---|---|
| Root | `system root-authentication` with a strong hash; `system services ssh root-login deny` | `root-login allow`, `$1$` (md5-crypt) root hash |
| User classes | `system login class` with minimal `permissions`/`allow-commands`; users mapped to `read-only`-like classes | `class super-user` for routine operators; shared accounts |
| Services | `system services ssh` (protocol-version v2) and only the needed set: `netconf ssh`, `web-management https` | `telnet`, `ftp`, `web-management http`, `xnm-clear-text`, `rest http` enabled |
| J-Web | off, or HTTPS on a management interface with `system services web-management https interface` restricted | J-Web reachable from untrusted networks (CVE-2023-36844 class below) |
| Auth order | `system authentication-order [ tacplus radius password ]` with AAA servers + accounting | `password` first or only; no `accounting` |
| Routing-Engine protection | `firewall family inet filter PROTECT-RE` applied on `lo0 unit 0` input, accepting only management prefixes/needed protocols, then discard (and an inet6 twin) | no `lo0` filter: SSH/SNMP/NETCONF/BGP answer to any source |
| SNMP | `references/snmp-assessment.md`: `authorization read-only`, `clients` source list, v3 where possible | `public`, `authorization read-write`, no `clients` |
| NTP/syslog | authenticated NTP; remote `system syslog host` | none |
| Secrets format | `$8$` (encrypted with a master password) or protocol-level key chains; `$6$` for user hashes | `$9$` obfuscated secrets, `$1$` hashes |

## 3. Secret formats

`$9$…` is an **obfuscation**, not a hash: reversible by anyone (public decoders exist; Junos itself
decodes it with `request system decrypt password`); `$8$` with a master password is the hardened form. A
configuration export that contains RADIUS/TACACS+ shared secrets, SNMP communities, BGP/OSPF authentication keys
or IKE PSKs in `$9$` form is loot under `rules/core.md` §8; recovering them is
credential recovery, and use is `cred-use`. User password hashes `$1$` (md5-crypt, hashcat 500), `$5$` (SHA-256-crypt,
7400) and `$6$` (SHA-512-crypt, 1800) are cracked only behind the `crack` gate; confirm mode numbers with
`hashcat --help | grep -i crypt`.

## 4. Advisory mapping

Release from `show version` → Juniper security advisories (`https://supportportal.juniper.net/`, JSA numbers) →
affected releases and feature prerequisites → verdict (`skill_ref('external-methodology', 'safe-proof')` vocabulary).
Anchors (confirm in NVD/KEV before quoting):

- J-Web PHP external-variable modification, CVE-2023-36844 and its siblings (SRX/EX with J-Web enabled): the
  prerequisite is `system services web-management` reachable; absence of the service means not exploitable.
- CVE-2025-21590, Junos kernel improper isolation (a local attacker with shell access executes code); listed in
  CISA KEV and tied to implant activity. A shell is a prerequisite, so it matters to post-access work and
  compromise assessment rather than remote reach.

Both require the release/feature match from the advisory's affected table; do not infer from the year.
Exploit attempts against a Junos device are Tier 4 (`SKILL.md` gate table).

## 5. Findings and completion

Each finding quotes the `display set` line (or its absence, stated as "no `lo0` input filter found in the
exported configuration"), the device and release. **Completion**: every row of the §2 table has a verdict, the
advisory table has a verdict per applicable JSA, and secrets present in the export are accounted for as
evidence references.
