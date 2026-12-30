# z/OS Mainframe — TN3270 Discovery, RACF Read-Only Checks, CICS Security

Scope/ROE: RACF revokes user IDs after a configured number of bad passwords (`SETROPTS PASSWORD(REVOKE(n))`),
every violation is written to SMF and often watched by a SOC, and CPU use is billed. Defaults: L0 reads, then L1/L2
with a **provided test ID** and the owner running privileged reports. No user-ID or password guessing on production;
enumeration scripts (below) are `noise` and run only against a test LPAR/region or with owner-supplied test IDs
(`rules/core.md` §1, §2). 3270 screens are driven through a screen helper (`rules/core.md` §5b) or an emulator
(`command -v c3270`); the operator may watch the same screen.

## 1. Discovery (L0)

```bash
nmap -Pn -sV -T2 --max-rate 20 -p 21,22,23,446,992,1414 -oX recon/<host>-zos.xml <ip>
nmap -Pn -p23 --script tn3270-screen <ip>          # categories: safe, discovery — returns the logon screen text
```

- The TN3270 logon screen (VTAM) lists applications (`TSO`, `CICS`, `IMS`, `NETVIEW`…), the system banner and the
  LU name. Record the application IDs seen.
- The FTP banner on z/OS reads `IBM FTP CS V2Rx`-style (z/OS Communications Server); SSH is z/OS OpenSSH; z/OSMF is an
  HTTPS service whose `/zosmf/info` returns product and version information (confirm for the release).
- `tn3270-screen` output can come from a 3270 *gateway* (Host On-Demand, Zowe, vendor web emulators) or a lab
  emulator rather than z/OS: confirm with a second signal (FTP banner, certificate subject, DRDA/MQ banners).
- Cleartext: TN3270 on 23 without TLS, FTP without TLS, and Telnet-negotiation without STARTTLS (RFC 2946) mean
  TSO/CICS passwords cross the network in cleartext. The negotiation result is the evidence; do not capture
  third-party sessions (TN3270E is RFC 2355).

## 2. Access and what each level does

| Level | Holder | Reads |
|---|---|---|
| L0 | none | logon screen, banners, TLS state |
| L1 | provided TSO/ISPF test ID | own attributes (`LISTUSER <id>`), dataset access it already has (`LISTDSD`, `LISTCAT` within its rights), CICS sign-on with the test ID |
| L2 | provided RACF AUDITOR/SPECIAL-class ID (read-only use) | `SETROPTS LIST`, `LISTUSER`, `SEARCH`, `RLIST`, `LISTGRP` |
| L2′ | owner runs and sends files | `IRRDBU00` RACF database unload; `DSMON` (system/RACF environment report) |

## 3. RACF read-only checks (L2/L2′)

| Check | Command / source | Secure state | Red flag |
|---|---|---|---|
| Global options | `SETROPTS LIST` | `PROTECTALL` active (FAIL), password rules set (`INTERVAL`, `REVOKE`, `HISTORY`, `MINCHANGE`, `MIXEDCASE`), `ALGORITHM` = `KDFAES`, SAUDIT/CMDVIOL/OPERAUDIT on, needed classes `RACLIST`ed | `PROTECTALL` off or WARN, legacy `DES` masking, no password history/revoke |
| Privileged IDs | user unload (`IRRDBU00` record type 0200, attribute fields) or `SEARCH CLASS(USER)` + `LISTUSER` | few SPECIAL/OPERATIONS/AUDITOR holders, each named and justified | shared or generic IDs with SPECIAL/OPERATIONS |
| Vendor/IBM-supplied IDs | `LISTUSER IBMUSER` and installation-supplied IDs | revoked or `PROTECTED` (no password) | active with a password |
| Dataset access | dataset unload records (`0400`/`0404`) or `LISTDSD DSNAME('SYS1.**') ALL`, `SEARCH CLASS(DATASET)` | `UACC(NONE)`/`READ` on sensitive and APF-authorised datasets; `SYS1.PARMLIB`, `SYS1.LINKLIB`, `SYS1.PROCLIB` update-restricted | `UACC(UPDATE/CONTROL/ALTER)` or `ID(*)` access on system datasets |
| Started tasks | `RLIST STARTED *.* STDATA ALL` | specific user and group per STC; `TRUSTED`/`PRIVILEGED` only where justified | broad `TRUSTED`; STCs running as `SPECIAL` IDs |
| UNIX System Services | `RLIST FACILITY BPX.SUPERUSER AUTHUSER`, `LISTUSER <id> OMVS` | few `UID(0)`/`BPX.SUPERUSER` holders | many |
| Password hashing | `SETROPTS LIST` first | `KDFAES` | `DES`-masked passwords: RACF DES hashes are attacked offline (hashcat RACF mode 8500, John's `racf` format) behind the `crack` gate |

The owner-run console checks (`D PROG,APF`, `D PARMLIB`, APF list review) are an operator step: ask with
`gate_request(kind="operator")`.
Dataset and class names above are starting points; the owner's installation determines the complete set.

## 4. CICS checks

CICS security is configured in the System Initialization Table (SIT) and the region's resource
definitions; the owner supplies the SIT listing or override parameters.

| Check | Expected | Red flag |
|---|---|---|
| `SEC` | `YES` (external security manager) | `NO`: every user can run every transaction |
| `DFLTUSER` | an ID with minimal authority | default user with broad access = unauthenticated transaction access |
| Resource-class checking | `XTRAN`, `XCMD`, `XDCT`, `XFCT`, `XJCT`, `XPCT`, `XPPT`, `XPSB`, `XRES`, `XTST` set per policy | transaction-only checking while sensitive files/queues unprotected |
| Powerful transactions | `CEDA`/`CEDB`/`CEDC` (resource definition), `CEMT` (master terminal), `CECI`/`CECS` (command interpreters), `CEDF` (debugger), `CEBR` (queue browser) restricted to named groups | reachable by ordinary or default users |
| Sign-on | `CESN`; lock-out and password rules from RACF | sign-on bypass through default user |
| Web/listener | `TCPIPSERVICE` with authentication, URIMAPs mapping | `AUTHENTICATE(NO)` listeners reaching sensitive programs |

L1 checking: sign on with the test ID and attempt only the transactions the test plan names; the expected result for
a restricted one is a security-failure message, and each attempt is a RACF/SMF event the SOC may see — tell the owner
the window.

## 5. Intrusive NSE scripts — what they are and when they run

| Script | Category | What it does | Rule |
|---|---|---|---|
| `tn3270-screen` | safe, discovery | prints the logon screen | ungated |
| `cics-enum` | intrusive, brute | guesses CICS transaction IDs from the IBM list | `noise`; test region; with a provided test ID via `cics-enum.user/pass` |
| `cics-user-enum` | intrusive, brute | enumerates user IDs at the CESL/CESN sign-on | **real IDs**: never against production; test region only |
| `tso-enum` / `vtam-enum` | intrusive, brute | enumerates TSO user IDs / VTAM application IDs | same; each probe is a logged violation and may hit the revoke threshold |

Run as jobs with output under `recon/`, one
region at a time, with `brute.delay` set; stop on the first sign of a block (`rules/core.md` §1).

## 6. Bounded proof

| Proof | Allowed | Grade |
|---|---|---|
| Logon screen / banner capture | yes | `reached` |
| Cleartext TN3270/FTP negotiation | yes | `reached` |
| `SETROPTS LIST`/`LISTUSER` output from a provided read-only ID or owner-run `IRRDBU00` file | yes | config evidence |
| Test-ID sign-on to CICS and denial message for a restricted transaction | yes, windowed | `accepted` |
| Submitting JCL, updating datasets, changing RACF profiles, CICS `CEDA`/`CECI` use that alters resources | only on a registered fixture dataset/queue with a `state-change` gate; not on production | `effect` |

**Completion**: for each LPAR/region — exposure (ports, TLS) judged; RACF global options and privileged-ID
inventory reviewed or `owner-evidence-pending`; CICS SIT/transaction-security state known; every enumeration script
run is listed with its gate, region and result; what was not run (and why) is stated.
