# IBM i (AS/400) — Host Servers, System Values, Profiles, Authority

Scope/ROE: sign-on failures disable profiles (`QMAXSIGN`,
`QMAXSGNACN`) and every network request passes through host servers that run as the signed-on user. Defaults: L0
reads, then L1/L2 with a **provided test profile**; the owner runs privileged reports. No sign-on guessing;
default-password analysis runs on the owner's side with `ANZDFTPWD ACTION(*NONE)` (`rules/core.md` §1, §2).
Interactive 5250 screens run through a screen helper (`rules/core.md` §5b).

## 1. Discovery (L0)

```bash
nmap -Pn -sV -T2 --max-rate 20 -p 21,22,23,445,446,449,992,2001,2010,8470-8476,9470-9476 -oX recon/<host>-ibmi.xml <ip>
```

| Port | Service | Meaning |
|---|---|---|
| 23 / 992 | TN5250 / TLS | sign-on screen discloses system name, subsystem and display name |
| 449 | port mapper (`as-svrmap`) | resolves the host-server ports |
| 8470–8476 | `as-central`, `as-database`, `as-dtaq`, `as-file`, `as-netprt`, `as-rmtcmd`, `as-signon` | IBM i Access/ODBC/JDBC/remote-command servers; 9470–9476 are the TLS counterparts |
| 446 / 447 | DRDA/DDM | Db2 for i remote access |
| 445, 137–139 | NetServer (SMB) | IFS shares |
| 2001 / 2010 | IBM Navigator for i (HTTP admin / HTTPS) | web administration |
| 21, 22 | FTP, SSH | FTP exit-point policy applies |

Cleartext host-server ports (8470–8476) in use rather than 9470–9476, and Telnet on 23 without TLS, are exposure
findings from reachability and negotiation alone.

## 2. Read-only checks (L1/L2)

System values — IBM requires `*ALLOBJ` and `*SECADM` for `WRKSYSVAL *SEC`; a provided low-privilege profile can
usually read many values with SQL. IBM i Services (supported releases; confirm the view for the release):

```sql
SELECT SYSTEM_VALUE_NAME, CURRENT_NUMERIC_VALUE, CURRENT_CHARACTER_VALUE
FROM QSYS2.SYSTEM_VALUE_INFO
WHERE SYSTEM_VALUE_NAME IN ('QSECURITY','QPWDLVL','QMAXSIGN','QMAXSGNACN','QLMTSECOFR','QRMTSIGN','QAUDCTL','QAUDLVL','QPWDMINLEN','QPWDRULES','QINACTITV','QCRTAUT');
```

| Value | Expected | Red flag |
|---|---|---|
| `QSECURITY` | 40 or 50 (integrity protection; 50 adds extra checks) | 20 or 30 |
| `QPWDLVL` | 2 or 3 (passphrases up to 128 characters) | 0 or 1 (10-character cap; confirm legacy-hash behaviour for the release) |
| `QMAXSIGN` / `QMAXSGNACN` | small count (default 3) with a disable action | `*NOMAX` or a very high count |
| `QLMTSECOFR` | `1` (limit security-officer sign-on to named devices) | `0` |
| `QRMTSIGN` | `*REJECT`, or `*FRCSIGNON`/`*VERIFY` per policy | `*SAMEPRF`, which lets remote sessions sign on automatically as the same profile |
| `QAUDCTL` / `QAUDLVL` | auditing active with security-relevant journal entries | auditing off |
| `QPWDMINLEN`, `QPWDRULES` | meets policy | no rules |
| `QCRTAUT` | `*CHANGE`/`*USE` or tighter | `*ALL` on new objects |

Changing `QSECURITY` or `QPWDLVL` takes effect only after an IPL.

User profiles and authority (provided `*SECADM`/`*ALLOBJ` read use, or owner-supplied files):

- `QSYS2.USER_INFO` / `WRKUSRPRF OUTPUT(*OUTFILE)` → profiles with `*ALLOBJ`, `*SECADM`, `*JOBCTL`, `*SERVICE`,
  `*IOSYSCFG`, `*AUDIT` special authorities, `*SECOFR` class, no expiry, `STATUS = *ENABLED` for service IDs.
- IBM-supplied profiles (`QSECOFR`, `QSRV`, `QSRVBAS`, `QPGMR`, `QSYSOPR`, `QUSER`…): password `*NONE` or changed.
- **Default passwords**: the owner runs `ANZDFTPWD ACTION(*NONE)` (report only, profile name = password); the agent
  does not guess sign-ons.
- `*PUBLIC` authority on production libraries and the IFS root: `*PUBLIC *ALL`/`*CHANGE` on data libraries is a
  finding; `DSPOBJAUT OBJ(<lib>) OBJTYPE(*LIB) OUTPUT(*PRINT)` (owner) or the authority catalog views.
- Adopted authority: programs created with `USRPRF(*OWNER)` owned by a `*ALLOBJ` profile can hand their authority
  to callers; the owner lists them.
- Exit points: with no exit programs registered on the host-server exit points (for example `QIBM_QZDA_INIT`,
  `QIBM_QZDA_SQL1`, `QIBM_QPWFS_FILE_SERV`, `QIBM_QZRC_RMT` for remote commands, `QIBM_QTMF_SERVER_REQ` for FTP),
  network access to data and commands is governed only by object authority. `WRKREGINF` or the exit-point IBM i
  Services views (names per the documentation for the release) list what is registered.

## 3. Bounded proof

| Proof | Allowed | Grade |
|---|---|---|
| Sign-on screen, port-mapper answer, cleartext negotiation | yes | `reached` |
| SQL read of system values / own profile with a provided ID | yes | config evidence |
| Owner-run `ANZDFTPWD`/authority reports delivered as files | yes | config evidence |
| Remote command or program call via `as-rmtcmd`/DDM to show a low-privilege profile *can* | only with an ROE line, a no-side-effect command on a test profile (for example a change to the test profile's own job attributes) and a `state-change` gate on that fixture | `effect` |

Never run: commands that alter objects, profiles, system values or journals; `SAVE`/`RSTOBJ`; creating objects in
production libraries without a registered fixture; sign-on loops.

## 4. False positives

- 5250 sign-on screens are often served through a gateway (Host On-Demand, web 5250): the screen proves the gateway,
  not the partition; confirm with the host-server port mapper or certificate.
- A reachable port 449 with closed 847x means servers are stopped or filtered, not that the system is secure.
- `QSECURITY` read from a test partition says nothing about production.

**Completion**: for each IBM i partition — ports/TLS state; security-relevant system values read or
`owner-evidence-pending`; privileged and IBM-supplied profile state; default-password result from the owner;
exit-point state; what was not run, with reasons.
