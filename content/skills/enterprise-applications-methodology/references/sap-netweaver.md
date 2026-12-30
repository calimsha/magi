# SAP NetWeaver — Discovery, Read-Only Misconfiguration Checks, Bounded Proof

Scope/ROE: failed logons lock users (`login/fails_to_user_lock`), gateway and
RFC calls can execute OS programs, and any write lands in business data. Default: L0 reads and, with provided
identities, L1/L2 reads. Writes, OS-command paths and exploits are not run for proof
(`SKILL.md` gate table, `rules/core.md` §2). SAP notes need an S-user (`https://me.sap.com/notes/<number>`):
ask the operator for a note's text with `gate_request(kind="operator")`.

## 1. Surface and ports (instance number NN = 00–99)

| Component | Port | Exposure expectation |
|---|---|---|
| Dispatcher (SAP GUI/DIAG) | 32NN | user networks only |
| Gateway (RFC/CPIC) | 33NN; SNC-secured 48NN | application servers and trusted RFC peers only |
| Message server | 36NN (client/logon side), internal 39NN when split; HTTP 81NN on pre-7.0 | internal 39NN only from application servers |
| ICM HTTP/HTTPS | 80NN / 443NN | via Web Dispatcher/reverse proxy for needed ICF services |
| AS Java HTTP/HTTPS | 5NN00 / 5NN01 (P4 5NN04) | via reverse proxy; not Internet-facing |
| Start service (`sapstartsrv`) SOAP | 5NN13 (HTTP) / 5NN14 (HTTPS) | local/admin networks only |
| SAProuter | 3299 | the only SAP component normally placed at a perimeter, with a restrictive route table |
| SAP Host Agent | 1128 / 1129 | admin networks only |

SAP systems are not intended for the Internet (CISA AA19-122A, 10KBLAZE).

```bash
# paced first pass over the common instance numbers (00-03), one host at a time
nmap -Pn -sV -T2 --max-rate 20 -p 3200-3203,3300-3303,3600-3603,3900-3903,8000-8003,44300-44303,50000-50003,50013,50014,3299,1128,1129 -oX recon/<host>-sap.xml <ip>
```

`record_map` each answering port with its instance number and the component it implies.

## 2. L0 read-only checks (no credentials)

| Check | Request | Reading the result | Finding |
|---|---|---|---|
| Server identification | `curl -skI https://<host>:443NN/` | `Server: SAP NetWeaver Application Server …`, `sap-server: true` | version disclosure at most |
| ICF info service | `curl -sk https://<host>:443NN/sap/public/info` | an answer lists system data when the service is active (`/sap/bc/ping` is the liveness twin) | active public info service reachable from untrusted networks: low–medium |
| Start-service functions | `sapcontrol -nr NN -host <host> -function GetVersionInfo` (operator-provisioned; absent: the SOAP call to 5NN13); list which functions answer without credentials | `GetVersionInfo`/`GetSystemInstanceList` are low-sensitivity; functions that read parameters, logs or execute (`ParameterValue`, `ReadLogFile`, `OSExecute`) answering unauthenticated are a finding; the controlling profile parameter is `service/protectedwebmethods` (SAP Note 927637 — confirm in me.sap.com) | high when sensitive methods answer |
| Gateway reachability | TCP connect to 33NN from each network position | reachable from user/Internet networks is the finding; ACL correctness is a config question (§3) | high from untrusted networks |
| Message server | TCP connect to 39NN (internal) and 36NN from non-application-server hosts | internal port reachable from outside the application-server set is the 10KBLAZE precondition (CISA alert above) | critical from untrusted networks |
| SAProuter | TCP connect + service detection on 3299 | a router on the perimeter is expected; every routed destination you might use is a scope destination (`rules/core.md` §1) | route-table review via owner (§3) |

Never complete a gateway or message-server *client* handshake with a malicious or registering client to prove
reachability; TCP reachability from the position is the evidence.

## 3. L2 config review (provided admin or owner-run reports)

Profile parameters (`RZ11`/`RZ10`, `RSPFPAR`) and what the SAP baseline expects:

| Parameter | Expected | Red flag |
|---|---|---|
| `gw/acl_mode` | `1` with maintained `gw/sec_info` and `gw/reg_info` files | `0` (anonymous OS-command path, the 10KBLAZE gateway condition); `reginfo`/`secinfo` containing `*` / default permit-all lines |
| `gw/sim_mode` | `0` | `1` (simulation: ACL violations only logged) |
| `gw/reg_no_conn_info` | restrictive bit set | permissive |
| `gw/monitor` | `1` (local) or `0` | `2` (remote monitor allowed) |
| `ms/acl_info` and `rdisp/msserv_internal` | ACL file naming allowed hosts; internal port split from public | no ACL, single open port |
| `auth/rfc_authority_check` | `1` or higher | `0` |
| `login/min_password_lng`, `login/fails_to_user_lock`, `login/fails_to_session_end` | meets policy | weak/zero |
| `login/no_automatic_user_sapstar` | `1` | `0` |

SAP Notes for gateway/message-server ACLs: 1408081 (reg_info/sec_info), 821875 and 1421005 (message server). The owner
supplies `secinfo`/`reginfo`; review them offline.

User/role review with provided identities: `RSUSR003` (passwords of standard users such as `SAP*`/`DDIC` in each
client), `SM59` (RFC destinations with stored credentials and trusted-system settings), `SICF` (active ICF
services; `/sap/bc/soap/rfc` active is high-risk), `STRUST`, user reports `RSUSR002`/`SUIM`. Table `USR02` holds
password hashes: reading it is credential access (store as evidence, crack only behind `crack`), not a routine check.
Do not try `SAP*`/`DDIC`/`EARLYWATCH`/`TMSADM` logons as an unauthenticated default-password test: each failure counts
toward lockout.

## 4. Vulnerability checks (advisory mapping; benign detection only)

| Item | Detection that stays benign | Advisory |
|---|---|---|
| CVE-2025-31324 (Visual Composer Metadata Uploader, unauthenticated upload) and CVE-2025-42999 (deserialization used with it) | Component list contains `VISUAL COMPOSER FRAMEWORK`/`VCFRAMEWORK` (owner, NWA); remote: an unauthenticated **GET** to `/developmentserver/metadatauploader` shows the component is reachable — never a POST/upload; IOC: unexpected `.jsp/.class/.java` files in `/irj/root/`, `/irj/work/`, `/irj/work/sync/` | Notes 3594142, 3604119 (CVE-2025-42999), 3593336 (workaround) |
| RECON, CVE-2020-6287 (LM Configuration Wizard, `/CTCWebService/CTCWebServiceBean`) | Component/patch level from owner against the note; do not call the service | SAP Note 2934135 — confirm in me.sap.com |
| ICMAD, CVE-2022-22536 (ICM request smuggling) | Version/kernel patch level vs the note; HTTP-level testing → `skill_ref('web-injection-http', 'request-smuggling')` under ROE | SAP Note 3123396 — confirm in me.sap.com |
| Gateway/message server ACL gaps | §2–§3 reachability + config evidence | CISA AA19-122A |

If an IOC from the first row is present (a web shell in `/irj/…`), the system is compromised: stop, preserve the
evidence file, state it first in the hand-back, and leave eviction to the operator's incident process.

## 5. Bounded proof

| Tier | Shows | Allowed |
|---|---|---|
| `reached` | Service answers; version/instance known | banner, `/sap/public/info`, `GetVersionInfo`, TCP reachability |
| `reached` + config | ACL/parameter state | provided-admin parameter listing, owner-supplied `secinfo`/`reginfo` |
| authenticated read | What a provided low-privilege identity can read | its own authorisations, report output it is entitled to |
| `effect` | Marker written and read back | only on a registered fixture in a sandbox client with an `state-change` gate; never in a production client |

Never run as proof: gateway OS-command execution (`SAPXPG`/external program start), RFC function modules that write
or execute (for example `SXPG_CALL_SYSTEM`), `/sap/bc/soap/rfc` calls with side effects, transport imports, file
uploads, exploit code.

## 6. False positives and negative controls

- A Web Dispatcher/reverse proxy answering for the application hides ICM headers: fingerprint the backend through
  the start-service or the owner.
- `/sap/public/info` is commonly deactivated: a 404/401 means that service is closed, not that the system is secure.
- Open port ≠ the component: 3299 may be SAProuter while 33NN is the gateway; confirm with service detection.
- The component present but patched (notes applied) answers like an unpatched one at the HTTP level: version/note
  state from the owner decides.

**Completion**: for each SAP host — instance numbers and components recorded; each port reachable from each network
position judged against the expectation table; gateway/message-server/SAProuter ACL state known or explicitly
`owner-evidence-pending`; each CVE row in §4 has a verdict; proof tier stated per finding.
