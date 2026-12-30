# VPN / Edge Appliance Assessment — Version, Config, Advisory, Indicators

Scope/ROE: edge appliances (VPN concentrators, firewalls, reverse proxies/ADCs, remote-access gateways) run at the
perimeter with the network's trust; a probe can cut remote access for the whole organisation. Default mode is
**identify, map to advisories, review configuration,
run vendor-documented non-disruptive indicator checks**. Running exploit code needs a `state-change` gate
(`destructive` when the vetting says it crashes or writes), an ROE line naming the device, a maintenance window
and the asset owner on call (`rules/core.md` §2, `references/safe-proof.md`).
Post-access harvest (config dumps, LDAP bind accounts, TOTP seeds) and the AD pivot signature are
`skill_ref('internal-methodology', 'edge-appliances')`.

## 1. Identify product and exact version, with evidence

Record `product`, `version`, `method`, `confidence` as map facts. Methods, best first:

| Method | Confidence | Notes |
|---|---|---|
| Owner-provided read-only access: `show version`, `get system status`, `show system info`, `show ns version`, `tmsh show sys version` | high | Provided credentials need no gate; use them as the line says |
| Operator-supplied support bundle / config export | high | Read offline |
| Vendor-documented unauthenticated version endpoint or static-asset build marker | medium | Compare against a per-build corpus or the vendor's own statement; hotfix builds can share a banner with the vulnerable release |
| Portal fingerprint (title, favicon hash, default certificate subject, paths) | low–medium | Identifies the product family, often not the build |
| Scanner dataset banner | low | A lead only |

Portal paths that identify the family (read the login page, one request each):

| Family | Typical unauthenticated evidence |
|---|---|
| Palo Alto GlobalProtect | `/global-protect/login.esp` |
| Fortinet FortiGate SSL-VPN | `/remote/login` |
| Ivanti Connect Secure / Policy Secure | `/dana-na/auth/url_default/welcome.cgi` |
| Cisco ASA / FTD WebVPN | `/+CSCOE+/logon.html` |
| Citrix NetScaler Gateway | `/vpn/index.html` |
| F5 BIG-IP APM / management UI | `/my.policy`; `/tmui/login.jsp` (a management UI reachable from the Internet is a finding by itself) |
| SonicWall SMA/SSL-VPN | `/cgi-bin/welcome` |

A reverse proxy or WAF in front can answer for the portal: confirm the TLS certificate and headers belong to the
appliance before attributing a version to it.

## 2. Map version to advisories (and say what each needs)

Sources (primary): the vendor PSIRT (Cisco `https://sec.cloudapps.cisco.com/security/center/publicationListing.x`,
Fortinet `https://www.fortiguard.com/psirt`, Palo Alto `https://security.paloaltonetworks.com/`, SonicWall
`https://psirt.global.sonicwall.com/`, Citrix security bulletins at `support.citrix.com`, Ivanti and F5 advisory
pages), NVD (`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-…`), CISA KEV, FIRST EPSS
(`https://api.first.org/data/v1/epss?cve=CVE-…`). KEV for a vendor:

```bash
curl -s https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json \
 | jq -r '.vulnerabilities[] | select(.vendorProject|test("fortinet";"i")) | [.cveID,.dateAdded,.knownRansomwareCampaignUse,.shortDescription] | @tsv'
```

Hand the exact fingerprint (product, version, method, portal evidence) to the CVE helper
(`roles/handler.md` "Helpers"; craft in `skill_ref('cve-research', 'sources')`). For each candidate CVE produce a row:

`CVE | affected range vs this build | configuration prerequisite met? | auth prerequisite | in KEV? | public exploit? | verdict`

Prerequisites decide exposure more often than versions do. Examples:

- Cisco IOS XE CVE-2023-20198/CVE-2023-20273 affect the web UI only when `ip http server` or
  `ip http secure-server` is configured (and are not exploitable on a listener with the matching
  `…active-session-modules none`): `https://www.cisco.com/c/en/us/support/docs/csa/cisco-sa-iosxe-webui-privesc-j22SaA4z.html`.
- Cisco ASA/FTD CVE-2025-20333 (RCE) and CVE-2025-20362 (privilege escalation) are the ED 25-03 pair, tied to
  VPN web services; patching alone does not necessarily evict an actor who
  persisted: `https://www.cisa.gov/news-events/directives/ed-25-03-identify-and-mitigate-potential-compromise-cisco-devices`.
- Cisco IOS/IOS XE SNMP CVE-2025-20352 needs an SNMP read community or v3 credentials (and priv-15 for code
  execution): `https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-snmp-x4LPhte`.
- Appliance hotfix identifiers (`-h1`, build numbers, "fixed in 7.2.x-build") matter: compare the whole build
  string against the advisory's fixed-build table, not the major.minor.
- Long-lived classes to check by name in KEV/NVD for the vendor at hand: Palo Alto GlobalProtect command
  injection (CVE-2024-3400), Fortinet SSL-VPN memory corruption (CVE-2022-42475, CVE-2024-21762), Ivanti Connect
  Secure auth-bypass/injection chains (CVE-2023-46805 + CVE-2024-21887, CVE-2025-0282), Citrix NetScaler session
  leakage/RCE (CVE-2023-3519, CVE-2023-4966), SonicWall SonicOS access control (CVE-2024-40766), F5 iControl REST
  (CVE-2022-1388). Confirm id and affected range in NVD/KEV before quoting.
- Later chains that need no credential to rotate or leave no failed logon (session cookies forged from the TLS
  certificate, a vendor-cloud SSO bypass, a WebSocket proxy into localhost services):
  `skill_ref('internal-methodology', 'edge-appliances')`.

End-of-support is a finding independent of CVEs: CISA's BOD 26-02 addresses end-of-support edge devices
(`https://www.cisa.gov/news-events/directives/bod-26-02-mitigating-risk-end-support-edge-devices`); check the
vendor's end-of-life notice for the model.

## 3. Configuration review

**Without credentials (external view)**

- Management plane on the Internet: admin HTTPS (e.g. FortiGate admin port, PAN-OS management, F5 TMUI, NetScaler
  NSIP, SonicWall management), SSH, Telnet, SNMP (UDP 161). Reachable from the Internet = finding; record the port
  and the login page evidence.
- TLS: `sslyze <ip>:443` — protocol versions, chain, expiry, hostname mismatch; a default or
  self-signed vendor certificate discloses model and often a serial.
- IKE/IPsec (UDP 500/4500): `ike-scan -M <ip>` for the transform and vendor-ID fingerprint; aggressive mode with a
  PSK exposes a group ID and a crackable hash (`ike-scan -A -M <ip>` is `noise`-class; capturing a hash for offline
  cracking needs the `crack` gate and an ROE line).
- Pre-auth portal features: self-service password reset, SSO/SAML endpoints, client-download pages, diagnostic
  pages. Each is attack surface the product's hardening guide usually lets you disable.
- Login flow: whether a second factor is requested is only observable with a credential; use a provided test
  account and record `mfa=observed|not-observed|not-testable`.

**With provided read-only access** (owner credentials, or an exported config reviewed offline)

| Check | Secure state | Red flag |
|---|---|---|
| Admin access | Restricted to management interface/trusted hosts; MFA | Admin reachable on the VPN/WAN interface; shared local admin |
| Local accounts | Named admins; default accounts renamed/disabled | Default usernames, no lockout |
| VPN authentication | Directory/IdP + phishing-resistant or TOTP MFA | Local users only, no MFA |
| Directory bind | Dedicated least-privilege account, LDAPS with certificate validation | Domain-admin-class bind account, cleartext LDAP |
| Pre-auth surface | Only the portal pages needed | Management, diagnostics, legacy clients enabled |
| Logging | Remote syslog, time-synced | Local-only logs, no NTP |
| Firmware | Supported release train, current hotfix | EoS model/release |
| Config secrets | Strong password hashing, re-hashed after upgrade where the vendor requires it | Legacy hash formats retained |

## 4. Indicator-of-compromise checks (read-only, vendor-documented)

"Patched" is not "clean": appliance implants have survived patching and factory reset. Run only checks the
vendor/agency documents as remote and non-disruptive, and treat any positive as an incident, not a finding to keep
testing around.

- Cisco IOS XE web-UI implant check from the advisory (unauthenticated request to the device's own web UI):

  ```bash
  echo '# anonymous: POST /webui/logoutconfirm.html?logon_hash=1 (vendor implant check)'
  curl -sk -H "Authorization: 0ff4fbf0ecffa77ce8d3852a29263e263838e9bb" -X POST "https://<device>/webui/logoutconfirm.html?logon_hash=1" | tee evidence/<host>-iosxe-implant-check.txt
  ```

  A hexadecimal string in the reply means the implant is present (Cisco's advisory, above). A negative reply is
  not proof of a clean device: the advisory pairs it with log review (`%SYS-5-CONFIG_P`, `%WEBUI-6-INSTALL_OPERATION_INFO`,
  unknown local users such as `cisco_tac_admin`/`cisco_support`) that the owner runs.
- Cisco ASA/FTD: CISA's core-dump-and-hunt procedure **reloads the device** and is the asset owner's operation;
  the agent's role is to name the exposure and quote the procedure
  (`https://www.cisa.gov/news-events/directives/supplemental-direction-ed-25-03-core-dump-and-hunt-instructions`).
- Other vendors: the vendor's integrity-checker or tech-support-bundle analyser, run by the owner; ask with
  `gate_request(kind="operator")` for its output.

Positive indicator → stop testing that device, preserve the evidence file, say so first in the hand-back, and let
the operator raise it with the client.

## 5. Output

Per appliance: the product/version row with method and confidence, the CVE verdict table, configuration findings,
IOC result (`not-run`, `negative-not-conclusive`, `positive`), and the proof tier each finding earned
(`references/safe-proof.md`). Severity framing: Internet-exposed + KEV-listed + version/prerequisite match is
critical even at the `reached` tier; an unverified version-only match is reported as "potentially affected,
unverified" and says what would confirm it.

**Completion**: every CVE the helper returned for this fingerprint has a verdict row (`not-affected`,
`affected-unverified`, `affected-detected`, `proven`) with its reason; the management-plane, TLS and IKE checks are
recorded as done or not applicable; the IOC status is stated.
