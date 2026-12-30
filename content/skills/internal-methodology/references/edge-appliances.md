# Edge & Security Appliances — VPN Gateways, Firewalls, Remote-Admin Tools

Internet-facing security appliances (VPN concentrators, firewalls, remote-access gateways) run as root at the perimeter with the network's full trust position — any management-plane code execution is infrastructure compromise.

⚠️ Version-gated: the CVE table is an Aug 2026 snapshot — pull current KEV/advisories at engagement time and verify versions before quoting any of it.

## Why this surface is different

**Patch ≠ clean.** Ivanti Connect Secure demonstrated factory-reset-with-IOC-persistence surviving patching; FortiGate's legacy SHA-256 hashes survive firmware upgrade unless the admin *re-authenticates* (PBKDF2 re-hashing is not retroactive). Assume compromise artifacts persist through remediation — integrity checking, not patch level, is the real assurance.

## The AD pivot signature

**NTLM authentications (event 4624, logon type 3) into domain controllers from the appliance's internal IP, using non-inventory workstation names under the appliance's own LDAP service account, with no corresponding VPN tunnel** — owning an appliance with a directory bind account makes it a backdoor into the directory. Bridge to `ad-methodology` from here.

## Vendor landscape 2024–26 (representative, not exhaustive)

| Vendor/product | Representative chain | Shape |
|---|---|---|
| Ivanti Connect Secure / Policy Secure | 2024–05 chains (CVE-2023-46805 auth bypass + CVE-2024-21887 command injection; later CVE-2024-21893/21892, 2025 follow-ons) | Unauth RCE; webshells survive patching |
| Fortinet FortiGate SSL-VPN | CVE-2026-24858 (FortiCloud SSO bypass) + legacy SHA-256 config hashes + infostealer reuse ("FortiBleed", Jun 2026) | Credential-exposure event, not one CVE: patching insufficient without forced re-login + rotation |
| Palo Alto PAN-OS GlobalProtect | CVE-2026-0257 (auth bypass, KEV May 2026): HTTPS cert reused for auth-override cookies without signature verification → forge cookies from the TLS cert's public key → full VPN session, no credentials. Public PoC (forge_cookie.py). | Product-level flaw: no credentials to rotate, no failed-auth telemetry |
| SonicWall SMA1000 | CVE-2026-15409 (unauth `/wsproxy` WebSocket SSRF → localhost-only services) + CVE-2026-15410 (`remove_hotfix` path traversal → root). Worked chain: wsproxy tunnel → CouchDB file staging → root. ORANGETAIL webshell, LDAP sniffing. | Both KEV Jul 2026 |
| Citrix NetScaler ADC/Gateway | "Citrix Bleed" session-token theft (CVE-2023-4966), follow-on 2026 CVEs | Session hijack → MFA bypass |
| ConnectWise ScreenConnect / AnyDesk | ScreenConnect auth-bypass + path traversal (CVE-2024-1709/1708) | MSP fan-out: one instance = path into every downstream client |

**Testing order on any internet-facing appliance in scope:**

1. Fingerprint make/model/version from the portal (login page, `/global-protect/login.esp`, `/remote/login`, `/dana-na/auth/url_default/welcome.cgi`, `/cgi-bin/welcome`, `Server`/`X-Forwarded` headers) and map against current advisories + KEV.
2. Known-CVE first. The table is anchors: the exact make/model/version from step 1 and its portal evidence go to the `cve` helper (`internal-methodology` → Version-specific vulnerabilities).
3. On success: harvest *before* anything else — config dumps, session DB,
   LDAP bind credentials, TOTP seeds, certificates.
4. Check for prior compromise while you're in (a finding in itself): unexpected cron/init entries,
   injected JARs in startup paths, webshell files in web roots.
5. Pivot review: what internal credentials does the appliance hold, and
   what do they reach? A VPN gateway that checks passwords with RADIUS over UDP on a shared segment has its own
   weakness (`skill_ref('network-infrastructure-methodology', 'aaa-management-plane')`, RADIUS over UDP).

## Remote-admin tools (TeamViewer/AnyDesk/ScreenConnect/RustDesk)

RMM/RAT tools on the internal segment or internet-facing, often installed ad-hoc by helpdesks. Test: unattended-access configurations, hardcoded/leaked connection passwords in registry/config files (ScreenConnect stores them readable — client-side `Client.config`), weak host passwords, and whether the service runs as SYSTEM (harvest via LSASS or config).

## Next steps

Directory credentials harvested from an appliance → `ad-methodology`
(recon first — identify what the bind account reaches). Internal pivot →
`references/pivot-ligolo-chisel.md`. Config secrets/tokens → standard
credential handling per the harness ground rules.
