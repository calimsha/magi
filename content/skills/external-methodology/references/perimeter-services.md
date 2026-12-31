# Exposed Services — What Should Not Face the Internet, and the Read-Only Check for Each

Scope/ROE: one in-scope host, one service at a time, at the ROE rate. Every check below stops at the first
answer that proves the exposure (banner, handshake, unauthenticated read of metadata). Reading data, logging in
with guessed credentials or changing state are separate gated steps (`rules/core.md` §2). Anything that answers on
an address you cannot place in scope is `record_map`ped and raised as `new-host` first.

## Expectation matrix

| Service (port) | Expected on the Internet? | Read-only check | Finding threshold | Stop at |
|---|---|---|---|---|
| RDP (3389) | No (VPN/gateway only) | `nmap -sV -p3389 --script rdp-enum-encryption <ip>` | Reachable; NLA/TLS not enforced is added severity | Handshake; no logon attempt |
| SSH (22) | Only if there is a business reason | `ssh-audit <ip>` (`command -v ssh-audit`) | Weak kex/ciphers/host keys, password auth on admin accounts | Algorithm list |
| Telnet (23), VNC (5900), rlogin/rsh | No | banner read | Reachable | Banner |
| SMB (445), RPC (135), NetBIOS | No | `nmap -sV -p445 --script smb2-security-mode,smb-protocols <ip>` | Reachable from the Internet | Protocol/signing flags |
| WinRM (5985/5986) | No | `curl -sk -o /dev/null -w '%{http_code}' https://<ip>:5986/wsman` | Reachable | Status line |
| Databases (1433, 1521, 3306, 5432, 27017, 6379, 9200, 11211) | No | protocol-level hello that answers before auth (e.g. `redis-cli -h <ip> PING`, `curl -s http://<ip>:9200/`, `mongosh --host <ip> --eval 'db.adminCommand({ping:1})'`) | Reachable; **unauthenticated access** is critical | Version/ping reply; no data reads — read metadata only if the ROE names proof depth |
| DevOps/admin UIs (Jenkins, Grafana, Kibana, Prometheus, Consul, etcd 2379, Docker API 2375, Kubernetes API 6443/kubelet 10250) | No | one unauthenticated GET of the version/health path | Reachable and answering without credentials | The version reply; exploitation → `skill_load('containers-methodology')`, `skill_load('cicd-methodology')` |
| Remote-admin tools (ScreenConnect, AnyDesk relay, RMM consoles) | Only the vendor-hardened console | portal fingerprint + version → `references/edge-appliance-assessment.md` | Unpatched or unexpected instance | Version evidence |
| SMTP (25/465/587), IMAP/POP (993/995) | Mail hosts only | `openssl s_client -starttls smtp -connect <ip>:25 </dev/null`, EHLO/banner | Cleartext auth offered before STARTTLS, banner reveals internal names; `AUTH=NTLM` offered: its clients may be relayed (`skill_ref('ad-methodology', 'relay-ntlm')`) | Banner/capabilities; open-relay test is a `state-change` to your own mailbox only |
| DNS (53) | Authoritative only | `dig +short version.bind chaos txt @<ip>`; one recursive query for a name you own; `dig axfr <zone> @<ip>` | Open recursion (amplification), AXFR allowed | One query per check |
| NTP (123), SNMP (161), memcached (11211), SSDP (1900) UDP | No | one packet: `snmpget -v2c -c public <ip> 1.3.6.1.2.1.1.1.0` only after a `noise` decision | Reachable/answering | One response; never amplification-scale traffic |
| TFTP (69), FTP (21) | No | banner, anonymous-login offer | Anonymous access offered | Banner |
| IKE (UDP 500/4500) | VPN endpoints only | `ike-scan -M <ip>` | Aggressive mode + PSK; legacy transforms | Fingerprint |
| Management UIs of network gear (IOS XE web UI, J-Web, FortiGate admin, F5 TMUI) | No | portal fingerprint | Reachable from the Internet | Login page |
| ERP, service desk, SSO, file transfer, remote support, mail gateway (web or SMTP) | Often, by design | product fingerprint, then what it answers before login → `references/product-front-doors.md` | A pre-login surface or build it names | That reference's test |
| VoIP/SIP (5060/5061), SAP, mainframe | Only SBC/Web Dispatcher/etc. | `skill_load('enterprise-applications-methodology')` | Gateway/message server/TN3270 reachable | Per that skill |

## TLS hygiene (every HTTPS/TLS service)

```bash
sslyze <ip>:443 --json_out recon/<host>-sslyze.json
```

Record: protocol versions (TLS 1.0/1.1 enabled), certificate validity and name match, chain completeness,
weak/anonymous ciphers, renegotiation, HSTS presence on web hosts. Deeper transport review:
`skill_ref('web-crypto', 'transport')`. Self-signed or vendor-default certificates on a management service are
a configuration finding *and* a fingerprint.

## Reading the result

- "Open" is not "exploitable". A reachable admin UI is a finding by exposure; a CVE needs the version and
  prerequisite match from `references/edge-appliance-assessment.md`.
- A service answering on a CDN/provider address belongs to the provider: you tested the provider's listener,
  not the client's. Re-check through the proper in-scope path.
- Third-party-hosted SaaS login pages for the client's tenant (SSO, mail) are cloud/identity work
  (`skill_load('cloud-methodology')`), not perimeter findings.

**Completion**: every live in-scope service has a row: *expected* / *exposure finding* (with threshold met and
the stop-point evidence file) / *handed to* (skill); no service is left classed "unknown purpose" without a question
to the operator.
