# AAA and Management-Plane Validation — TACACS+/RADIUS, Local Fallback, SSH, Credentials

Scope/ROE: vendor-neutral. Judges *who can administer a device and how their actions are controlled*. The default is
config review (A2/A3) and provided test accounts; guessing is credential use, bounded, gated and starts with the lockout
policy (`rules/core.md` §1, §2).

## 1. Map the authentication path (from config or provided CLI)

| Question | IOS/IOS XE | NX-OS | Junos |
|---|---|---|---|
| AAA enabled? | `show running-config \| include aaa new-model` | `show running-config aaa` | `show configuration system authentication-order` |
| Servers | `show aaa servers`, `show running-config \| section tacacs\|radius` | `show tacacs-server`, `show radius-server` | `show configuration system tacplus-server` / `radius-server` |
| Local fallback | method list ends with `local` | `aaa authentication login default group … local` | order contains `password` |
| Authorization/accounting | `aaa authorization commands 15 …`, `aaa accounting …` | `aaa authorization …`, `aaa accounting default` | `system tacplus-server … accounting`, login classes |
| Local accounts | `show running-config \| include username` | `show running-config \| include username` | `show configuration system login` |

## 2. Judgements

- **Local fallback** (`… group tacacs+ local`): the local method is used when the AAA server is *unreachable* (not
  when it rejects). Record weak local accounts. Proving the fallback by taking the server away is a lab-only test.
- **TACACS+** (RFC 8907, TCP/49) obfuscates the body with a shared key; the RFC states it is not adequate protection
  on untrusted paths. Passive capture on a segment you legitimately hold lets an offline key attack run behind the
  `crack` gate. **RADIUS** (RFC 2865, UDP 1812/1813) protects only the password attribute with the shared secret,
  and its response check is an MD5 that can be forged (below); RadSec (RFC 6614, TLS) and RADIUS/DTLS (RFC 7360)
  are the encrypted forms. Look for AAA traffic crossing user networks in cleartext transport.
- **Shared secrets**: weak/short/identical across devices is a finding; their config form (Cisco type 7, Junos `$9$`)
  is recoverable (`references/cisco-ios-nxos-asa.md` §3, `references/junos.md` §3).
- **Authorization and accounting**: AAA without per-command authorization (`aaa authorization commands`) lets any
  authenticated user run privileged commands; no accounting means no record of who changed what.
- **Role limits** — read the role instead of testing writes. IOS `show privilege` and `?` at the prompt list what
  the current level allows; Junos `show cli authorization`; NX-OS `show role`. Attempting a forbidden configuration
  command to "see if it works" enters config mode and is a `state-change`.

### RADIUS over UDP: a reject turned into an accept

**Assumption:** nobody turns a rejected login into an accepted one without the shared secret. The
server's answer is authenticated only by MD5 over the packet and the secret, and a chosen-prefix MD5 collision
lets an on-path attacker replace an Access-Reject with an Access-Accept carrying the same value, knowing neither
secret nor password; the forged packet also sets the attributes, privilege level included.

**Signal:** UDP 1812/1813 (or 1645/1646) between NAS and server across a segment others share.

**Where:** logins sent as PAP, CHAP or MS-CHAPv2: VPN, device administration, captive portals. EAP logins
(802.1X wired and Wi-Fi) already require a Message-Authenticator in each packet and are not reached in practice
(`skill_ref('wireless-methodology', 'wifi-recon-enterprise')` for their EAP methods).

**Test**, passive:

```bash
tshark -r <cap> -Y radius -T fields -e ip.src -e ip.dst -e radius.code -e radius.Message_Authenticator
```

**Proof:** an empty last column on requests (code 1) and answers (2, 3, 11) is exposure; so is a configuration
where the server does not require the attribute from that client or the client does not require it in answers
(FreeRADIUS: `require_message_authenticator`, `limit_proxy_state`). The capture and the setting are the proof:
forging needs an on-path position and, as published, minutes of computation against 30 to 60 second NAS
timeouts (less with more hardware), and is never run against a client's AAA.

**Not it:** RadSec, DTLS or IPsec around the flow; both ends requiring Message-Authenticator.

## 3. SSH and session hygiene

```bash
ssh-audit <ip>                          # kex, ciphers, MACs, host-key types, version-specific warnings
```

Findings: SSHv1 or mixed, CBC/SHA-1/`diffie-hellman-group1-sha1` kex, DSA/small RSA host keys, password
authentication on administrative accounts when keys/AAA are expected, no source restriction (vty `access-class`,
Junos `lo0` filter, NX-OS ACL), no idle timeout, no concurrent-session limit, reachable Telnet.

## 4. Default and weak credentials (bounded)

1. Read the lockout policy first: IOS `login block-for … attempts … within …` and AAA lockout on the server;
   RADIUS/TACACS+ account lockout; Junos `system login retry-options`. An unknown policy means one attempt per
   account, not a loop.
2. Provided credentials are used as their line says. Vendor-default pairs are tried only from the device-class list
   (`skill_ref('internal-methodology', 'default-creds')`), against the device itself, a handful of pairs, `noise`
   gate first; stop on the first lockout or block sign (`rules/core.md` §1).
3. AAA server accounts: use a provided test account to confirm the server rejects/accepts correctly:
   `radtest <user> <pass> <radius-ip> 0 <secret>` (needs the shared secret — provided, never guessed) when
   `command -v radtest` shows freeradius-utils. A tester-owned account is a `state-change` fixture only if it was
   created for the test.
4. A credential that works becomes an evidence reference (`record_cred`), and the reuse question (same password on
   other devices, on the AAA server, on hosts) is answered within ROE only.

## 5. Management-plane separation

Check, from config and reachability: dedicated management VRF/interface or out-of-band network; management
services reachable from user or server networks; management ACLs/RE-protection present and ending in a deny;
SNMP, NTP, syslog and TFTP sources restricted; the AAA servers themselves not reachable from user networks;
NMS/backup consoles that hold device credentials (`skill_ref('internal-methodology', 'infra-high-value')`).
Expected-versus-observed reachability is the finding, evidenced by the pod's own connection attempt plus the ACL
line.

**Completion**: for each device — authentication path, fallback accounts, authorization/accounting state, SSH
audit, management-ACL state and the lockout rule applied are recorded; every credential attempt made is listed with
its gate; every recovered secret is an evidence reference.
