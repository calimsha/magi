# Wi-Fi — Recon, Capture, Cracking, Enterprise, RADIUS

Scope/ROE: passive capture of in-scope channels is ungated; every active step names its gate in the SKILL.md
table. Neighbouring BSSIDs are `out-of-scope`, never touched (`rules/core.md` §1/§2). Captures and credentials are
evidence files (`rules/core.md` §7/§8).

## Adapter setup

```bash
iw dev                          # what's attached; monitor capability check
iw phy phy0 info | grep -A10 "Supported interface modes"   # must list "monitor"
# enable monitor mode (prefer ip/iw; airmon-ng as the suite's way)
ip link set wlan0 down && iw dev wlan0 set type monitor && ip link set wlan0 up
airmon-ng check kill            # stop interfering processes (network managers) first
```

No monitor mode listed, no adapter, or the interface is the pod's own radio → stop and surface the hardware
prerequisite (SKILL.md).

## Passive recon (always first, ungated)

```bash
# scoped channels only — the scoped BSSID list from engagement.yaml drives this
airodump-ng wlan0mon -c <scoped-channels> --bssid <scoped-bssid> -w /workspace/recon/airdump
```

Record per in-scope network: BSSID, SSID, channel/band, security suite (WPA2-PSK / WPA3-PSK / WPA2-Enterprise from
beacon flags), WPS state, and the client list (MACs, signal, association). Other BSSIDs are recorded (`record_map`)
if engagement-relevant, never probed.

**PMF check (802.11w) — before any management-frame technique.** Read the RSN element in
beacons/probe responses (Wireshark/`tshark` fields `wlan.rsn.capabilities.mfpc` and
`.mfpr`; check the field names against your tshark version): in the RSN Capabilities field
MFPR (required) is bit 6 (mask 0x0040) and MFPC (capable) is bit 7 (0x0080). Read the dissector's two booleans
rather than counting bits by hand, and record the pair per BSSID.
- MFPR=1 (required): clients without PMF cannot associate and deauth/disassoc frames are protected, so
  deauth-to-force-reassociation is not feasible, and a rogue AP copy without PMF attracts no client that requires it.
- MFPC only (optional): PMF-capable clients are protected, legacy clients are not;
  feasibility is per client, so identify the client before gating a step.
- Neither bit: management frames are unprotected.
- WPA3-Personal transition mode is MFPC=1, MFPR=0 by design (WPA2 clients without PMF still join): feasibility is
  per client. WPA3-Personal-only and every WPA3-Enterprise mode require PMF.
- A gate approval is not feasibility: record the PMF state as the reason a deauth step is dropped, request no gate
  for a step PMF rules out, and wait for natural association if the handshake is needed.
- PMF protects the frames, not every state machine around them: an association request spoofed with a client's MAC and
  the power-save bit makes some APs buffer their SA Query, time out and drop that client's keys, so the client is
  disconnected in spite of PMF (seen on Android hotspots, a router, hostapd). It has a deauthentication's effect and its gate,
  `destructive`: an owned client on an owned AP only.

## WPA-PSK: PMKID and handshake capture

**PMKID (clientless, preferred):** WPA2 APs with PMKID caching leak a PMKID to an associating client without a full
handshake; `hcxdumptool`-class tooling (`command -v hcxdumptool`) collects it by *associating with the AP*: a
`state-change` gate item (the least-invasive active capture).

**Handshake (needs a client to (re)associate):**

1. Start the scoped capture: `airodump-ng -c <ch> --bssid <scoped-bssid> -w cap wlan0mon`.
2. Wait for a natural association first (read-only, ungated) — a busy network hands you
   handshakes without any deauth.
3. Only if none comes and the ROE allows: `aireplay-ng --deauth <count> -a <scoped-bssid> -c <client-mac>
   wlan0mon` — **`destructive` gate** (`gate_request(kind="destructive", …)`, `rules/core.md` §2). Targeted (one
   client, one AP, low count), never a broadcast deauth (`-c FF:FF:…`), which hits every client.
4. Verify the capture holds the full 4-way handshake (`aircrack-ng cap.cap` reports
   "1 handshake"), then convert for cracking.

## Cracking (offline, behind the operator's `crack` gate)

Conversion and identification need no gate, nor does a run with a word list the rules of engagement name. **Every other
`hashcat` or `john` run that cracks is the operator's `crack` gate, in every mode** (`rules/core.md` §2): settle your foothold checks, then `gate_request(kind="crack", …)` naming
the hash file, what you checked first and the exact command, and end the turn. Plan and result handling:
`skill_ref('password-auditing-methodology', 'authorised-offline-audit')`.

```bash
# PMKID/handshake → hashcat format: hcxpcapngtool-class (if installed) or the aircrack-ng family.
# hashcat mode 22000 is WPA-PBKDF2-PMKID+EAPOL; 2500 and 16800 are the older formats it replaced.
hcxpcapngtool -o hash.22000 cap.pcapng          # conversion (tool name per install); ungated
hashcat --example-hashes -m 22000 | head        # confirm the line layout; ungated
hashcat -m 22000 hash.22000 <wordlist>          # a crack: a list the rules of engagement name, or this exact command approved
```

Budget (measured WPA speed, wordlist and rules, `-a 9` SSID/MAC candidates):
`skill_ref('password-auditing-methodology', 'attack-budgets')`. A long random PSK is not recovered in any realistic
budget: record "not recovered within <plan>". Long GPU runs are `job_start` jobs with output to a file
(`rules/core.md` §4). A cracked PSK is a credential: `record_cred` referencing the evidence file; reuse against the
network is `cred-use`.

## WPA2/WPA3-Enterprise (802.1X)

Bounded procedure: inspect passively, review client supplicant policy, then test only with an owned test client and
a test account, against the in-scope RADIUS or a lab replica of it. A rogue RADIUS that real users can associate
to is third-party interception: the gated evil-twin case
(`references/wifi-sae-wps-rogue-ap.md` § Evil twin / rogue AP).

1. **Passive method inventory.** `tshark -r <cap> -Y "eap"` shows the EAP exchange; `eap.type` names the outer
   method, and `eap.identity` is the cleartext outer identity. A real user name in the outer identity (instead of
   `anonymous@realm`) leaks account names to anyone in range: a finding that needs no active step.
2. **Method matrix** (what the method gives a server that is not the real one):

   | Method | Server certificate validation | Credential exposed to an impostor |
   |---|---|---|
   | EAP-TLS | mutual: client and server certificates | none from a client that validates; no password exists. Findings: weak CA trust, client certs not bound to the device, no revocation |
   | PEAP / EAP-MSCHAPv2 | the client's choice: CA trust and server-name check | an MSCHAPv2 challenge and response, crackable like NetNTLMv1 (hashcat `5500` format, or `asleap`), when the client does not validate; nothing usable when it does |
   | EAP-TTLS with PAP inner | same | the **plaintext** password reaches the impostor server when the client does not validate |
   | EAP-TTLS / MSCHAPv2, EAP-FAST | same; EAP-FAST adds PAC provisioning | as PEAP; FAST in anonymous PAC provisioning mode is weaker |
   | EAP-PWD (Dragonfly) | password-based, no certificates | implementation flaws: Dragonblood CVEs against hostapd/wpa_supplicant's EAP-pwd (CVE-2019-9495, -9497, -9498) |
   | LEAP, EAP-MD5, EAP-GTC | none or one-way | broken or weak; presence is the finding |

3. **Client validation is the finding.** Read the managed supplicant profiles first (Windows policy "validate the
   server certificate" with the trusted root CA and the permitted server names, macOS/iOS and Android profiles, the
   `wpa_supplicant` `ca_cert` and `domain_suffix_match`/`altsubject_match` settings on Linux fleets). A profile
   without a pinned CA and server name is the finding on its own; demonstrate it once, below, only with the ROE
   line for it.
4. **Bounded demonstration** (gated, one owned test client and one test account): present a lab RADIUS that
   identifies as the SSID's RADIUS to the owned client and see whether it proceeds. Tools, if the operator provides
   them: `hostapd-wpe`, `eaphammer`, and `hostapd-mana` (rogue RADIUS and AP with credential logging); `asleap` and
   hashcat `5500` for a captured MSCHAPv2 pair (cracking is the `crack` gate); `freeradius` and `eapol_test` (from
   the wpa_supplicant source tree) to test EAP behaviour of the in-scope RADIUS with a test account, which asks only
   the RADIUS server. The credential is an evidence file; its use is `cred-use`.
5. **EAP relay** (the `wpa_sycophant`-class approach: forward a victim's PEAP-MSCHAPv2 exchange to the real
   network's RADIUS so that the attacker associates as the victim without cracking) authenticates to the live
   network as that account. It is run only with an owned test client and test account, on an owned or ROE-named
   RADIUS, behind a `state-change` gate; its result is "relay possible against this profile", and the association
   it gains is `cred-use`.
6. **WPA3-Enterprise and 192-bit mode**: PMF is mandatory. 192-bit mode (GCMP-256, HMAC-SHA384, 384-bit
   ECDH/ECDSA) has no transition mode. Read the AKM and cipher lists in the beacon's RSN element and the server
   certificate's key type and chain; a "192-bit" SSID that also offers 128-bit suites is not that mode.

## RADIUS behind the AP

802.1X Wi-Fi logins carry a Message-Authenticator in each packet, so the published RADIUS/UDP forgery (a reject turned
into an accept by an MD5 collision) does not reach them in practice. The same servers often answer logins that are not
EAP: look for a captive portal, MAC authentication and the controller's own admin login, and take each as non-EAP only
if its Access-Request has no `EAP-Message`. When the operator provides a capture of the path between AP or controller
and server, the passive check is
`skill_ref('network-infrastructure-methodology', 'aaa-management-plane')`.

Companion reference: `skill_ref('wireless-methodology', 'wifi-sae-wps-rogue-ap')`.
