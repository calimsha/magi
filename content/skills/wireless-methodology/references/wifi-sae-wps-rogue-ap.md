# Wi-Fi — WPA3-SAE, WPS, Rogue AP, Karma, Wi-Fi 6/7, Isolation

Adapter setup, recon, PSK capture/cracking and WPA2/WPA3-Enterprise are in `wifi-recon-enterprise`; the same adapter/gate rules apply here.

Companion reference: `skill_ref('wireless-methodology', 'wifi-recon-enterprise')`.

## WPA3-Personal (SAE)

- **Design:** neither the PMK nor the password can be obtained by a
  passive attack, an active attack or an offline dictionary attack; recovery is only by repeated active guesses
  against a live participant. Hashcat has no SAE mode: a captured SAE exchange is not a cracking target.
- **Dragonblood (2019)**: implementation flaws, mostly patched:
  timing and cache side-channels in the Dragonfly password encoding (CVE-2019-9494 against hostapd and
  wpa_supplicant's SAE), a WPA3-Transition→WPA2 downgrade followed by a dictionary attack on the WPA2 handshake, an
  SAE group downgrade, and resource-exhaustion DoS. Fixes: constant-time derivation and hash-to-element (H2E, IEEE
  802.11-2020); hostapd `sae_pwe=`: 0 hunting-and-pecking only, 1 H2E only, 2 both.
- **Transition mode is the practical finding.** An SSID that advertises both PSK and SAE AKMs (read the AKM
  suites in the RSN element) lets a WPA2 client or a downgraded client present a WPA2 handshake for the **same
  password**, which hashcat `22000` attacks offline: the network is as strong as its WPA2 password. WPA3-only SSIDs
  do not have this exposure. Report the AKM list, the MFPC/MFPR pair and whether H2E is advertised.
- **SSID confusion (CVE-2023-52424)**: several handshakes authenticate
  credentials but not the network name, so a client can be tricked into joining a network that shares its
  credentials while showing the trusted SSID (a VPN may auto-disable). It needs credentials common to two SSIDs
  (one SAE password with hunting-and-pecking, the same 802.1X credential, mesh or FILS; SAE with hash-to-element and
  WPA2-PSK bind the SSID into the key), so the test is a credential-reuse review: list in-scope SSIDs sharing a
  password or identity provider, and test behaviour with an owned client and two owned lab APs only.
  Mitigations: no credential reuse across SSIDs, beacon protection (mandatory for Wi-Fi 7 APs), SSID
  authentication in the handshake. Client patch status varies: check the vendor's advisory.
- **SAE-PK** (WPA3-PK, optional, for shared-password hotspots) binds the password to a public-key fingerprint so that
  someone who knows the password cannot stand up a copy of the network. Three limits: a password meant to stay private can be
  computed from the public key the AP sends when the generator that made it was weak; at the lowest security setting
  (`Sec` 3, 12-character password) a precomputed table finds a second key for the same password in under 12 days
  amortised, about half the time, and serves every network with the same SSID; and the feature does not require client
  isolation, so insiders still reach each other. Where SAE-PK is advertised, review the generator, the `Sec` value and
  password length, and isolation; precomputation is the operator's `crack` decision, a rogue copy is shown to an owned
  client only. Its absence on a shared-password guest or venue network is an observation, not a flaw in itself.
- **Online guessing** against SAE is a `noise` gate with lockout and anti-clogging effects on real users, and is not
  run unless the ROE names it.

## WPS

APs with WPS visible in beacons: `reaver`-class (if installed) or Pixie-Dust-class
attacks (one WPS exchange with the AP, then an offline computation — check the tool's support matrix).
Online PIN attacks are `noise`-gated (high-rate, lockout-prone per the SKILL table; a
WPS lockout disables the AP's WPS for real users — say that in the gate request).
A recovered WPS PIN frequently yields the PSK directly.

## Wi-Fi Easy Connect (DPP)

**Assumption:** onboarding by QR code replaced WPS, so enrollment needs no test. The right to configure a device
rests on knowing its bootstrapping key or a shared code: whoever reads or photographs the label can act as
configurator while the device listens, and put it on their own network.

**Signal:** a DPP QR code or NFC tag on a device, router or its admin UI.

**Test** (owned enrollee; `state-change`; `wpa_supplicant` built with DPP and `wpa_cli`, not in the image: operator-provisioned): note first whether it listens only after a
button or menu action, or always. Then configure it from a second, test configurator with the label's URI:

```bash
wpa_cli dpp_qr_code 'DPP:<rest of the label URI>'                      # a running wpa_supplicant; returns a peer id
wpa_cli dpp_auth_init peer=<id> conf=sta-psk ssid=<test-ssid-hex> pass=<test-pass-hex>
wpa_cli dpp_bootstrap_remove <id>                                      # then reset the device to its own network
```

It replaces the device's network settings: record them first and the reset with `record_cleanup`.

**Proof:** the owned device joins the test network with no action on the device.

**Not it:** a short listening window opened on the device; out of range; a `WIFI:` QR code, which carries a network's name and password, not a device's key.

## Before association: the radio's own code

The passphrase is no boundary against a flaw in the chipset's frame parser or authentication state machine: MediaTek
parts, Wi-Fi 7 included, have had flaws reaching a private network without a valid key and running code from a nearby
transmitter. Record chipset and firmware of the in-scope APs and owned clients, check the vendor advisory, and never fuzz a live AP.

## Evil twin / rogue AP

`hostapd` (or `bettercap`-class if installed) on the pod adapter, broadcasting the scoped SSID with equal-or-better
signal. Gated `state-change` (SKILL table). Operate it on the harness-allocated channel/position, capture what
associates (evidence files; anything a client sends through you is intercepted third-party traffic), and record
teardown with `record_cleanup` at setup time. Never leave one running at phase end.

## Probe requests, Karma and captive portals

- **Passive probe collection** (ungated, receiving only): directed probe requests carry the SSIDs a client
  remembers (an employer, a home, a past location). Record the *class* (counts, whether corporate SSIDs appear in
  probes from unmanaged devices), not a person's list; client MACs are personal data (SKILL.md scoping rules).
- **Karma and MANA behaviour** (an AP answering any directed probe, or "loud" mode answering every remembered SSID)
  is a rogue-AP technique (`hostapd-mana`, `eaphammer`). Clients mostly do not auto-join open networks on a
  bare probe, so a negative result is expected. Run it on an owned lab AP against an owned client first; against a
  live estate it is the evil-twin gate (`state-change`, and `noise` while it affects real users), with teardown
  recorded at setup.
- **Captive portal tests** (an open or portal-fronted guest SSID): review what the portal does with the owned test
  client: HTTP redirect handling, whether credentials or session tokens cross the portal in cleartext, MAC-based
  re-authentication that an owned second client can reuse, and isolation after login. A portal page served by a
  rogue AP to real users is credential interception by construction: only owned test accounts, never a portal that
  asks anyone else for a credential.

## Wi-Fi 6, 6E, 7 and wireless intrusion detection

- **6 GHz (Wi-Fi 6E) and Wi-Fi 7**: WPA3 is mandatory there, so there is no WPA2 handshake or PMKID to capture and
  PMF is on. Assess the SAE/H2E and OWE configuration and the transition SSIDs on the 2.4/5 GHz radios of the same
  AP. Monitoring 6 GHz needs a supporting adapter: check `iw phy` first.
- **WIDS/WIPS** is assessed, not defeated: tell the client's SOC (through the operator) the test window and owned
  test BSSID and client; record whether the system detected the rogue AP or deauthentication and whether its
  containment engaged (WIPS can deauth clients of a rogue AP, including your test client). A detection result is a
  finding either way.

## Client isolation and guest/corporate segmentation

From a *legitimately obtained* position on the wireless network (cracked PSK, provisioned guest credential, or the
ROE's test credential; `cred-use` for a recovered credential): client-to-client reachability (`nmap`/`ping` against
the wireless clients), guest-to-corporate reachability (ARP/route/service probes at the network layer), and AP
management-interface exposure. A peer that does not answer a ping has not shown isolation holds: run the tests below.
The wireless skill demonstrates *the position*; what it reaches is `internal-methodology`'s work.
If the position routes to OT/ICS addresses (PLC, RTU, HMI ranges), probe no further and take
`skill_ref('ot-ics-methodology', 'safety-and-scoping')` before any packet reaches a process device.

### Isolation a direct ping does not test

**Assumption:** client or guest isolation keeps one associated client from reaching or intercepting another. The
standard does not define isolation, and vendors filter at one point.

**Signal:** isolation advertised or configured; several APs or SSIDs bridged to one network.

Ways round it: the group key is shared,
so a client can forge group frames carrying a payload for one victim; a frame sent to the gateway's MAC with the victim's
IP is routed back to the victim; joining with the victim's MAC on another AP or SSID moves its downlink to the attacker;
claiming the gateway's or a server's MAC catches uplink.

**Test** (two owned clients, A and V, in one subnet; `state-change`; root on A; V runs `tcpdump -ni <if> icmp`):

```bash
ping -c 3 <V-ip>                                                       # on A, baseline: V must see nothing
ip neigh replace <V-ip> lladdr <gateway-mac> dev wlan0 nud permanent   # on A: gateway bounce
ping -c 3 <V-ip>                                                       # read V's capture, not A's replies
ip neigh del <V-ip> dev wlan0
```

V's answer is still filtered on its way to A, so A's own output shows loss either way. Group key: connect A and V to the
same BSS at the same time, each with
`timeout 30 wpa_supplicant -i wlan0 -c <test.conf> -dd -K | grep 'received GTK'`, and compare the two values (keys go to
an evidence file); the AirSnitch tool does it with two adapters (`--check-gtk-shared`). MAC takeover and forged
group frames need that tool too (ask by name), with owned MACs only: the gateway's or a server's MAC is never claimed on
a live network, because it takes every client's traffic.

**Proof:** V receives what A's direct ping could not deliver, or V's downlink appears in A's capture. A shared group key
alone is exposure, not a bypass.

**Not it:** per-client group keys plus a router rule dropping client-to-client traffic; isolation simply off (a plainer
finding).

**Siblings:** across SSIDs and bands of one AP; wired hosts whose MAC a client claims.
