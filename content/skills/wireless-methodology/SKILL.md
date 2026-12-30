---
name: wireless-methodology
description: "Wi-Fi and Bluetooth testing covers WPA handshakes, enterprise EAP, WPA3 SAE, rogue APs, segmentation, BLE GATT and pairing weaknesses. Wi-Fi and Bluetooth/BLE security testing for authorized wireless assessments — WPA2-PSK handshake and PMKID capture with offline cracking (hashcat mode 22000, behind the operator's crack gate), WPA3-Personal transition-mode and SSID-confusion review, WPA2/WPA3-Enterprise assessment (EAP method matrix, supplicant validation, bounded rogue-RADIUS and relay tests on owned clients), evil-twin/rogue-AP, karma-class and captive-portal tests on owned lab devices, WPS attacks, client-isolation and guest-network segmentation testing, Wi-Fi 6E/7 and WIDS/WIPS considerations, Bluetooth/BLE enumeration, GATT review, pairing weaknesses, BLE sniffing and known-vulnerability checks. Use when the target is radio-layer infrastructure (SSIDs/BSSIDs in scope, corporate or lab Wi-Fi, wireless client fleets, BLE peripherals) — includes strict BSSID/SSID scoping, deauthentication gating, PMF feasibility checks and monitor-mode hardware prerequisites as operator-side context."
cwe: [CWE-287, CWE-294, CWE-295, CWE-300, CWE-306, CWE-521]
---

# Wireless Methodology — Wi-Fi & Bluetooth/BLE

Operator-provisioned tools used here: check `command -v hostapd`, `command -v bluetoothctl`, `command -v hcitool`, `command -v btmgmt`, `command -v bleah`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

**Routing**: this skill owns the *radio layer*: in-scope SSIDs/BSSIDs, their clients, and BLE peripherals.
A BSSID/SSID pair is a destination: everything off the scoped list is out of scope
(`rules/core.md` §1); neighbouring networks in the air are recorded (`record_map`), never touched.

**Hardware prerequisites (operator-side)**: a monitor-mode-capable adapter (and a BLE adapter) passed through to the pod, the scoped BSSID/SSID/channel list and wordlists; a missing adapter or unclear scope goes in the hand-back's `next_objective`. Detail, scoping rules and the tool list: `skill_ref('wireless-methodology', 'tools-scoping')`.

**Gating is stricter here**: radio-layer attacks affect *real users on the air*. A deauthentication disconnects
every client it is sent to; an evil twin with the corporate SSID attacks every device that roams onto it. Treat
each such action as affecting third parties even when the network is in scope; gate it explicitly, never as an
"enabler".

## Method

1. **Passive reconnaissance first** (`references/wifi-recon-enterprise.md`): monitor-mode capture of the
   scoped channels, BSSID/SSID/channel map, security configuration of each in-scope
   network (WPA2-PSK vs Enterprise, WPS state), and client association inventory.
   Passive capture is read-only and ungated.
2. **Offline-capable attacks where they exist** (`references/wifi-recon-enterprise.md`): PMKID capture
   (clientless) or handshake capture (requires a client to (re)associate — see the
   deauth gate below), then conversion for hashcat (mode 22000). **Cracking itself is the
   operator's `crack` gate** in every mode (`rules/core.md` §2); the plan, gate request and
   result handling are `skill_ref('password-auditing-methodology', 'authorised-offline-audit')`.
   WPA3-only SSIDs have no capture to crack; transition-mode SSIDs expose their WPA2 side.
3. **Enterprise/802.1X and WPA3** (`references/wifi-recon-enterprise.md` for Enterprise; `references/wifi-sae-wps-rogue-ap.md` for SAE): passive EAP method inventory,
   supplicant validation review, the method matrix, bounded rogue-RADIUS and relay tests on an
   owned client with a test account; WPA3-Personal transition mode, Dragonblood history and
   SSID confusion.
4. **Active attacks, gated one by one** (`references/wifi-sae-wps-rogue-ap.md`): WPS PIN attacks, evil twin/rogue AP, karma-class and
   captive-portal tests, deauthentication; gates per the table below (deauth `destructive`, never-relaxing per
   `rules/core.md` §2; rogue-AP setup `state-change`).
5. **Segmentation/client-isolation** (`references/wifi-sae-wps-rogue-ap.md`): network-level guest-vs-corporate tests from the
   wireless position, and the ways round isolation that a ping between clients does not show; findings hand off to
   `internal-methodology`.
6. **Bluetooth/BLE** (`references/bluetooth.md`): enumeration, GATT review, pairing
   weakness assessment, then BLE sniffing, patch-level checks for the published
   vulnerabilities and lab-only active confirmation.

## Using the references

| Area | Reference |
|---|---|
| Wi-Fi, always first: passive recon; a WPA2-PSK SSID (PMKID, handshake, cracking gate); an 802.1X SSID (EAP, RADIUS) | `references/wifi-recon-enterprise.md` |
| Wi-Fi: a WPA3 or transition-mode SSID, WPS, a DPP QR code or NFC tag, client isolation claimed, rogue AP, karma and captive portals, 6E/7 and WIDS | `references/wifi-sae-wps-rogue-ap.md` |
| Hardware prerequisites, full scoping rules, tool list | `references/tools-scoping.md` |
| Bluetooth/BLE: enumeration, GATT, pairing weaknesses, app-made security over unpaired links, sniffing, known-vulnerability checks, classic Bluetooth; Matter devices and hubs | `references/bluetooth.md` |

## Gate discipline

| Action | Gate kind (`rules/core.md` §2) | One-line why |
|---|---|---|
| Passive monitoring/capture of in-scope channels | none (read-only) | receiving only |
| Handshake capture *without* forcing (waiting for a natural (re)association) | none | read-only capture |
| Deauthentication (to force a reassociation) | `destructive` | disconnects real users' active sessions — irreversible in effect on the victim's session and never auto-approved |
| PMKID capture (clientless, connects to the target AP) | `state-change` | an active connection to the AP, though it changes nothing persistent |
| WPS PIN attack (online/reaver-class) | `noise` | high-rate lockout-prone requests against the AP; a lockout can DoS the AP's WPS for real users |
| Evil twin / rogue AP (broadcasting the scoped SSID) | `state-change`, and `noise` if it disrupts the real network | introduces an attacker-controlled AP clients may roam to; can break connectivity for real users |
| Credential capture on a rogue AP (Enterprise credential harvesting) | `cred-use`-adjacent: the *use* of a harvested credential against the real network is `cred-use` | captured creds are evidence files first (`rules/core.md` §7/§8) |
| Offline cracking of a captured handshake, PMKID or EAP challenge response (hashcat, john, crackle) | `crack` | the operator's alone in every mode: a word list the rules of engagement name, else `gate_request(kind="crack", …)` with what you checked first (`rules/core.md` §2) |
| EAP relay to the real network's RADIUS, karma/MANA or a captive portal on a live estate | `state-change` and `noise` | only an owned test client and test account; the association it gains is `cred-use` |
| Client-isolation bypass tests (gateway bounce, forged group frames, taking a MAC) | `state-change` | only an owned second client as the victim; taking a real user's or the gateway's MAC diverts their traffic |
| BLE transmission to a device (pairing, replay, injection, relay), SAE/SSID-confusion tests against live infrastructure | `state-change` | owned or ROE-named lab units only; the bond or AP is removed afterwards (`record_cleanup`) |
| Any attack on a neighbouring BSSID/SSID | `out-of-scope` — always denied (`rules/core.md` §1) | not yours; record and stop |

Gate approval is not technical feasibility: read the PMF bits (MFPC/MFPR) first
(`references/wifi-recon-enterprise.md`, "PMF check") and do not request a deauth or rogue-AP gate that
Protected Management Frames rule out for the in-scope clients.

Scoping in one line: every command names only scoped BSSIDs/SSIDs; other networks are recorded (`record_map`), never probed; captured data are evidence files; rogue-AP teardown is a cleanup obligation (`record_cleanup`). Full rules: `skill_ref('wireless-methodology', 'tools-scoping')`.

A foothold through the wireless layer (cracked PSK, harvested Enterprise credential,
rogue-AP-captured session) lands you on the *network* — from there the engagement is
`internal-methodology` (recon, services, pivoting) or `ad-methodology` if domain-joined.
Cracked/harvested credentials: reuse against the real network is `cred-use`. An
Internet-facing service found from the wireless position → the `web-*` skills. IoT
devices met over BLE whose firmware you then obtain → `skill_ref('binary-methodology', 'firmware')`.

A wireless link that bridges into a process-control zone (BLE or radio reaching a PLC, HMI or
industrial gateway; a Wi-Fi position routing to OT addresses) → stop network probing at that
boundary and take `skill_ref('ot-ics-methodology', 'safety-and-scoping')`, whose gating governs
any packet that can reach a process device.

An access card, a tag, or a sub-GHz remote or alarm sensor that is neither Wi-Fi nor Bluetooth →
`skill_ref('hardware-methodology', 'rf-rfid-nfc')`; the device opened, with a serial or JTAG header →
`skill_ref('hardware-methodology', 'debug-interfaces')`.
