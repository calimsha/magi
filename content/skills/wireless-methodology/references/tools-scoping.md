# Wireless — Hardware Prerequisites, Scoping Rules, Tools

The gate table is in the `wireless-methodology` spine.

## Hardware prerequisites (operator-side)

Wi-Fi monitoring/injection and BLE sniffing need a monitor-mode-capable
adapter (injection-capable for injection; check `iw phy`/`iwconfig`) and a BLE adapter for the Bluetooth sections,
passed through to the pod; the pod's own radio is not assessment hardware. The worker needs the adapter attached
(`ip link`, `iw dev`), the scoped BSSID/SSID/channel list from `engagement.yaml`, and wordlist access. Missing
adapter or unclear scope → surface it in the hand-back's `next_objective` ("need monitor-mode adapter passed
through for handshake capture against the scoped SSIDs").

## Scoping rules, non-negotiable

- **Scope by BSSID/SSID, not by channel or radio range**: every command that names a
  radio target (`aireplay-ng`/`airodump-ng` BSSID filters, `wpa_supplicant` configs,
  rogue-AP SSIDs) names *only* the scoped identifiers; anything else in the air is
  ignored. Other networks visible in `airodump-ng` output are recorded (`record_map`) and
  raised as `new-host` if they matter to the engagement — never probed.
- **Captured client data and credentials are evidence files** (`rules/core.md` §7/§8):
  handshakes, captured Enterprise credentials, and any client traffic that rode through a
  rogue AP go to `/workspace/evidence/`; notes reference the files. Client MAC
  identities are personal data on client engagements — record the class, not the
  individual where the engagement's rules require it.
- **Rogue AP teardown is a cleanup obligation** (`record_cleanup`):
  record what was stood up, on which interface/channel, and take it down at the end of
  the phase; the teardown is part of the same authorisation, not a new gate.

## Tools

Wi-Fi: `iw`/`iwconfig`, aircrack-ng suite (`airmon-ng`/`airodump-ng`/`aireplay-ng`), `hashcat` (mode 22000;
conversion is in `wifi-recon-enterprise.md`), `hcxdumptool`/`hcxpcapngtool`, `reaver`/`bully` (WPS), `nmap`, `tshark`.
Operator-provisioned, not assumed present (`command -v` first; hand back the exact prerequisite): `hostapd`,
`wpa_supplicant`/`wpa_cli`, `eapol_test`, `hostapd-wpe`, `hostapd-mana`, `eaphammer`, `freeradius`, BLE sniffer
hardware (nRF52840 with nRF Sniffer, a Sniffle-capable TI board, Ubertooth One) and `crackle`. Bluetooth/BLE:
`bluetoothctl`/`btmgmt`/`hcitool`/`hciconfig`/`gatttool` (apt `bluez` set) are operator-provisioned; `bettercap` is
installed for BLE recon (`bleah`-class is not). A missing tool is a stop-and-surface (`rules/core.md` §5).
