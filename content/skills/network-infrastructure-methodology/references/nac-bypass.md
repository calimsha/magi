# Wired NAC: 802.1X and MAC Authentication Bypass

Scope/ROE: the port is physical. The pod cannot plug into it; an inline device or a borrowed port is operator-run
with operator-supplied hardware. Read the configuration and capture first; unplugging a device or changing what a
port sees is a `state-change` (a violation can shut the port for its owner, and an err-disabled port stays
down until the switch's administrator re-enables it: have that contact before plugging in).

**Assumption:** 802.1X authenticates the port when the link comes up, not each frame that follows: without MACsec, whatever sits
on the same link and uses the authenticated MAC inherits the session. Where devices cannot speak 802.1X, MAC
authentication bypass (MAB) admits them by address, and the address is the whole credential; it is printed on
the device and sent in every frame.

**Signal:** clients that log 802.1X or an unauthenticated port that gets no address; printers, phones, cameras and badge
readers on the access switches (MAB candidates); phones with a PC port passing a workstation through; switch
output `show dot1x all`, `show authentication sessions`.

## Check the configuration first (read-only, provided access)

| Question | Weak answer |
|---|---|
| Host mode on access ports | `multi-host`: after one authentication any MAC passes, in the first host's VLAN; an access-session limit profile overrides the host mode, so read it too |
| MAB fallback, and what a MAB match grants | full production VLAN for a MAC list or a loose profile |
| MACsec (802.1AE) between host and switch | absent: the inline bypass applies; or present on a `multi-host` port, where a second host without MACsec still sends unauthenticated |
| Open (monitor) mode | `authentication open`: traffic passes without authentication unless a pre-authentication ACL limits it |
| Guest, restricted (auth-fail) and critical (server-dead) VLANs, all off by default | reach production; the critical one opens the port when RADIUS is unreachable (read it, never cut RADIUS to prove it) |
| Port security | no sticky MAC or violation action |

The RADIUS leg between switch and server: `skill_ref('network-infrastructure-methodology', 'aaa-management-plane')`.

## Bypass classes (operator-run, one approved port)

1. **MAC of a MAB device.** With the device's cable or a spare port, present its MAC address. Proof: an address
   on its VLAN and what that VLAN reaches. Not it: profiling rejects the mismatch (DHCP options, OUI, traffic).
2. **Inline bridge behind an 802.1X host.** A small two-interface device sits between the authenticated computer
   and the switch, passes the 802.1X exchange through, and sends its own traffic with the computer's MAC and IP.
   A Linux bridge drops 802.1X link-local frames unless told to forward them
   (`echo 8 > /sys/class/net/br0/bridge/group_fwd_mask`). Public implementations: `nac_bypass`,
   [TrashPandaPaws](https://github.com/BenjiTrapp/TrashPandaPaws); neither is in the image or the manifest
   (operator-supplied with the hardware).
   Proof: traffic from your device on the protected network while the switch still shows only the victim's
   session. Not it: MACsec; a host that leaves or sleeps, after which re-authentication fails.
3. **Behind a multi-host port.** Attach a second device behind a port that already authenticated.

Passive capture while bridging already shows the victim's cleartext protocols: that is interception of a user's
traffic and needs its own line in the ROE.

## What to report

The configuration line that admits the second device, the port and VLAN reached, and what that network offers
(continue with `skill_load('internal-methodology')`). Remediation names the control: MACsec, single-host or
multi-domain mode, restricted VLANs for MAB devices with profiling, closed mode. Radio 802.1X is
`skill_load('wireless-methodology')`.
