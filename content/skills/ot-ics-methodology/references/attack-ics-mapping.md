# Mapping Findings to MITRE ATT&CK for ICS

Scope: giving each OT finding the ATT&CK for ICS technique ID(s) a client's security team uses, without claiming
an attack was run. Mapping is a labelling step on top of evidence collected passive-first
(`references/safety-and-scoping.md`); it never creates a reason to test.

## Read this before mapping

- **Version.** The matrix at https://attack.mitre.org/matrices/ics/ is v20 (four platforms, twelve tactics). IDs and
  names move between versions, and some older IDs no longer resolve; current IDs include Insecure Credentials T1694,
  Unauthorized Message T1692, Block Communications T1695, Modify Firmware
  T1693 and Command and Scripting Interpreter T1701. The report states the matrix version it used; confirm every ID
  against the live technique page (`https://attack.mitre.org/techniques/<ID>/`) before it is written down, and
  prefer the client's own version if the engagement names one.
- **What a mapping asserts.** "The observed condition would let an adversary use technique X", with the evidence
  that shows the condition. It does not assert that X was performed, and a technique that needs a write, a program
  download or a mode change is mapped from the *documented path* (protocol, function class, target, auth mode),
  not from a test.
- **One finding, the fewest techniques that evidence supports.**

## Tactics (IDs from the matrix)

Initial Access TA0108, Execution TA0104, Persistence TA0110, Privilege Escalation TA0111, Evasion TA0103,
Discovery TA0102, Lateral Movement TA0109, Collection TA0100, Command and Control TA0101, Inhibit Response Function
TA0107, Impair Process Control TA0106, Impact TA0105.

## From evidence to technique

| Evidence (how it was obtained) | Technique(s) |
|---|---|
| Controller, HMI or gateway reachable from the Internet per a scan index (`references/exposure-and-tooling.md`) | T0883 Internet Accessible Device |
| Vendor remote-access or VPN route into the plant; remote-desktop or agent software on an engineering station (passive route evidence) | T0822 External Remote Services, T0886 Remote Services |
| Plant device reachable from the enterprise zone without a documented conduit (route evidence from the IT side) | T0886 Remote Services; T0866 Exploitation of Remote Services only when a vendor advisory applies to the exact version |
| Plaintext industrial protocol on a segment an adversary could join (capture shows no TLS or message authentication) | T0842 Network Sniffing (Discovery), T0830 Adversary-in-the-Middle (Collection) |
| Wireless link into the OT zone with weak or shared keys (`wireless-methodology`) | T0860 Wireless Compromise, T0887 Wireless Sniffing |
| Capture shows a station polling device lists, tags or object lists | T0846 Remote System Discovery, T0861 Point & Tag Identification, T0888 Remote System Information Discovery |
| Capture shows operating-mode reads | T0868 Detect Operating Mode |
| Default, shared or empty credentials on an HMI, historian, engineering software or controller (documented, not tried) | T1694 Insecure Credentials; T0859 Valid Accounts when real accounts are exposed |
| Controller accepts program download, block upload or project transfer without authentication (documented from the protocol and auth mode) | T0843 Program Download, T0845 Program Upload, T0889 Modify Program |
| Parameter, tag, set-point or register writes accepted without authentication (documented) | T0836 Modify Parameter; T1692 Unauthorized Message |
| Mode change (run/stop/program) accepted without authentication (documented) | T0858 Change Operating Mode |
| Device accepts a restart, stop or diagnostic-class command without authentication (documented) | T0816 Device Restart/Shutdown, T0814 Denial of Service |
| Firmware update path unauthenticated or unsigned (from the vendor documentation or an offline image) | T1693 Modify Firmware, T0800 Activate Firmware Update Mode |
| Engineering workstation project files on a share with credentials or logic | T0811 Data from Information Repositories, T0893 Data from Local System |
| Rogue or unexpected master/controlling station in the capture | T0848 Rogue Master |
| Alarm settings or alarm channels writable by an ordinary station (documented) | T0878 Alarm Suppression, T0838 Modify Alarm Settings |
| Historian or SCADA display data modifiable in transit (no integrity on the path) | T0832 Manipulation of View |

The same finding in the report carries: the finding text, its evidence pointer, the Purdue level and zone/conduit,
the technique ID(s), and the *safe next step* (the control that closes it). Do not suggest a way to chain
techniques into a process-impact scenario; a chain is described by naming the findings and the boundary each one
crosses, as in `references/safety-and-scoping.md`.

## What the framework does not do for the engagement

- It does not rate a finding: severity is the path-reach rule in `references/safety-and-scoping.md`.
- It does not replace IEC 62443 zone/conduit language where the client uses that
  (`references/safety-and-scoping.md`); a report may carry both columns.
- It lists adversary behaviour, not defensive coverage: "detectable?" is a separate question the client's SOC
  answers, and is not claimed here.

## Next steps

- A finding that needs a protocol-level statement → `references/protocols.md`, `references/extended-protocols.md`
- Mapping done → hand back the finding set with technique IDs, matrix version and evidence pointers.
