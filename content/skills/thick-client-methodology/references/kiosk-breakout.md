# Kiosk Breakout — Locked-Down Fullscreen Shells

Scope/ROE: observing the kiosk screen is read-only. Anything that changes the kiosk host,
its peripherals or its back-end (power-cycling a peripheral, changing a device setting,
uploading a test file, opening an application the kiosk did not have open) is
`state-change` (`rules/core.md` §2). The screen helper drives the display and cannot gate:
it hands back the exact step, and the handler raises the gate (`rules/core.md` §5b). Break
out to reach the host the kiosk runs on, not to explore the desktop.

## Identify the lockdown

The profile decides which breakout classes can exist.

| Platform | Typical lockdown | Tell |
|---|---|---|
| Windows | Assigned Access (single or multi-app), Shell Launcher, vendor fullscreen app with no OS lockdown, browser in kiosk mode | Assigned Access refuses most dialogs; a browser kiosk shows print/save/certificate dialogs |
| Linux | WM in kiosk mode, Cage/Weston as the whole session (the compositor is the confinement), browser kiosk under X | no panel, no window decorations, one client |
| Android / iPadOS | screen pinning; on Apple, MDM Single App Mode (supervised devices) or user-enabled Guided Access; single-purpose launcher | system gestures and notification shade; Guided Access is enabled on the device (passcode option), Single App Mode is pushed by MDM: ask or check which, since the exit path differs |
| macOS | no Apple single-app kiosk profile; expect a fullscreen app under MDM configuration profiles or third-party kiosk software; Autonomous Single App Mode (`com.apple.asam`) only lets listed apps lock themselves and needs user-approved MDM | list installed configuration profiles (Profiles in System Settings, or the `profiles` tool with a session); name what is present before treating breakout classes as open |

With a session on the host, `tasklist /v` (the parent chain of the fullscreen app) and the
Assigned Access registry key under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion` name the
profile. Edge and Chrome kiosk modes are launch flags (`--kiosk`, `--kiosk-idle-timeout-minutes`,
Edge `--edge-kiosk-type`).

## Back-end and peripherals first

A kiosk is usually a thin client over a management plane. Map it before touching the
screen: port sweep, then web/API recon of every listener (`web-methodology`, `web-api`).

- Device-management portals and settings APIs are often unauthenticated or default-credentialed
  (the device was assumed trusted); they can hand over the kiosk OS account and change what
  the kiosk shows.
- Peripheral services (scanner, printer, card reader, NFC) expose power and settings APIs. A
  peripheral error state forced through its API is the cheapest breakout trigger: error
  dialogs are the least hardened part of a kiosk UI.
- Input channels decide the rest: physical keyboard (blocked or filtered), on-screen
  keyboard only, touch versus mouse over the screen tool, USB behind the bezel, which
  peripheral writes into an app field.

Record the lockdown profile, the idle-timeout behaviour, every dialog and error state seen
passively, and the state of the flow when you leave it.

## Breakout classes

Try state-free UI doors first, then those needing one state change, then hardware.

| Class | Trigger | Tell |
|---|---|---|
| Dialogs and error states | About, Help, Print, error and support dialogs; errors forced through a peripheral or management API | a hyperlink, Open/Browse button or "contact support" link in a dialog |
| File dialogs | Save As, Open, Export, Import, print-to-file, font or colour pickers; Ctrl+O, Ctrl+S, Ctrl+P | a full file manager; type an executable path in the file-name field |
| Browser in kiosk | address bar (Ctrl+L, Ctrl+O, F6), `file://`, `view-source:`, `javascript:`, `shell:`, devtools if enabled | a second window, a file picker, a rendered local path |
| OS shortcuts | sticky/filter keys (Shift x5), Win+R, Win+E, Win+U, Ctrl+Shift+Esc, Alt+Tab, context menu key | a window or menu outside the kiosk flow |
| Touch and gestures | edge swipes, multi-finger gestures, pinch | the taskbar or action centre appears |
| Drag-and-drop, clipboard | text or files dropped on the app, Ctrl+V into a field that takes paths or URLs | the app opens or processes what was dropped |
| Protocol handlers | `ms-settings:`, `shell:`, `mailto:`, `search:`, registered app schemes typed into a URL field | a new process starts |
| Crash and restart race | input the parser mishandles; act while the shell restarts, before the kiosk app is pinned again | the desktop or explorer visible for a moment |
| Peripheral injection | USB HID, scanner or QR payload decoded into keystrokes or a URL, NFC, card-reader fields | the app accepts peripheral data as commands |
| Network | proxy or DNS the kiosk browser trusts, an unsigned update channel | the kiosk fetches content you control |
| Idle behaviour | what the kiosk does at timeout: reset, screensaver, logout script, management overlay | any window other than the reset flow |

## Driving it through the screen tools

`rules/core.md` §5b is the craft. Kiosk specifics:

- Kiosk flows run on their own timers. Take one screenshot after the expected delay and a
  second only if the first shows a transitional frame; identical frames seconds apart mean
  the screen is stable, so act or hand back.
- Typed text is scope-checked by the harness, not verified by the kiosk. An on-screen
  keyboard over `gui_click` drops and swaps characters: screenshot the field before submitting.
- Capture full-screen state changes, every dialog and verbatim error codes. Fixed-pixel text
  does not scale with `gui_rdp`'s `/size:`; raise `max_width` (cap 1920) for one capture of
  a small region, and say when a line is unreadable.
- `gui_windows` finds an already-open session; a resumed session may be in another language
  or under a timeout overlay.
- The operator may be at the same display: anything on screen you did not put there is
  recorded and handed back before you act on it.
- Evidence is `gui_screenshot(save="evidence/…")`, one per claim: the forced error state,
  the dialog, the escaped application, the shell. The handler gives literals for anything the
  helper types; passwords go through `password_ref`, never inline.

## After the breakout

- Establish what the escape delivered (a file dialog, a browser, a process) and the user
  context (`whoami`, the window's owner). The path is the finding, not the session.
- A file dialog reaches a shell by typing an executable path in its file-name field
  (`cmd.exe`, `powershell.exe`); a browser by Ctrl+S (file picker) or `file://`.
- A refused shell (AppLocker, WDAC) is the lockdown profile: report which control stopped
  you. Bypasses: `skill_ref('windows-host-methodology', 'windows-evasion-policy')` (AppLocker, CLM, signed-binary
  routes).
- The screen helper's job ends at the shell: hand back, and the handler continues with
  `windows-host-methodology` (`windows-discovery`, `windows-cred-stores`, `windows-privesc`) or
  `linux-host-methodology` (`linux-discovery`, `linux-cred-stores`, `linux-privesc`), then
  `internal-methodology` (`remote-access`, `c2-shells`) and `ad-methodology` (`credential-access`). Long
  payloads typed through `gui_type` are slow and a refusal trap.

## Cleanup

A kiosk assessment changes state in two places, the kiosk session and the management plane.
Record each in the cleanup ledger (`record_cleanup`) as it happens:

- Back-end settings changed to force an error state: restore through the API that set them,
  verify with a read, mark resolved only after the verification.
- Processes opened inside the kiosk session (browsers, shells): close them in that session,
  one row each.
- Files or images you upload to the host or a peripheral: register each with `record_fixture` before the
  upload (`rules/core.md` §2), delete it as registered and verify.
- Sessions you authenticated to: log out unless the RoE says to leave them.
- Management-portal log entries you cannot clear: an `artifact` row with `owner=target` and
  the reason. Never tamper with logs.

## Reporting

Remediation set, in the order your chain used it:

1. A real lockdown (Assigned Access or Shell Launcher, or the platform equivalent) with no
   file pickers or printing in the kiosk context; a fullscreen app is not a lockdown.
2. No hyperlinks, Open/Browse buttons or ShellExecute targets in error and help dialogs.
3. Browser kiosk flags and idle reset; AppLocker or WDAC for shell binaries.
4. Accessibility and Win-key shortcut chains disabled in the kiosk profile.
5. Unique per-device credentials; the kiosk OS account is not shown in the device portal.
6. Authenticated, least-privilege management and peripheral APIs.
7. Validation of peripheral data before the app renders or parses it.

Severity: a shell as the kiosk user is high; critical when the chain is unauthenticated
or the kiosk user is over-privileged. Grade the management-plane flaws on their own and
report the chain as one narrative linking the findings. Baseline tiers and caps:
`skill_ref('web-methodology', 'severity')`.

## Gate pointers

Passive observation and offline reading are free. Forcing an error state, changing a
device setting, uploading a file, spawning a browser or shell, and any peripheral or network
injection are `state-change` (`rules/core.md` §2): hand the exact step back to the handler.
