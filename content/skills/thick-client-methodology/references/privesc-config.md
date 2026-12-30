# Local Privilege Escalation & Config Attacks

Scope/ROE: enumeration here is read-only on the target host; every *demonstration* on the
target (writing a DLL, restarting a service, changing an ACL) is `state-change`
(`rules/core.md` §2) — some are effectively irreversible on a client host (replacing a
service binary, editing the registry for persistence) and need an explicit revert plan
recorded with `record_cleanup`. On the pod copy, demonstrate freely.

This is the classic thick-client finding class: **elevated code loads something a
non-admin user controls**. Enumerate the boundary, then demonstrate it once.

## Writable install directory

- `Program Files` install that a `Users`-group user can write: a DLL search-order or
  binary-replacement privesc. Record the ACL (Windows: `icacls <dir>`; verify with a
  non-elevated write attempt — actually test it, don't infer from group names).
- User-scope installs (`%LOCALAPPDATA%\Programs\<app>`, the Electron default) that
  *also* register an auto-start elevated context (a service or scheduled task pointing
  at the user-writable path) — the boundary is crossed by what loads it, not where it
  sits.

## DLL search order (Windows)

- Elevated processes loading DLLs from the application directory before `System32`:
  enumerate with Process Monitor-class sysmon traces on a Windows session, or statically:
  which imports are resolvable from a user-writable directory the search order visits
  first (app dir on a user-scope install is the common case).
- Demonstrate: write a proxy DLL (a stub that forwards real exports via
  `LoadLibrary`/ordinal-forwarding and runs the payload) — on the target this is
  `state-change`; get the gate first.

## Insecure services

- Services with unquoted service-image paths containing spaces (`C:\Program Files\Vendor
 \App\Foo.exe`-style paths that resolve ambiguously — the classic unquoted-path
  hijack).
- Services whose binaries live in user-writable directories, or whose *config/dependency*
  files do.
- Weak service ACLs (`sc sdshow`, `accesschk`-class if installed): `SERVICE_CHANGE_CONFIG`
  on an elevated service is a direct privesc — the same gate discipline applies to
  demonstrating it.
- Services running `LocalSystem` but executing through a user-writable script/interpreter
  (bundled script engines, config-driven command lines).

## Named pipes

- A client that exposes a named pipe to the local system (single-machine IPC, or a
  privilege-boundary channel between renderer-like unprivileged and elevated parts):
  enumerate (`pipelist`-class / PowerShell `[System.IO.Directory]::GetFiles("\\.\pipe\")`),
  then check the pipe's security descriptor and message protocol. A pipe that accepts
  commands from any local user and is serviced by an elevated thread is a direct
  privilege boundary. The full procedure — caller-authentication review, boundary control with a
  lower-trust caller, typed argument probes — is `references/ipc-local-services.md`; do it there and bring
  the confirmed boundary back here for the demonstration gate.
- Pipe-name squatting (a lower-trust process creating the name before the server) and
  impersonation-level mistakes are covered in that reference's step 2; symlink/junction races on files the
  handler then touches are noted as the observed primitive class and recorded.

## Auto-start and update persistence

- Registry run keys, Startup folders, scheduled tasks, `launchd`/systemd user units
  pointing at user-writable paths — each elevated auto-start over user-writable code is
  the same finding class as the services above.
- Update channels (`recon-local.md` recorded them): unsigned/HTTP-served update packages
  or a user-writable download cache = arbitrary-code privesc on the *next* update. Don't
  force an update on the target host; document the chain statically plus (at most) a
  pod-side proof.

## Demonstration discipline

1. Enumerate and record the boundary read-only (ledger facts, `rules/core.md` §7).
2. Demonstrate on the pod copy where possible — a local privesc PoC is usually fully
   provable without touching the client host.
3. On the target host: one demonstration run per finding, behind a `state-change` gate,
   with a revert plan in `record_cleanup` before the gate is raised, and the payload class
   (not the payload) in your notes.

## Next steps

- Elevated context confirmed → `references/secrets-memory.md` for what only that context
  can read (service-account credentials, machine-scope DPAPI, elevated process memory).
- Host-level escalation beyond the client's own boundary, once scope covers the host →
  `skill_ref('windows-host-methodology', 'windows-privesc')`; admin/SYSTEM reached →
  `skill_ref('windows-host-methodology', 'windows-discovery')`.
