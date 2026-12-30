---
status: accepted
---

# Tool output is parsed into observations when a call ends

A scanner's output holds hosts, services and accounts the ledger should know. A worker that copies them by hand is
slow and leaves some out.

## Decision

When a handler or a scout learns that its job has ended, the harness reads the job's output and the latest files
written under `recon/` while it ran, within limits. It does the same at the end of a pipeline. It recognises a format
by its content, or a plain list of names by the program that ran, and records what the parser finds and the ledger
does not hold yet. Map hosts and shares outside a handler's row are left out; login answers keep every host the scope
holds. A synchronous `exec` reads its ended job's NetExec login output through the same job-end path.
When the job's command names NetExec it also reads NetExec's databases in the pod. Of the SMB, WinRM and MSSQL
logged-in relations between a user and a host it reads `userid` and `hostid`; of the SSH and FTP databases the `id`
and `username` of a credential, the `id` and
`host` of a host, and `credid` and `hostid` of their relations. The LDAP database holds no such relation. No password,
credential type, shell state, key data or share remark is read.
Administrative relations are read only for SMB and SSH; WinRM and MSSQL give historical `opened` access.
Such a login is recorded only on a host that the ended job's command names, since whoever runs the tool in the pod
writes to its databases.

**A parse yields observations only**: map facts, inventory entries, a domain's directory objects, a host's shares and
the logins a tool's output shows. It never yields a finding, a credential, a gate or a change of scope. Of a login it
keeps the account and the answer, never the value printed after the account's colon. What a directory object may hold is
a fixed list of attributes and never free text.

A parse that fails does not fail the call. A handler or a scout can still ingest a file itself, with `ingest_file`.

## Considered options

- Workers ingest every file themselves: it rests on each worker remembering to.
- One typed tool per scanner, with fixed flags: every tool's flags would become harness code.
- Directory objects as facts of a host: users and groups belong to a domain, and no host can carry them.
- NetExec's databases copied out of the pod: they hold passwords. The query inside the pod does not select them.
- Treating every administrative relation as a right: NetExec b81f90d writes WinRM's after any accepted login and
  [MSSQL's with a user id in the host-id column](https://github.com/Pennyw0rth/NetExec/blob/b81f90d/nxc/protocols/mssql/database.py#L232-L265).

## Consequences

The harness acts on files a worker wrote, whether or not the worker meant them to be recorded. The kinds of
observation and the rules on what the session may record are the bound.

Output of a bulk kind, such as a list of URLs, is kept as an artifact (ADR-0033).

`docs/architecture/worker-tools.md` tells the formats and the limits on files.
