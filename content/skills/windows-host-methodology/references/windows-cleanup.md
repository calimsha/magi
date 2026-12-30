# Windows Cleanup & Close-Out

Removes what the assessment created, fixture by fixture and exactly as registered; log/history/timestamp tampering is `destructive`-gate only (see `skill_load('internal-methodology')` § Actions Worth Flagging).

## Cleanup

Default close-out: remove what the assessment created, fixture by fixture and exactly as each was
registered (`record_fixture`, before it existed: `rules/core.md` §2), and revert what it changed, item
by item from the `record_cleanup` entries, then mark each one
`status: resolved` once removed or reverted and verified. Event logs, other users' files and
pre-existing configuration are client evidence: they are left as found.

### Remove Assessment-Owned Artifacts

Only the exact names and paths you registered or recorded, each after a dry run that shows what the
command names (`Get-Item <path>`, `schtasks /query /tn "<task>"`); never a wildcard, a date filter or a
directory listing. An artifact that was never registered stays where it is: its removal is a
`destructive` gate (`rules/core.md` §2).

```powershell
# Uploaded tools, dumps and staging directories you created
Remove-Item -Recurse -Force C:\Windows\Temp\<recorded-staging-dir>\
Remove-Item C:\Windows\Temp\<recorded-tool>.exe, C:\Windows\Temp\<recorded-dump>.dmp

# A scheduled task, service, account or firewall rule you created
schtasks /delete /tn "<recorded-task>" /f
sc.exe delete <recorded-service>
net user <recorded-account> /delete
netsh advfirewall firewall delete rule name="<recorded-rule>"

# A registry value or config you changed: restore the value/backup you recorded before the change
reg import C:\Windows\Temp\<recorded-backup>.reg
```

Remove your own Run keys, WMI subscriptions and implants the same way (the recorded
item only), then query each location again to verify the original state is back.

### Event Logs and Timestamps Are Destructive

Clearing or editing event logs (`wevtutil cl`, `clearev`, any "clear all logs" loop)
and changing timestamps on files you did not create (`timestomp`, setting
`CreationTime`/`LastWriteTime`) destroy client evidence. They are not part of cleanup.
Do them only when the RoE explicitly authorizes the specific action and a `destructive`
gate naming the exact logs or files is approved (`rules/core.md` §2); record what was
changed with `record_cleanup`. Other users' profiles and histories are never touched.

### Engagement Close-Out Checklist

- Every fixture removed as registered and every `record_cleanup` item reverted, each verified and marked
  `status: resolved`
- C2 implants and sessions you started stopped and their files removed
- Uploaded tools, staging directories, LSASS dumps and credential extracts you created deleted
- Persistence you added removed (the recorded Run key, scheduled task, service, WMI subscription)
- Accounts you created deleted; registry values, configs and firewall rules you changed restored
- Anything you could not revert listed in the hand-back with its location and owner

## Next steps

A SQL Server on the host (sysadmin, impersonation, or its service account) holds credentials of its own: credential objects, Agent proxies, linked-server logins → `skill_ref('internal-methodology', 'databases-mssql')` (MSSQL, Stored credentials).

Credentials harvested here feed into `ad-methodology` (`skill_ref('ad-methodology', 'credential-access')`) (if
domain-joined) or `skill_ref('internal-methodology', 'credential-reuse')` for reuse across hosts.
Reuse harvested credentials on sibling hosts over WinRM / RDP / MSSQL from the
shell you already hold → `skill_ref('internal-methodology', 'credential-reuse')` § Non-AD Credential Reuse
(command forms: `skill_ref('internal-methodology', 'remote-access')`, `skill_ref('internal-methodology', 'databases-mssql')`).
For maintaining access to this host, see the `references/windows-persistence-*` references.
For pivoting from this host to other network segments, see
`skill_ref('internal-methodology', 'pivot-ligolo-chisel')`.
