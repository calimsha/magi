# Linux Cleanup & Close-Out

Removes what the assessment created, exactly as registered; log/history/timestamp changes are `destructive`-gate only (see `skill_load('internal-methodology')` § Actions Worth Flagging).

## Cleanup

Default close-out: remove what the assessment created, fixture by fixture and exactly as each was
registered (`record_fixture`, before it existed: `rules/core.md` §2), and revert what it changed, item
by item from the `record_cleanup` entries, then mark each one
`status: resolved` once removed or reverted and verified. Client logs, other users' files and
pre-existing configuration are evidence: they are left as found.

### Remove Assessment-Owned Artifacts

Only the exact paths, entries, accounts and processes you registered or recorded, each after a dry run
that shows what the command names (`ls -ld <path>`, `grep -nF '<line>' <file>`); never a pattern, a date
filter or a directory listing. An artifact that was never registered stays where it is: its removal is a
`destructive` gate (`rules/core.md` §2).

```bash
# Uploaded tools and staging directories you created (exact recorded paths)
rm -f /tmp/<recorded-tool-path> && rm -rf /tmp/<recorded-staging-dir>
shred -u /tmp/<recorded-extract>            # an extract holding client secrets

# A cron entry you added: remove that one line, keep the rest of the crontab
crontab -l > /tmp/<recorded-cron-backup>
grep -vF '<exact recorded cron line>' /tmp/<recorded-cron-backup> | crontab -
crontab -l                                  # verify the remaining entries are the originals

# An SSH key you added: remove that key line only (match its recorded comment/fingerprint)
sed -i '\#<recorded-key-comment>$#d' /root/.ssh/authorized_keys

# A user account you created for the test
userdel -r <recorded-account>

# A config you modified: restore the backup you took before changing it, then compare
cp -p <recorded-backup> <config-path> && diff <recorded-backup> <config-path>
```

Stop and remove your own services/timers, `.bashrc`/profile hooks, firewall rules and
implants the same way: the recorded item only, then verify the original state is back.

### Keep Your Own Commands Out of Shell History

Inside a shell you opened on the target, this affects only that session's history and
is an assessment-hygiene step, not evidence destruction:

```bash
unset HISTFILE      # this session's commands are not written to the history file
```

### Log, History and Timestamp Changes Are Destructive

Truncating, vacuuming or editing system logs (`/var/log/*`, the systemd journal),
deleting or rewriting any history file, and changing timestamps on files you did not
create destroy client evidence. They are not part of cleanup. Do them only when the RoE
explicitly authorizes the specific action and a `destructive` gate naming the exact
files and lines is approved (`rules/core.md` §2); record what was changed with
`record_cleanup`. Other users' history files are never touched.

### Engagement Close-Out Checklist

- Every fixture removed as registered and every `record_cleanup` item reverted, each verified and marked
  `status: resolved`
- C2 implants and sessions you started stopped and their files removed
- Uploaded tools, staging directories and extracts you created deleted from the target
- Persistence you added removed (the recorded cron line, service, SSH key, shell hook)
- Accounts you created deleted; configs and firewall rules you changed restored from backups
- Anything you could not revert listed in the hand-back with its location and owner

## Next steps

Credentials harvested here feed into `ad-methodology` (`skill_ref('ad-methodology', 'credential-access')`) (if
domain-joined and Kerberos tickets were found) or
`skill_ref('internal-methodology', 'credential-reuse')` for reuse across hosts. When that access reaches client data, bound the
proof with `skill_ref('internal-methodology', 'data-impact')`. For maintaining
access to this host, see `references/linux-persistence.md`. For pivoting
from this host to other network segments, see
`skill_ref('internal-methodology', 'pivot-ligolo-chisel')`. If container breakout is needed, see
`containers-methodology` (`skill_ref('containers-methodology', 'docker-fingerprint')`).
