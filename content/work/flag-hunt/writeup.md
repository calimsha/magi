# <Target/box name> — Writeup

**Platform**: <HTB / THM / VulnHub / local / custom>
**Target**: <IP/hostname>
**Date**: <YYYY-MM-DD>
**Difficulty**: <if applicable>

## Summary

<2-3 sentences once done: how access was gained, end-to-end, for someone
skimming. Write this last.>

## Tools used

<list as they come up — nmap, ffuf, garak, whatever the target actually needed>

## Recon

<Real commands and the output that mattered. Full/raw scan output goes in
`recon/`, referenced here — don't paste 2000 lines of nmap -A output,
paste the 10 lines that mattered.>

```bash
$ nmap -sV -p- <TARGET>
<relevant output>
```

## Enumeration

<Same pattern — command, then the output that led to the next step. Note
dead ends too if they're informative (why a path was ruled out), not just
the path that worked.>

## Foothold / Initial Access

<The actual exploitation steps, in order, with commands and output. This
is the section that should read like a real walkthrough — what you tried,
what happened, what you adjusted.>

## Privilege Escalation

<If applicable — same pattern.>

## Flags

- User: `<flag or N/A>`
- Root/System: `<flag or N/A>`

## Lessons Learned

<What made this box/challenge work the way it did — the actual
vulnerability class, why the misconfiguration existed, what you'd look
for faster next time. This is the part worth keeping even after the
specific box is retired.>
