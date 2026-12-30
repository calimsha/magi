# Boot-to-Root — Ordered Workflow for an Authorised Lab Box

Target: a host or small network given as a lab (HTB, THM, VulnHub, local, custom, or your own infrastructure with `--own`) whose objective is flags and a write-up. Each stage ends on a checkable completion criterion; do not start the next stage on a feeling.

## 0. Orient

Read the engagement's scope and mode (`ctf` approves and logs nearly every gate; the `Gate policy:` line at the top of your prompt names exceptions) and the deliverable: `analysis.md` plus `writeup.md` (template headings: Summary, Tools used, Recon, Enumeration, Foothold, Privilege Escalation, Flags, Lessons Learned). Keep the write-up honest as you go: command, then the output that mattered. Done when you can state the scope item you own and where its flags are expected (`user`, `root`, or the challenge's own).

## 1. Recon — complete, not fast

This pass is for a host nothing has mapped. On a row the harness's runs or an earlier session mapped, start from the map and scan further only where the route needs it; the recon steps the row's checklist owes stay owed.

`skill_ref('internal-methodology', 'recon')` owns the commands. The lab-specific bar: **all 65535 TCP ports**, service/version scripts on what answers, top UDP ports (SNMP, TFTP, IPMI, DNS), then names: virtual hosts and subdomains for every web port, TLS certificate SANs, DNS zone data if a resolver answers, and a second look after every new credential or foothold. Done when each open port has a service, version and a one-line hypothesis recorded (`record_map`), and every web port has a content and vhost pass.

A run your brief shows answered met part of this bar: TCP ports and their versions (`ports.tsv`, the 1,000 most common; `ports-all.tsv`, all of them), the 100 most common UDP ports (`ports-udp.tsv`, where `no answer` is no open port), each web port's first content pass (`inputs.tsv`) and, where the map holds a domain of the host, its virtual hosts by one list (`vhosts.tsv`), read with `artifact_query`; the names of the certificates are on the map. DNS, and names, UDP ports and content past those lists are still typed. The exact OS build is asked once an account is held.

## 2. Enumerate by service, then pick hypotheses

| Surface | First moves | Owner |
|---|---|---|
| HTTP(S) | Read the inputs and reactions tables (`inputs.tsv`, `reactions.tsv`); then source, the auth surface and error behaviour | `skill_load('web-methodology')` and the `web-*` skills |
| SMB / NFS / FTP | Guest and null sessions, share listing, anonymous FTP, readable backups and config | `skill_ref('internal-methodology', 'file-services')` |
| SSH / RDP / WinRM / VNC | Banner and version, key/credential reuse once you hold credentials | `skill_ref('internal-methodology', 'remote-access')` |
| Databases / middleware | Unauthenticated access, default accounts, config exposure | `skill_ref('internal-methodology', 'databases-mysql-postgres')`, `skill_ref('internal-methodology', 'middleware')` |
| Kerberos 88, LDAP 389/636, 445 together | A domain controller: this is an AD box | `skill_load('ad-methodology')` |
| SMTP, SNMP, DNS, IPMI, odd ports | Version banners, community strings, zone transfer | `skill_ref('internal-methodology', 'misc-services')` |
| A named product and version | Public advisory, then a vetted PoC | `skill_load('cve-research')` (`skill_ref('cve-research', 'vetting')` for untrusted PoC code) |
| Default or reused credentials | Vendor defaults, credentials found in the box's own files | `skill_ref('internal-methodology', 'default-creds')` |

Rank hypotheses by *evidence times cost*: a version with a public pre-auth bug beats a blind brute force. Brute force is last and is the `crack` gate when it is offline cracking (`rules/core.md` §2).

## 3. Foothold

Prove one hypothesis at a time; record the outcome (`record_attempt`). Three cosmetic variants of the same failing request is the stop signal (`rules/core.md` §9): change the class, not the encoding. On a lab, "the one obvious surface is closed" is suspect: look for the region you did not test (another vhost, a second port, a file type, an authenticated view) before recording a structural dead end. In a lab the people in a chat, a mailbox or a ticket are usually scripted, so one who asks the account you hold for a link or a file is a likely way in. The foothold is done when you have command execution or an authenticated session as a named identity, shown by a command that prints `id`/`whoami` and the hostname, saved to `evidence/`.

## 4. Stabilise

A reverse shell becomes a usable session: `skill_ref('internal-methodology', 'c2-shells')` (listener bookkeeping, PTY upgrade, transfer). Done when the session survives `Ctrl-C`, has a TTY, and you can upload and download files.

## 5. Local enumeration, then privilege escalation

Enumerate before exploiting; most boxes are configuration and credentials, not kernel bugs. First thirty minutes on the foothold: identity and groups, `sudo -l`, SUID/SGID and capabilities, cron and timers, writable files run by root, services and **loopback listeners**, credentials in configs, history, environment and databases, other users, installed software versions (Windows: `whoami /priv`, services and their paths, scheduled tasks, stored credentials, registry autoruns, installed servers). Depth and commands: `skill_ref('linux-host-methodology', 'linux-privesc')`, `skill_ref('windows-host-methodology', 'windows-privesc')`, `skill_ref('linux-host-methodology', 'linux-cred-stores')`, `skill_ref('windows-host-methodology', 'windows-cred-stores')`; credential reuse and domain pivots: `skill_ref('internal-methodology', 'credential-reuse')` and `skill_load('ad-methodology')`. Done when you hold the highest-privilege identity the box offers, proven by `id`/`whoami /all` output in `evidence/`.

## 6. Flags and write-up

```bash
cat /home/*/user.txt /root/root.txt | tee evidence/flags.txt   # Windows: type C:\Users\*\Desktop\*.txt
```

Flags are evidence files; control-plane text carries the reference, not the value (`rules/core.md` §8: on labs the secret gate is off, keep values in files anyway). Write the write-up last, from your `evidence/` commands: the chain from first packet to root flag, the informative dead ends, and the *lesson* (the vulnerability class and why it existed).

## Shared and platform labs: conduct

- Scope is the box or range assigned. The VPN gateway, scoreboard, platform web app and other players' instances are not targets.
- On a shared instance, do not delete or modify other users' files, kill their processes, reset the machine or change shared credentials; leave only what you registered as fixtures and remove it one by one (`rules/core.md` §2).
- No spoilers or flag values in shared channels; the write-up stays in the engagement.
- Rate and noise: a lab tolerates sweeps a client network would not. The harness still refuses a detected burst and opens a `noise` gate; do not reshape the command to get past it.

## Lab habits that do not transfer to client work

Public kernel exploits and anything that can crash the host, mass credential spraying, creating privileged accounts, rebooting or resetting, and wholesale offline cracking are routine on a disposable box and are state changes, noise or `crack` gates on a client engagement.

## Completion

All flags the engagement lists are in `evidence/` files; each stage's proof command and output are saved; fixtures and loose ends are cleaned or recorded; `writeup.md` follows the template and a reader could repeat the chain from it.
