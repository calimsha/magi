# Exec-Safe Tool Invocations and Exegol Resource Paths

How to run a tool whose name is an alias, and where the target-side tools are. Route back via `skill_load('internal-methodology')`.

## Exec-safe tool invocations

`exec` and `job_start` run **bash** with the pod's exported environment but **without zsh aliases**; only a `session`
(interactive zsh) loads them, so an alias-named tool ends in `command not found` there. The command behind the name works
in both, and the image states it:

- Your assignment's `# Pod tooling` section gives it for the usual tools (`msfconsole`, `msfvenom`, `evil-winrm`,
  `responder`, `whatweb`, `certipy`, `ysoserial`, `jdwp-shellifier`, `http-put-server`, …): paste it as it is, a leading
  `NAME=value` included, and put your arguments after it.
- For any other name, read it from the image's own list: `grep -i '<name>' /opt/.exegol_aliases`. An alias may name another
  alias, and a `function` line runs its tool from the tool's directory: run what is inside its braces.

What that list does not say:

- `john`: call `/opt/tools/john/run/john`. The name resolves on PATH, but by it `john` stops with "Cannot find John home".
- `ssh2john`: `ssh2john.py`, on PATH. `proxychains`, `pc`: `proxychains4`, on PATH.
- `msfconsole`: interactive work in a session, a one-shot module with `-q -x '<commands>; exit'`. `evil-winrm` is
  interactive: a session.
- `ysoserial`: keep the Java 11 path and the `--add-opens` flags of its command. The PATH `java` is 17, where
  TemplatesImpl chains fail with `IllegalAccessError` without them.
- `http-put-server`: the port follows its command (`references/c2-shells.md` → File Transfer).
- **"No version is set for command …"**: a Go tool of the image (`naabu`, `katana`, `nuclei`, `gobuster`, `jsluice`, …) is
  an asdf shim, which obeys the nearest `.tool-versions`. It stops so from `/tmp`, and from a source tree that holds such a
  file. Run it from `/workspace`.

**Not in the image** (exegol:full 3.2.1). Provisioned by the harness: `rmg` (remote-method-guesser), `beanshooter`,
`mongosh`, and `arp-scan`, `arpspoof` once asked for with `tool_request`. The operator's own: `sjet`/`mjet`, `jexboss`,
`weblogicScan.py`, `odat`, `mongo`, `dnscat2`/`dnscat`, `pwncat-cs` (the image has its fork `pwncat-vl`, and `penelope`),
`snmp-check` (use `snmpwalk`; the `snmpcheck` on PATH is net-snmp's
Perl/Tk agent checker: it fails without Tk and is no substitute), IIS-Raid. Where a reference names one, it
runs only if the operator provisioned it: check `command -v <tool>` and `/opt/my-resources/bin/<tool>` (call
a provisioned copy there by that absolute path in exec/jobs). When absent, never install or download it
(core §5): use the installed alternative the reference gives, or hand back the exact prerequisite (`<tool>`
for `<step>` on `<target>`).

**Exegol resources** — `/opt/resources` is the operator's exegol-resources mounted into the pod
(`ls /opt/resources/linux` to confirm; missing → hand back). Target-side tools come from there, served
from a booked `http` port — never fetched from GitHub by the pod or the target: linPEAS
`linux/linPEAS/linpeas.sh`, lse `linux/linux-smart-enumeration.sh`, linux-exploit-suggester
`linux/linux-exploit-suggester.sh`, pspy `linux/pspy/pspy64`, chisel `linux/chisel/chisel64` and
`windows/chisel/chisel64.exe`, ligolo-ng agents `linux/ligolo-ng/agent_linux_amd64` and
`windows/ligolo-ng/agent.exe`, winPEAS `windows/winPEAS/winPEASx64.exe`, PowerUp
`windows/PowerSploit/Privesc/PowerUp.ps1` (`windows/PrivescCheck` holds the source alone, its `dist/` is empty: use
`PrivescCheck.ps1` only where the operator staged a built one), Seatbelt
`windows/SharpCollection/NetFramework_4.0_x64/Seatbelt.exe`, ysoserial.net
`windows/ysoserial.net/ysoserial.exe`, the PUT receiver `linux/http-put-server.py`.
