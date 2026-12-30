# AD Tooling — Exec-Safe Invocations, Structured Output & Listener Ports

Pod-side invocation table for every alias-only tool the AD references name, the structured-output files to write under /workspace/recon/, and the listener-port booking rule. Scope/ROE: see `ad-methodology`.

## Exec-safe tool invocations

`exec` and `job_start` run **bash** with the pod's exported PATH but **no zsh aliases** (a
`session` is zsh and loads them), so alias-only Exegol tools end in `command not found` there
(the `# Pod tooling` section gives the command of those it lists). The pod runs as root: drop `sudo`,
whose `secure_path` loses `/root/.local/bin` and the other tool directories. Real invocations
(same arguments as the alias; the references use these forms):

| Alias / name | Real invocation |
|---|---|
| `certipy` (5.1.0) | `/opt/tools/Certipy/venv/bin/certipy` |
| `petitpotam.py` (topotam: `listener target`) | `/opt/tools/PetitPotam/venv/bin/python3 /opt/tools/PetitPotam/PetitPotam.py` |
| ly4k PetitPotam (`-method`, `target path`) | `/opt/tools/PetitPotam_alt/venv/bin/python3 /opt/tools/PetitPotam_alt/petitpotam.py` |
| `dnstool.py`, `printerbug.py`, `addspn.py`, `krbrelayx.py` | `/opt/tools/krbrelayx/venv/bin/python3 /opt/tools/krbrelayx/<name>` |
| `dfscoerce.py` | `/opt/tools/DFSCoerce/venv/bin/python3 /opt/tools/DFSCoerce/dfscoerce.py` |
| `shadowcoerce.py` | `/opt/tools/ShadowCoerce/venv/bin/python3 /opt/tools/ShadowCoerce/shadowcoerce.py` |
| `gettgtpkinit.py`, `getnthash.py`, `gets4uticket.py` | `/opt/tools/PKINITtools/venv/bin/python3 /opt/tools/PKINITtools/<name>` |
| `privexchange.py` | `/opt/tools/PrivExchange/venv/bin/python3 /opt/tools/PrivExchange/privexchange.py` |
| `pth-net` | `LD_LIBRARY_PATH=/opt/tools/pth-toolkit/lib/:/opt/tools/pth-toolkit/lib/private/ /opt/tools/pth-toolkit/bin/net` |
| `ldapsearch-ad` | `/opt/tools/ldapsearch-ad/venv/bin/python3 /opt/tools/ldapsearch-ad/ldapsearch-ad.py` |
| `polenum` | `/opt/tools/polenum/venv/bin/python3 /opt/tools/polenum/polenum.py` |
| `bloodhound-ce-python` (off PATH) | `/opt/tools/BloodHound-CE.py/venv/bin/bloodhound-ce-python` |
| `certihound` (off PATH) | `/root/.local/share/pipx/venvs/netexec/bin/certihound` |
| `sccmhunter.py` | `/opt/tools/sccmhunter/venv/bin/python3 /opt/tools/sccmhunter/sccmhunter.py` |
| `SCCMSecrets.py` | `/opt/tools/SCCMSecrets/venv/bin/python3 /opt/tools/SCCMSecrets/SCCMSecrets.py` |
| `sccmwtf.py`, `policysecretunobfuscate.py` | `/opt/tools/sccmwtf/venv/bin/python3 /opt/tools/sccmwtf/<name>` |
| `cmloot.py` | `/opt/tools/cmloot/venv/bin/python3 /opt/tools/cmloot/cmloot.py` |
| `pxethief` | `/opt/tools/PXEThief/venv/bin/python3 /opt/tools/PXEThief/pxethief.py` |
| `pyLAPS.py` | `/opt/tools/pyLAPS/venv/bin/python3 /opt/tools/pyLAPS/pyLAPS.py` |
| `gMSADumper.py` | `/opt/tools/gMSADumper/venv/bin/python3 /opt/tools/gMSADumper/gMSADumper.py` |
| `gpp-decrypt` | `/opt/tools/gpp-decrypt/venv/bin/python3 /opt/tools/gpp-decrypt/gpp-decrypt.py -c <cpassword>` |
| `targetedKerberoast.py` | `/opt/tools/targetedKerberoast/venv/bin/python3 /opt/tools/targetedKerberoast/targetedKerberoast.py` |
| `ms14-068.py` | `python2 /opt/tools/pykek/ms14-068.py` |
| `noPac.py` | `/opt/tools/noPac/venv/bin/python3 /opt/tools/noPac/noPac.py` |
| `tdo_dump.py` | `/opt/tools/tdo_dump/venv/bin/python3 /opt/tools/tdo_dump/tdo_dump.py` |
| pyGoldenGMSA | `/opt/tools/pyGoldenGMSA/venv/bin/python3 /opt/tools/pyGoldenGMSA/main.py` |
| `ntlm_theft` | `/opt/tools/ntlm_theft/venv/bin/python3 /opt/tools/ntlm_theft/ntlm_theft.py` |
| `responder`, `msfvenom`, `evil-winrm`, `proxychains` | `skill_ref('internal-methodology', 'exec-safe-tools')` |

**On PATH under these names**: Impacket's `*.py` entry points
(`ntlmrelayx.py`, `smbserver.py`, `secretsdump.py`, `getTGT.py`, `getST.py`, `smbclient.py`,
`addcomputer.py`, `rbcd.py`, `dacledit.py`, `ticketer.py`, …; no `impacket-*` names exist),
`bloodyAD` (not `bloodyAD.py`), `smartbrute`, `pywhisker`, `keytabextract`,
`relayinformer` (no `uv run`), `rusthound-ce` (CE) and `bloodhound-python`/`rusthound` (legacy),
`coercer`, `mitm6`, `nxc`/`netexec`, `proxychains4`.

**Operator-provisioned** — a tool the references tag this way is not in the image (gpohound,
ntdsdotsqlite, kirbikator and the others tagged). Check `command -v <tool>`
(the operator may have provisioned it under `/opt/my-resources/bin`; call that absolute path in
exec/jobs) and, when absent, never install or download it (core §5). If it is a manifest id
(gpohound, `ouned`, `adfsrelay` and the rest of the manifest), ask for it with
`tool_request(tool="<id>", reason="…")` and call the command it names; otherwise use the
installed alternative the reference names or hand back the exact prerequisite (`<tool>` for
`<step>` on `<target>`).

**Windows-side tools** (Rubeus, Certify, SharpHound, PowerView, mimikatz, Inveigh, …) are not in
the image: the operator's exegol-resources (`/opt/resources/windows/`) may carry them — `ls` to
confirm, missing → hand back — and SharpHound v2 ships under
`/opt/tools/BloodHound-CE/collectors/sharphound/`. Staging any of them on a foothold is an upload
(`state-change` gate; register the file with `record_fixture` before you upload it, `rules/core.md` §2).

## Pod instance

| Instance | Access |
|---|---|
| BloodHound CE (the image's `/opt/tools/BloodHound-CE`) | `bloodhound_load` and `bloodhound_query`; the web UI at the `http://127.0.0.1:<port>` `bloodhound_load` reports — no fixed port (`references/recon-bloodhound.md`) |

## Structured Output

When a handler's or scout's job ends, the harness records the known-format files it wrote under
`/workspace/recon/` (and its stdout when that is one), and after any `nxc`/`netexec` run the nxc
database: domains with their users and flags, groups, computers and memberships, AD CS CAs and
certificate templates with the ESC ids certipy found, shares and their access, hosts and ports. The
result's last line (`ingested: …`) says what it recorded and what it dropped (a handler's output
about another host, names that look like secrets): never retype it with `record_map`. Descriptions,
passwords and hashes are never recorded. Write each tool's structured output there:

| Tool | Structured output |
|---|---|
| `ldapsearch` | `ldapsearch -LLL -H ldap://<DC_IP> -x [-D <USER>@<DOMAIN> -w <PASS>] -b "DC=…" > /workspace/recon/<host>-ldap.ldif` |
| `bloodhound-ce-python`, `bloodhound-python` | `cd /workspace/recon && <collector> … -c DCOnly --zip -op <domain>` (the zip lands in the working directory) |
| `rusthound-ce` | `-z -o /workspace/recon` |
| `enum4linux-ng` | `-oJ /workspace/recon/<host>-e4l` (writes `<host>-e4l.json`) |
| `smbmap` | `--csv /workspace/recon/<host>-smb.csv` (the access is the identity its `-u` names) |
| `certipy` | `find … -json -output /workspace/recon/<dc>` (writes `<dc>_Certipy.json`; its ESC ids hold for the account it ran as) |
| `nmap` | `-oX /workspace/recon/<host>.xml` |
| `naabu` | `-json -o /workspace/recon/<host>-naabu.json` |
| `ffuf` | `-of json -o /workspace/recon/<host>-ffuf.json` |
| `nxc`/`netexec` | nothing to add: its workspace database is read when the job ends |

## Listener Ports

Relay, capture and file-serving tools bind only ports booked with `listener_request` (core §4),
with every unused server disabled. The rule for a protocol-fixed TCP port, the pivot and what
stays the operator's setup, with receiver flag sets: `references/relay-lateral-movement.md`
§ Listener Ports.
