
# Internal Default & Well-Known Credentials

**Default credentials run only through the gated pipelines (`roe.scan.default_credentials: gated`, `roe.depth: testing`): `int-default-login` for non-web services, `ext-default-login` for web products. The harness runs both as steps of a seed's row, once the operator approves the gate that names each endpoint with its product; each endpoint is sent its own product's logins, once. On a client's or a program's target no account is tried more than twice, and a template that tries one more often (Tomcat's, FTP's) is left out; a lab's and the operator's own have no such bound. The detection's journal entry names each template left out where that product was met.** Try defaults before you brute-force. Exhaust the known set for a fingerprinted product first; only then escalate to a real brute-force (per-service mechanics in `references/remote-access.md` / `references/file-services.md` / etc.).

Caveat: a default-cred attempt is still an authentication attempt — it counts toward lockout on accounts that have a policy. A curated per-product list (a few pairs) is safe; don't fall back to a giant wordlist here and call it "defaults."

## Offline lookup — know the pair before you send it

`creds` (DefaultCreds-cheat-sheet, in Exegol) is an offline vendor-default database — look the product up first so you send 2-3 known pairs, not a scan:

```bash
creds search tomcat          # -> product, username, password rows
creds search zabbix
creds update                 # refresh the local DB
```

SecLists ships curated per-product default lists under
`Passwords/Default-Credentials/` — `*-betterdefaultpasslist.txt` (colon-separated
`user:pass`, ready for `hydra -C`) and `default-passwords.csv`:

```bash
ls /usr/share/seclists/Passwords/Default-Credentials/
# tomcat-, mysql-, mssql-, oracle-, postgres-, vnc-, ftp-betterdefaultpasslist.txt, ...
```

## Active default-login scanning

`nuclei` default-login templates cover a large catalogue of web admin consoles:
```bash
nuclei -t http/default-logins/ -u https://<target> -jsonl -o /workspace/recon/<host>-nuclei-default-logins.jsonl
```

For a specific service once you have a curated list, drive `netexec`/`hydra`/
`medusa` with the product list (not a generic wordlist):
```bash
hydra -C /usr/share/seclists/Passwords/Default-Credentials/tomcat-betterdefaultpasslist.txt \
  <target> http-get /manager/html
nxc smb <target> -u admin -p admin --continue-on-success       # netexec, quick known-pair check
```

## Where common defaults live (by surface)

| Surface | Common defaults | Skill |
|---|---|---|
| SNMP | community `public` / `private` | `references/misc-services.md` |
| Databases | MSSQL `sa`:(blank), MySQL `root`:(blank), PostgreSQL `postgres`:`postgres`, Oracle `scott`:`tiger` / `system`:`manager` | the `references/databases-*` references |
| App servers | Tomcat `tomcat`:`tomcat` / `admin`:`admin`, JBoss/WildFly & WebLogic admin consoles, GlassFish `admin`:`adminadmin` | `references/middleware.md` |
| IPMI / BMC | `ADMIN`:`ADMIN` (Supermicro), `root`:`calvin` (Dell iDRAC), `Administrator` (HP iLO) | `references/misc-services.md` |
| Remote access | VNC (no/weak password), RDP/WinRM local admin reuse | `references/remote-access.md` |
| Network gear | `cisco`:`cisco`, `admin`:`admin`, vendor factory pairs | (appliance recon) |
| Web admin panels | product-specific (router UIs, Jenkins, Grafana, Kibana; printers: `references/printers.md`) | `web-auth` |

## Next steps

A working default credential — route into the matching
service skill (the `references/databases-*` references for DB command
execution, `references/middleware.md` for an app-server deploy, `references/c2-shells.md`
to turn a shell into a driven interactive session). Reused local-admin defaults across hosts
are a lateral-movement primitive (`references/credential-reuse.md`); in a domain
context, recovered creds feed `ad-methodology` (`skill_ref('ad-methodology', 'credential-access')`). If defaults fail, the
per-service skills cover targeted brute-forcing.
