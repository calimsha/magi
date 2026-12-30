# Databases — Oracle TNS

SID enumeration, default credentials, and odat command execution / file R/W / password-hash theft.

## Oracle TNS

Port 1521 (TNS listener). Enumerate the SID first — most attacks need a valid
SID + credentials.

```bash
nmap -p1521 --script oracle-sid-brute,oracle-tns-version $TARGET
odat sidguesser -s $TARGET -p 1521                    # operator-provisioned (command -v odat); hand back if absent
odat passwordguesser -s $TARGET -p 1521 -d <SID>      # without odat: hydra oracle-listener or manual TNS work
```

Default creds are common (scott/tiger, system/manager, dbsnmp/dbsnmp). With
credentials, `odat` automates the rest: **command execution** via
`dbms_scheduler`, external procedures (`extproc`), or Java stored procedures;
**file R/W** via `utl_file`/Java; and password-hash theft from `sys.user$`
(crack with `hashcat -m 112` for 11g+). The listener itself, if unprotected
(pre-10g or no listener password), accepts `tnscmd10g`-style admin commands.
