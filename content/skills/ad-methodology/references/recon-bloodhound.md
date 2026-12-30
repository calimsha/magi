# AD Recon — BloodHound Collection & Analysis

## BloodHound Collection & Analysis

Two incompatible generations exist: **BloodHound CE** (web UI on PostgreSQL + Neo4j, ingests
CE-format JSON/ZIP) and **legacy BloodHound 4.x** (Electron desktop on Neo4j). Collect in the
format of the instance that will analyse the data — legacy output does not load into CE, nor
CE into the legacy desktop.

## Which collection to run

Choose it by the engagement:

- **Lab** — a full collection from the start; its `noise` gate is approved at once.
- **Client pentest and any other** — `DCOnly` from the controller first: it needs no gate and holds
  every path made of rights. A full collection contacts every computer of the domain, in scope or
  not: the harness refuses it and opens a `noise` gate until the operator approves it. Ask for it
  when the next hop depends on a session or on local administrators, and say so in the gate.
  `DCOnly` leaves out sessions and the local-administrator, RDP, DCOM and PSRemote rights on the
  computers; `GPOLocalGroup` reads part of those rights from group policy.
- **Red team** — begin with the few LDAP reads the path in hand
  needs (the held account's groups and rights, accounts with a service name or without
  pre-authentication, delegation), spaced. Reading the whole directory is itself seen (Microsoft
  Defender for Identity raises `Security principal reconnaissance (LDAP)`), and `DCOnly` reads it in
  minutes: it is a `noise` gate to ask for yourself. A full collection comes last, if at all.
  SharpHound's `--Throttle`, `--Jitter`, `--LDAPFilter`, `--DistinguishedName` and `--ComputerFile`
  narrow or slow it; RustHound-CE's `--opsec` runs one worker with a one-second delay and up to one
  second of jitter (recent versions; `--help` tells).

A full collection is SharpHound `-c All` (append `,GPOLocalGroup` for GPO local groups; legacy
v1 takes `--collectionmethods All`), bloodhound-ce-python and bloodhound-python `-c All`,
rusthound-ce `-c All` (its default; `-c LdapOnly` keeps to LDAP) and nxc `--collection All`.
Leaving `-c` out is also full: SharpHound, BloodHound.py and nxc then take `Default`, which
visits every computer.

**Collectors** (CE unless marked legacy):
```powershell
# SharpHound v2 (CE collector, C#), from a domain-user context (logon, runas /netonly, PtH, etc.);
# the image ships it as /opt/tools/BloodHound-CE/collectors/sharphound/sharphound_v*_windows_x86.zip
# (staging it on a foothold is an upload: state-change gate)
SharpHound.exe -c DCOnly
SharpHound.exe -c Session --Loop --loopduration 03:00:00 --loopinterval 00:10:00   # session collection over time
```
```bash
# BloodHound.py CE branch (Python, cross-platform, supports pass-the-hash) — in the image off PATH:
# check the path first, missing → hand back the prerequisite (never install it); run it from recon/,
# where --zip writes the zip
command -v /opt/tools/BloodHound-CE.py/venv/bin/bloodhound-ce-python
cd /workspace/recon && /opt/tools/BloodHound-CE.py/venv/bin/bloodhound-ce-python -d <DOMAIN> -u <USER> -p <PASS> -ns <DC_IP> -dc <DC_FQDN> -gc <DC_FQDN> -c DCOnly --zip -op <domain>

# nxc ldap --bloodhound
nxc ldap <DC_IP> -d <DOMAIN> -u <USER> -p <PASS> --bloodhound --collection DCOnly --dns-server <DC_IP>

# RustHound-CE (Rust; also collects AD CS objects, and GPO local groups with -c GPOLocalGroup)
rusthound-ce -d <DOMAIN> -i <DC_IP> -u <USER>@<DOMAIN> -p <PASS> -c DCOnly -z -o /workspace/recon

# CertiHound — AD CS only, CE format (off PATH)
/root/.local/share/pipx/venvs/netexec/bin/certihound -d <DOMAIN> -u <USER> -p <PASS> --dc <DC_IP> -o <OUTDIR>

# Legacy (BloodHound 4.x desktop only): bloodhound-python and rusthound v1 on PATH
cd /workspace/recon && bloodhound-python -d <DOMAIN> -u <USER> -p <PASS> -gc <DC_FQDN> -c DCOnly --zip -op <domain>

# SOAPHound (ADWS-based, also dumps ADCS + AD-integrated DNS)
SOAPHound.exe --buildcache -c c:\temp\cache.txt
SOAPHound.exe -c c:\temp\cache.txt --bhdump -o c:\temp\bloodhound-output
```
A ZIP under `/workspace/recon/` is read when its job ends; one whose result says its domain was
left out is filed again with `ingest_file(path, format="bloodhound-zip", host=<the controller that
served it>)`.

bloodhound-ce-python collects no GPO local groups and no AD CS objects: backfill GPOs with
rusthound-ce `-c GPOLocalGroup` or GPOHound (`references/recon-objects.md` § Group Policy Objects), AD CS with rusthound-ce or
certihound. Certipy 5 has no BloodHound export (the v4 `-bloodhound`/`-old-bloodhound`
switches are gone) — AD CS work chains into `skill_ref('adcs-methodology', 'adcs-enumeration')`.

Analysis runs in the pod's own BloodHound CE instance through two tools. `bloodhound_load`
starts the instance when it is down and reports it (up or starting, the latest 10 upload jobs,
the object count of each kind); with `path` — the collection's ZIP or JSON under
`/workspace/recon/`, CE format only — it also uploads that pod file for CE to ingest, and a
later call with no `path` says when the ingest is complete. `bloodhound_query` runs one
read-only Cypher query on the instance and answers with its nodes, edges and rows, 50 to a
page (`page` 2 is the next 50). The instance has no fixed port: `bloodhound_load` reports it
as `http://127.0.0.1:<port>` with the `admin` login and its password, and the CE web UI —
High Value/Owned marking, custom edges, saved queries — is reached through `exec` at that
address.

Quick-win questions to ask early with `bloodhound_query` (Cypher the endpoint takes; the
community BloodHound Query Library, queries.specterops.io, targets CE):
- **Shadow admins**: principals with sensitive rights (e.g. DCSync) who
  aren't in an obviously privileged group
- **Over-privileged users**: large outbound ACE control surface, often
  chaining to admin
- **Over-privileged computers**: unconstrained/constrained delegation —
  chains into `references/kerberos-delegation.md`
- **Admin computers**: computer A with admin rights on computer B — chains
  into `references/relay-lateral-movement.md` and `references/relay-ntlm.md` (coerce auth on A, relay, dump on B)

After recording a credential (`record_cred`), query that account's groups, its outbound control
edges and the shortest paths from it (`Shortest paths from an account you hold`), then record
what opens work with the record tools. An account the collection's selection did not pick
reaches the engagement's records by no other path.

## Shortest paths from an account you hold

The `acl-edges` step asks this for each account the run holds of the domain: the shortest paths
from that account to the goal's object, or to the privileged groups when the goal names none,
answered as their first hops, the empty list when there is none.

Ask it with `bloodhound_query` from the account as the graph names it (`NAME@DOMAIN`, upper
case), one query to each target:

```cypher
MATCH (s {name: 'BOB@CORP.LOCAL'})
MATCH p = shortestPath((s)-[*1..]->(t))
WHERE t.name = 'DOMAIN ADMINS@CORP.LOCAL'
RETURN p
```

With no goal object named, target the privileged groups in turn: Domain Admins, Enterprise
Admins, Schema Admins, Administrators, Account Operators, Server Operators, Backup Operators,
Print Operators, Replicator, Group Policy Creator Owners, Key Admins, Enterprise Key Admins,
DnsAdmins and Domain Controllers, each as `NAME@DOMAIN`. The collection's selection lists the
domain's own ones; a target the domain does not have returns nothing. A page is 50 rows: read
the next pages while paths remain.

One lead a path, with its first hop as its site — the node after the account on the path, one
token without spaces (e.g. `ENGINEERS@CORP.LOCAL`) — its `claim` what the path reaches and its
`saw` the path's hops. A right on no path to the goal or to a privileged group is data: it says
what the account may write, not a way to the goal, and records no lead. Answer the first hops of
the shortest paths, the empty list when there is none.

## Edges an old habit misses

An edge appears only if both the collector and the CE instance know it, so an empty result is not
"no path".

- **Trusts:** `SameForestTrust` (traversable) and `CrossForestTrust` (not traversable by itself)
  replaced `TrustedBy`; `AbuseTGTDelegation`, `SpoofSIDHistory` (weak SID filtering), `HasTrustKeys`,
  `ClaimSpecialIdentity`, and Authenticated Users/Everyone membership across trusts.
- **Rights:** `WriteAccountRestrictions` (`references/credential-access-acl-spray.md`); ACE
  inheritance is tracked, so read where an edge comes from.
- **Relay:** `CoerceAndRelayNTLMToADCS`/`LDAP`/`LDAPS`/`SMB` edges start at Authenticated Users.
- **Sites:** sites, their servers and subnets, and site-linked GPOs, a path to code execution that
  an OU-only reading does not show. SharpHound collects them from 2.17, so the image's 2.16 does not.
- **AD CS:** ESC11 and ESC16 need a newer SharpHound (2.18) than the image's 2.16
  (operator-provisioned): read them with certipy meanwhile.

```cypher
MATCH p=(:Domain)-[:HasTrustKeys|AbuseTGTDelegation|SameForestTrust]->() RETURN p
MATCH p=()-[:WriteAccountRestrictions]->(:Computer) RETURN p
```


## Effective rights — `allowedAttributesEffective` as the ground truth

BloodHound draws ACL edges, not what the bound identity can actually write on
an object. The directory computes the effective rights per bind — query them
as each held identity against the objects of interest (groups, users, OUs,
GPOs):

```bash
ldapsearch -LLL -H ldap://<DC_IP> -x -D '<USER>@<DOMAIN>' -w '<PASS>' -b '<OBJECT_DN>' -s base \
  allowedAttributesEffective allowedChildClassesEffective sDRightsEffective
```

`allowedAttributesEffective` finds rights BloodHound does not draw — a
single-attribute write such as `groupType` or `userAccountControl` — and
disproves edges that are drawn. A listed attribute can still be refused by a
constraint: setting `TRUSTED_TO_AUTH_FOR_DELEGATION` in `userAccountControl`
needs `SeEnableDelegationPrivilege`, and `msDS-AllowedToDelegateTo` likewise,
so a constraint violation after a positive effective-rights read is the
privilege check, not an ACL miss.

Per-bind computation cuts both ways: re-run the BloodHound collection as every
newly held identity (a collection made as the first low-privilege user shows
neither what a later identity can see nor what it can do), and read the raw
ACE scope and inheritance behind an edge (`Get-DomainObjectAcl -ResolveGUIDs`,
`dacledit.py -action read …`) before acting on it.
