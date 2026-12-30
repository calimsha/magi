
# AD Persistence — Long-Term Access Techniques

Scope/ROE and severity caveats: see `ad-methodology`. File-specific: every
technique here is a post-exploitation persistence primitive, not discovery or
escalation — exercise only in a scoped, time-boxed phase with explicit written
authorization. Its artifacts (object/attribute changes, forged auth material,
patched LSASS, DC registry changes) can disrupt production and aren't always
cleanly remediable (golden tickets and krbtgt-delegation abuse need a *double*
krbtgt reset to fully invalidate; SID History/AdminSDHolder backdoors require
someone to know to look). Keep a precise log of exactly what changed on which
object/host/key so the client can reverse it.

Exec/job paths for alias-only tools and the operator-provisioned tag: `references/tooling.md` § Exec-safe tool invocations.

## Scope

- **Rogue-DC replication** — DCShadow (forged DRSUAPI attribute changes bypassing normal object-modification auditing).
- **Security-descriptor propagation** — AdminSDHolder/SDProp ACE backdoors, generic DACL/ACE object backdoors, Shadow Principals/PAM bastion-forest abuse.
- **In-memory** — Skeleton Key (patching LSASS NTLM + RC4-Kerberos validation).
- **Attribute-based** — SID History injection (mimikatz/DSInternals/pySIDHistory).
- **Ticket forging** — Golden/Silver/Diamond/Sapphire tickets (krbtgt or service-account long-term keys); Golden gMSA (from a stolen KDS root key); krbtgt RBCD/delegation TGT-equivalent minting.
- **DC-local fallback** — DSRM Administrator account + DsrmAdminLogonBehavior.
- **Management-plane** — GPO-based persistence (scheduled task / startup script via an owned or approved GPO, `gPLink` on an owned OU) and ADIDNS persistence (wildcard/record injection in AD-integrated DNS) — both in `references/persistence-misc.md`.

## DCShadow

**Theory**: a machine temporarily registers itself as a domain controller
and pushes an arbitrary attribute change to the domain by forcing a
legitimate DC to replicate from it — the change arrives over `DRSUAPI`
replication rather than a normal LDAP write, so it doesn't generate the
directory-service-object-modification audit events (4662, 5136) that a
SACL-based detection strategy would normally expect. Two things make a
workstation "act like a DC":

1. Registered as a DC: an entry is added under
   `CN=Configuration,DC=DOMAIN,DC=LOCAL` at
   `CN=$HOSTNAME,CN=Servers,CN=Default-First-Site-Name,CN=Sites` with
   `objectClass: server`, `dNSHostName`, and `serverReference` pointing back
   to the workstation's computer object, and the workstation's SPN is
   changed to `GC/$HOSTNAME.$DOMAIN/$DOMAIN` plus the DRS GUID SPN
   `E3514235-4B06-11D1-AB04-00C04FC2DCD2/$HOSTNAME.$DOMAIN`.
2. Able to issue/respond to the relevant DRSUAPI RPC calls: `DRSBind`,
   `DRSUnbind`, `DRSCrackNames`, `DRSAddEntry`, `DRSReplicaAdd`,
   `DRSReplicaDel`, `DRSGetNCChanges`.

Workflow: register → stage the change with `DRSAddEntry` → force a real DC
to replicate from the shadow DC via `DRSReplicaAdd` (which triggers the
real DC's `DRSGetNCChanges` pull) → unregister (`DRSReplicaDel` + revert the Configuration NC
entry and SPN). DCShadow is a **meta-technique**: it pushes another technique's change (SID
History, krbtgt delegation, a DACL backdoor).

**Practice** (mimikatz, Windows only): needs two shells, one with domain admin rights (the "trigger"
shell) and one running as `NT-AUTHORITY\SYSTEM` (the "RPC" shell, obtained
via `process::runp` from the trigger shell).

```
# RPC shell — stage the change
lsadump::dcshadow /object:ObjectToModify /attribute:AttributeToModifyOnTargetedObject /value:NewValueOfTargetedAttribute

# Trigger shell — register the shadow DC, push the staged change, unregister
privilege::debug
lsadump::dcshadow /push
```

**Reporting/detection notes**: needs DA-equivalent already — report as a stealth/persistence
finding, not an escalation path. Detect at the replication layer, not the object layer: alert on
new `CN=Servers` entries under `CN=Configuration` from unknown hosts, unexpected
`DRSReplicaAdd`/`DRSGetNCChanges` sources, DS Replication event IDs (4929/4934) from a non-DC
host. SACL auditing on `CN=Configuration` catches the registration step, not the pushed change.

## AdminSDHolder & DACL-Based Access Retention

**Theory**: `AdminSdHolder` (`CN=AdminSDHolder,CN=SYSTEM,DC=DOMAIN,DC=LOCAL`) is a template
whose DACL the PDC Emulator's SDProp re-applies to every "protected" object every 60 minutes.
Protected objects are members (incl. nested) of `Account Operators`, `Administrators`,
`Backup Operators`, `Domain Admins`, `Domain Controllers`, `Enterprise Admins`,
`Print Operators`, `Read-only Domain Controllers`, `Replicator`, `Schema Admins`,
`Server Operators`, plus the `Administrator` and `krbtgt` accounts individually — members of
the `Domain Controllers`/`RODC` *groups* are protected but the groups themselves are not.
`AdminCount=1` marks an object protected (informative only, not itself exploitable) and also
disables ACE inheritance on it, so an inheritable ACE added to `AdminSdHolder` propagates but
is not inherited by nested group members — plan the abuse ACE accordingly.

**Practice**: add a `Full Control` (or `GenericAll`) ACE for a controlled
principal directly on the `AdminSdHolder` object. At the next SDProp run
(worst case 60 minutes), that principal gains the same right over *every*
protected object in the domain — Domain Admins, `krbtgt`, Account
Operators, all of it.

```bash
# UNIX-like — Impacket dacledit.py
dacledit.py -action 'write' -rights 'FullControl' -principal 'controlled_object' \
  -target-dn "CN=AdminSDHolder,CN=System,DC=DOMAIN,DC=LOCAL" "$DOMAIN"/"$USER":"$PASSWORD"

# inspect
dacledit.py -action 'read' -target-dn "CN=AdminSDHolder,CN=System,DC=DOMAIN,DC=LOCAL" "$DOMAIN"/"$USER":"$PASSWORD"
```

```powershell
# Windows — PowerView
Add-DomainObjectAcl -TargetIdentity "CN=AdminSDHolder,CN=System,DC=DOMAIN,DC=LOCAL" -PrincipalIdentity "$USER" -Rights All -Verbose

# inspect
Get-DomainObjectAcl -SamAccountName "AdminSdHolder" -ResolveGUIDs
```

**Generalized DACL/ACE backdoors**: durable targets also include a
`WriteDACL`/`GenericAll` ACE on a high-value user/computer object, a
`Replicating Directory Changes[-All]` ACE at the domain root (persistent DCSync rights), or
an ACE on a GPO/OU. Same `dacledit.py`/`Add-DomainObjectAcl` tooling; only the target and
granted right change.

**Shadow Principals / PAM (bastion-forest persistence)**: in a
Microsoft PAM/"Red Forest" deployment, a compromised bastion forest can be
used to retain access into the production forest it administers by (1)
marking a low-privileged production-forest user as a Shadow Security
Principal inside the bastion forest, then (2) adding a `Read
Members`/`Write Members` ACE on that Shadow Principal object for a
controlled account — letting the attacker freely add/remove principals
from the shadow group's `member` attribute (and therefore its effective
production-forest privileges) at will, without ever touching the
production forest's own directory. Full bastion/PAM enumeration and
compromise workflow lives in `references/trusts-pam-federation.md` § PAM trust abuse.

**Reporting/detection notes**: diff DACLs on `AdminSdHolder`, the domain root, and Tier-0
objects against a known-good snapshot (BloodHound ACL edges or a scripted
`dacledit.py -action read` diff) — an unexpected write ACE there is a high-confidence backdoor.
`AdminCount=1` on an account no longer in a protected group is a pivot for *stale* privilege
(different problem, same audit query), not the injected backdoor.
