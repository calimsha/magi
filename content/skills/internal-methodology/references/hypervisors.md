# Hypervisor Management Planes — vCenter, ESXi, Proxmox, Hyper-V

Backup, monitoring and RMM servers, and the testing order common to all of them, are
`references/infra-high-value.md`. When exploitation crosses into AD technique,
`ad-methodology` takes the chain from there.

⚠️ Version-gated (Aug 2026): CVE rows are representative anchors for the
*shape* of each platform's attack surface — verify current advisories at
engagement time.

### vCenter / vSphere

Control of vCenter is disk-level
read/write on every permitted VM plus console access that bypasses in-guest authentication.
Fingerprint `https://<HOST>/ui` (vsphere-ui), `/rest/com/vmware/cis/session` and `/vsphere-client/`;
version via `/rest/appliance/system/version` (older: `/rest/vcenter/system/version`). Send the exact
build to the `cve` helper before using any CVE anchor. Console access (`vmrc://`) belongs to the screen
lane and still needs the applicable credential-use/state-change approval.

#### `vpxuser`: vCenter-to-ESXi credential path

vCenter creates one privileged local `vpxuser` account per managed ESXi host, with an automatically
generated password rotated every 30 days by default. On VCSA, the encrypted host credentials are in the
vPostgres database; `/etc/vmware-vpx/ssl/symkey.dat` holds the AES key vpxd uses to decrypt them. The
**database row and matching key together** are the credential path — `/etc/vmware-vpx/` in general is not
a plaintext password file. The resulting access is root-level to connected ESXi hosts; do not edit or
replace the key.

Start with host inventory and metadata, not a secrets dump:

```bash
ls -l /etc/vmware-vpx/ssl/symkey.dat /etc/vmware-vpx/vcdb.properties
```

Metasploit reads `vc.vpx_host` and implements the AES-256-CBC decoding/decryption path
using that key. Its `post/linux/gather/vcenter_secrets_dump` module also collects unrelated vmdir,
certificate, database and customization secrets, so its default broad dump is not the minimal-evidence
lane. For an approved credential-access proof, use a reviewed version-matched procedure constrained to
one host: first select only non-secret metadata, then retrieve/decrypt that host's row in protected
memory and store the result as a credential reference.

```sql
-- Metadata only; run through the appliance's existing authorised vPostgres connection
SELECT dns_name, ip_address, user_name, length(password) AS encrypted_password_length
FROM vc.vpx_host
WHERE dns_name = '<APPROVED_ESXI_FQDN>';
```

The reviewed helper removes wrapping `*` characters, Base64-decodes the selected ciphertext, uses its
first 16 bytes as the IV and the raw key represented by `symkey.dat`; verify this against the exact VCSA
build rather than assuming cross-version compatibility. Do not print the key, ciphertext or recovered password.

A recovered vpxuser credential proves privileged **management authentication**, not automatically SSH:
Broadcom's hardening baseline recommends disabling vpxuser shell access. Direct logons appear in ESXi
`hostd.log`/`vpxa.log` and authentication telemetry; unexpected vCenter database/key reads and use of
vpxuser outside normal vCenter management are detection points.

#### vCenter SSO / Golden SAML

The vCenter IdP signing private key in vmdir can sign an assertion for the built-in Administrator and obtain a `VSPHERE-UI-JSESSIONID` without the user's password. On VCSA the source is `/storage/db/vmware-vmdir/data.mdb` (root required); the same file occurs in vCenter backups. Copy/export only the approved IdP key material, not the whole database.

Prerequisites are a matching IdP private key/trust chain, the same vCenter's reachable SSO/UI endpoint,
an exact-version-compatible assertion flow, and explicit credential-access plus `cred-use` approval for
PoC invocation (operator-provisioned, reviewed copy on the approved VCSA only):

```bash
# Original research PoC; only an operator-provisioned, reviewed copy on the approved VCSA
python3 vcenter_saml_login.py -p <APPROVED_DATA_MDB> -t <VCSA>
```

The original parser requires `data.mdb` as input: run it only on the approved local/isolated copy,
register that copy with `record_fixture` and its verified deletion with `record_cleanup`, and retain
only the necessary redacted proof. It targets
the built-in Administrator and prints a live session cookie: using it unchanged therefore requires
approval for that identity, and the cookie is a secret reference, never evidence text. The PoC dates from
2021: check the exact build and the tool's open issues first. Prefer an operator-owned SSO test identity where the reviewed tool supports it.
Detection includes reads of vmdir/backup data, an Administrator UI session without the
normal external IdP/MFA journey, and vCenter audit events showing the issuer, actor, source IP and time.
([PoC](https://github.com/horizon3ai/vcenter_saml_login).)

#### The directory service on 389/636, before any login

**Assumption:** a rejected bind leaves the connection anonymous. vCenter's directory service
(vmdir) has refused a SASL proof yet kept the identity the client claimed on the TCP session, so later LDAP
operations ran as that account, the SSO administrator included, with no password; it was exploited in the wild
in December 2026.

**Signal:** 389/636 of vCenter reachable from the test position on a build older than the vendor's fix.

**Test:** give the exact build to the `cve` helper. The proof needs one connection kept open across the failed
bind and the next request (each `ldapwhoami`/`ldapsearch` call opens its own), so it runs from the reviewed PoC
the helper returns, behind the PoC's own gate (`state-change` with its `build`): fail the bind as the
administrator, then one read on the same session. Creating an SSO account or reading the token-signing key is a
further, gated step. A copied signing key outlives the patch (Golden SAML, above): look for SSO administrators
nobody created.

**Proof:** an object an anonymous bind on a fresh connection is refused.

**Not it:** attributes anonymous users may read anyway.

**Siblings:** any stateful protocol server that records an identity before it checks the proof.

#### Offline VM disk reads through snapshot/clone

Do **not** make a production DC snapshot the default post-exploitation move. First use read-only
inventory to name the VM, datastores, existing snapshots, disk types and encryption. Prefer an
operator-owned test VM containing a synthetic marker. Snapshot creation, clone creation, disk attachment
and later consolidation are separate gated state changes: approve the VM, storage/capacity, network
isolation and duration, register each object with `record_fixture`, and pre-register `record_cleanup`.

1. Reuse an existing approved snapshot if it proves the path. Otherwise create a short-lived snapshot
   **without memory** unless memory is explicitly required; delta growth and snapshots can affect VM
   performance and unsupported disk types/bus sharing can prevent the operation.
2. Clone from the approved point-in-time state or attach the preserved base disk/complete chain to a
   controlled analysis VM **read-only**. A delta disk alone is not the snapshot's complete filesystem:
   the base plus required chain represents the state.
3. Keep the analysis VM off production networks and mount guest filesystems read-only. Booting a clone
   can collide on IP/hostname/domain identity and can change the very disk being examined.
4. Prove one synthetic marker or the metadata/redacted-line standard in `references/data-impact.md`;
   AD offline extraction, if separately authorised, goes to
   `skill_ref('ad-methodology', 'credential-access')`.
5. Detach the analysis disk, delete only the registered clone/snapshot through the approved consolidation
   plan, and verify tasks, inventory and datastore paths show no assessment-owned object left.

Snapshot/clone tasks, new delta/clone files and disk attachments appear in vCenter tasks/events and hostd/vpxa telemetry.

### ESXi hosts directly

Older builds retain OpenSLP RCE (CVE-2021-21974) as a version-gated anchor. Check Host Client
(`https://<HOST>/ui`), SSH/ESXi Shell service state, lockdown mode, Exception Users and vpxuser shell
access before assuming a direct-management path. ESXi Shell and SSH are disabled by default; normal
lockdown leaves DCUI available to authorised accounts, while strict lockdown stops DCUI and can make the
host unmanageable if vCenter is lost and no permitted shell/exception path exists. Troubleshooting
services can be enabled independently of lockdown, so "port 22 open" and "lockdown disabled" are not
interchangeable claims.

```powershell
Get-VMHost -Name <HOST> | Select-Object Name,@{N='Lockdown';E={$_.ExtensionData.Config.adminDisabled}}
Get-VMHost -Name <HOST> | Get-VMHostService |
  Where-Object Key -in 'TSM','TSM-SSH' | Select-Object Key,Running,Policy

$ESXcli = Get-EsxCli -VMHost <HOST> -V2
$ESXcli.system.account.list.Invoke() |
  Where-Object UserID -eq 'vpxuser' | Select-Object UserID,ShellAccess
```

Using an already-enabled shell with an approved credential is `cred-use`; enabling Shell/SSH, changing
lockdown/Exception Users or re-enabling vpxuser shell access is a gated state change with recorded prior
state and verified restoration. These changes can lock operators out or weaken the management boundary;
do not use them merely to avoid the vSphere API. ESXi records authentication in `/var/run/log/auth.log`,
commands and service toggles in `/var/run/log/shell.log`, and management/SDK/tasks in `hostd.log` and `vpxa.log`.

**Proxmox** — the web UI (`:8006`) is a full API; API tokens are often
over-scoped or never rotated. With any privileged token/cookie: `pct`/`qm`
commands give console + disk access to every guest; `/etc/pve/` is a live
FUSE mount of cluster config including the `priv/shadow.cfg` credential
store. Storage-mounted ISO/backup paths double as code-execution lanes
(guest-reinstall with a malicious ISO).

#### A console right on one guest

**Assumption:** console access reaches that guest and nothing else. The console proxies
(`spiceterm`, `vncterm`) run as root on the node and parse what the console *client* sends (SPICE monitor
geometry and clipboard length, VNC pixel format): memory corruption there turns a right on one container or VM
into root on the hypervisor.

**Signal:** tenants, developers or helpdesk holding per-guest rights only (the `PVEVMUser` role includes
`VM.Console`); hosting-provider estates. Look at who holds `VM.Console`, and the node's version.

**Test**, read-only, with the account you were given: `GET /api2/json/access/permissions` lists its
effective privileges per path, `GET /api2/json/version` the release; the release goes to the `cve` helper
(advisory of December 2026). Running the exploit sends malformed protocol data to a root process (crash risk):
gated, and on an owned node where one exists.

**Proof:** of exposure, a console right on a container, or on a VM whose display is a serial terminal, and an
unfixed release.

**Not it:** no `VM.Console` anywhere; a graphical VM console that QEMU serves itself rather than the terminal
proxy.

**Siblings:** any management plane whose console, serial or log relay runs privileged and parses guest or client
bytes.

**Hyper-V / SCVMM** — usually reached *from* AD (the virtualization admins'
accounts) rather than by service exploit; the notable exception is VM
Management Service exposure and, from a guest, the
Hyper-V-escape research line (guest-to-host via vid/vmms bugs — rare,
version-dependent, but check the build's patch level). SCVMM runs as a
high-privilege service account — its SQL backend is a credential target.
