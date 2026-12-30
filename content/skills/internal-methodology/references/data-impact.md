# Sensitive-Data Discovery & Business-Impact Proof

Use this after access to turn a shell, credential or token into a bounded demonstration of what the
client actually stands to lose. The objective is **one reliable proof against a client-named crown
jewel**, not a copy of everything readable. Apply the credential and evidence rules in
`internal-methodology` throughout: secrets stay in approved storage and enter the ledger as references,
never literal values.

## Start with the brief's crown jewels

Write down the client's priority assets and the agreed proof limit before searching. Useful brief
entries name the business process, data owner, expected location, regulatory concern and a safe sample
(for example, "payroll on FS01; metadata plus one redacted row from the operator-created test export").
If the brief does not name them, ask the operator which of these matters most:

1. **Client-defined data**: payroll/HR, payment or health records, customer lists, legal matters,
   mergers, financial reporting, intellectual property and safety/operations records.
2. **Control-plane data**: password-vault contents, backup catalogs and media, CI/CD secrets, signing
   keys, source repositories and deployment configuration.
3. **Identity data**: privileged mailboxes, help-desk tickets, password-reset records and session
   exports.

Scope still wins over a crown-jewel label. A discovered tenant, repository, mailbox or share outside
the approved destinations needs the applicable scope/new-host decision before it is queried.

## Where the data normally lives

| Location | Read-only discovery and bounded proof |
|---|---|
| **SMB/NFS file shares and home directories** | Map share names, effective read identity, directory names, owners and ACLs first. Prioritise shares tied to the brief (Finance, HR, Legal, Engineering, Executive), then select one agreed file. Share-wide readability is not proof that every file is readable: ACLs can change below the root. |
| **SharePoint / OneDrive** | Use the existing M365 evidence-minimisation workflow via `skill_ref('cloud-azure-methodology', 'm365')`: enumerate sites/drives and permissions, then prove one approved item rather than exporting a site or drive. Confirm tenant and workload scope before following a recovered token. |
| **Databases** | Inventory instances, database/schema/table names, owners and permissions. Prefer catalog row estimates to an unbounded `COUNT(*)` on a large production table. If content is required, use an approved test object or a single redacted record with a narrow query; no table dumps. Query mechanics: the `references/databases-*` references. |
| **Mailboxes** | Start with mailbox/folder permissions and folder metadata. Shared executive, finance, legal and help-desk mailboxes are common crown jewels. Use a pre-agreed message/test object; a redacted subject or header is usually enough, so bodies and attachments stay unread. Exchange Online: `skill_ref('cloud-azure-methodology', 'm365')`. |
| **Backup platforms and repositories** | Inventory protected objects, jobs, repository/repository-share ACLs and retention/immutability. Catalog access alone can demonstrate recoverable-data exposure. Restore only to an operator-approved isolated test object; never alter a production job or delete media. Technique and detection context: `references/infra-high-value.md`. |
| **Source-code repositories** | Enumerate organisation/project/repository names, default branches, protected-branch and CI-variable permissions. Prove one agreed file or secret-reference name; do not clone the estate, print CI secrets, or trigger pipelines. Follow recovered cloud tokens only within the provider's authorised account boundary. |
| **Password vaults and key stores** | Record the product, safe/vault/collection names, membership and effective read rights. Existence of a privileged safe plus demonstrated read permission is often sufficient. Retrieve a secret only when the approved impact proof requires its use, and use it without recording its value. |

For a high-value infrastructure platform, its **inventory and ACLs often prove blast radius without
opening client data at all**. Take that cheaper proof first.

## Discovery order and verified tooling

Stay metadata-only until a named asset justifies content inspection. Bound each run by host, share,
directory depth and threads. Check that the tool is already provisioned (`command -v` or the target's executable
inventory); do not download a crawler to make this step possible.

### Share and file metadata first

```bash
# Shares and the supplied identity's effective permissions
nxc smb <TARGET> -u '<USER>' -p '<PASSWORD>' --shares

# NetExec spider_plus with no DOWNLOAD_FLAG: list metadata only; it does not dump files
nxc smb <TARGET> -u '<USER>' -p '<PASSWORD>' -M spider_plus
```

`DOWNLOAD_FLAG=True` opts into downloads; omit that option for the listing lane. The documented invocation
has no `READ_ONLY` option. Scope the target set and exclude shares that the brief does not authorise before
running the recursive walk.

PowerView is AD-specific: use the functions in the reviewed copy, not old cheat-sheet aliases.

```powershell
# Current upstream names (Invoke-ShareFinder / Invoke-FileFinder are older terminology)
Find-DomainShare -ComputerName <HOST> -CheckShareAccess
Find-InterestingDomainShareFile -SharePath '\\<HOST>\<SHARE>' -Include @('*payroll*','*board*')
Get-Acl '\\<HOST>\<SHARE>\<FILE>' | Select-Object Owner,@{N='Access';E={$_.AccessToString}}
Get-Item '\\<HOST>\<SHARE>\<FILE>' | Select-Object FullName,Length,LastWriteTime
```

`Find-DomainShare -CheckShareAccess` tests read access; `Find-InterestingDomainShareFile` returns
matching file metadata, not a bulk download. Both default to broad domain discovery when unconstrained, so retain the host/share filters above.

### Content classifiers: contain their output before running them

**Snaffler** can enumerate shares, classify paths and inspect file contents. Start with share-only mode;
move to content only for an approved host/share and with console context suppressed. Never add `-m`,
which is the option that copies matched files.

```powershell
# Share discovery only on named hosts; no file enumeration
Snaffler.exe -n <HOST> -a -s -v data

# Narrow file classification on named hosts. No -m => no Snaffle/copy directory.
# -j 0 suppresses matched-content context in output; classifiers still read candidate files.
Snaffler.exe -n <HOST> -s -v data -j 0
```

The default sample configuration has `Snaffle = false`, but a supplied config can change that; inspect
any `-z` config before use. `-r` limits the maximum size read for content search, not the sensitivity of what is returned.

**manspider** downloads matches by default. The no-download and quiet switches are mandatory in this
lane; constrain shares/directories and use filename matching before content matching.

```bash
# Filename-only, metadata/log result: no downloads and no matching-content display
manspider <HOST> -d '<DOMAIN>' -u '<USER>' -p '<PASSWORD>' \
  --sharenames '<SHARE>' --dirnames '<APPROVED_DIRECTORY>' \
  -f '<CROWN_JEWEL_FILENAME_REGEX>' -n -q -t 1 -m 3 -mfail 1
```

Here `-n`/`--no-download` prevents file copies and `-q` prevents matching content being printed. Without
`-c`, the example searches filenames rather than file bodies. manspider's documented fallback to guest
and null sessions means a hit does not by itself prove that the supplied identity had access; confirm
that identity's effective ACL/open with NetExec or the ACL commands above.

## Minimal-evidence standard

For each demonstrated object, capture only what the finding needs:

- **Access path**: source host and approved credential/token reference, destination, protocol, identity
  used, timestamp and any pivot used.
- **Object metadata**: canonical path/URL, type, size, owner, modification time and the effective ACL or
  permission that allowed the read. Keep the smallest useful directory listing; paths themselves can be
  sensitive.
- **Sensitivity proof**: the brief's crown-jewel mapping plus either **one redacted line/record** or a
  cryptographic hash of the single approved file. Redaction happens before evidence enters the ledger.
  A hash proves that exact bytes were read, not what they mean; use the redacted line when business
  sensitivity would otherwise be unclear.
- **Boundary statement**: what was not read, copied, restored, modified or exfiltrated, and which parts
  of the reachable estate remain untested.

Do not hash a password, token, low-entropy identifier or small PII sample: the hash can become an
offline guessing verifier. Do not run `Get-FileHash`/`sha256sum` over a huge backup or virtual disk just
to avoid opening it; size, ACL, catalog and owner metadata are the cheaper proof. Any extract created
for approved redaction is registered with `record_fixture`, held only in approved storage, removed by
its `record_cleanup` entry, and verified gone.

### PII and secrets handling

- Prefer operator-created fixtures and synthetic records on the real access path.
- Replace names, account numbers, addresses, message text, tokens and keys with category labels such as
  `[REDACTED EMPLOYEE NAME]`; retain only the field's type and enough structure to support the claim.
- Secrets are references to approved credential storage, never ledger/chat values, screenshots or
  command echoes. Reuse only for the approved proof, then account for them at close-out.
- Screenshots need the same redaction review as text. Crop to the permission/path/proof region rather
  than capturing a mailbox, desktop or document.
- A successful list/open is evidence of read access; it is not evidence that data was exfiltrated.
  Report only the small sample actually read and the separately reasoned potential blast radius.

## Stop rules

Stop the data lane and return to the operator when any of these occurs:

- the agreed metadata or one-record proof is complete;
- the next step requires bulk download, mailbox/database export, repository clone, vault dump, backup
  restore, VM-disk export or a production snapshot/clone;
- the object is outside approved scope, belongs to an unexpected third party, or contains regulated
  data beyond the agreed sample;
- a tool's effective configuration would copy files or print secrets (for example manspider without
  `-n -q`, Snaffler with `-m`, or NetExec with `DOWNLOAD_FLAG=True`);
- content reveals live incident information, legal privilege, a safeguarding concern, or credentials
  whose use would cross an unapproved account/tenant boundary;
- the crawl or query is affecting production performance, generating unexpected authentication
  failures, or approaching a lockout/rate limit.

A stop is not a failed finding. Record the demonstrated permission, the reason the next proof was not
run, and the precise approval needed if a stronger demonstration is still valuable.

## Wording the impact in the finding

Separate **demonstrated access**, **business meaning**, and **untested potential**. Do not inflate one
readable file into "all customer data", and do not call an approved redacted sample "exfiltration".

> Using `<approved credential reference>` obtained from `<source>`, the tester authenticated to
> `<service/host>` as `<identity>` and read `<canonical object path>`. The effective ACL granted
> `<identity/group>` `<permission>`; metadata recorded `<owner>`, `<size>` and `<timestamp>`. One
> redacted `<line/record/field>` confirmed that the object contains `<data category>`, which the client
> identified in the brief as `<crown jewel/business process>`. This demonstrates unauthorised read
> access to `<specific asset>` and a confidentiality impact to `<business process>`. The same access
> path potentially reaches `<bounded class of objects>`, but that wider set was not opened or counted.
> No bulk copy, production restore or data modification was performed; evidence was limited to
> `<metadata/sample>`.

Remediation should name the actual control failure: excessive share/site/mailbox ACL, reusable
credential, exposed backup, missing repository role separation, or an infrastructure management
permission. "Encrypt sensitive data" alone does not remove a demonstrated authorised-read path.

## Next steps

Credentials that enable the access → `references/credential-reuse.md` / the `references/pivot-*` references; host harvesting →
`skill_ref('windows-host-methodology', 'windows-cred-stores')` / `skill_ref('linux-host-methodology', 'linux-cred-stores')`; hypervisor and backup blast radius →
`references/hypervisors.md`, `references/infra-high-value.md`; M365 mail and files →
`skill_ref('cloud-azure-methodology', 'm365')`.
