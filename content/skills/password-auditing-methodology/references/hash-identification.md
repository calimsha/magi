# Hash Identification

Identification, listing and
example commands are not cracking and need no gate (the harness treats `--identify`, `--hash-info`,
`--example-hashes`, `--keyspace`, `--stdout`, `--show`, `--left`, benchmarks and `--help` that way); a command that
feeds a hash and a candidate source to the engine is cracking (`references/authorised-offline-audit.md`).

## Method

1. **Source beats shape.** Where the hash came from decides most of it: `/etc/shadow` is crypt format, an NTDS or SAM
   dump is NT hashes, a web application database is whatever the application's hashing call says (read it in the
   source or its configuration: `skill_ref('web-crypto', 'primitives')`), a Kerberos roast is a ticket blob, a Wi-Fi
   capture is mode 22000. A bare hex string with no source is the ambiguous case.
2. **Shape.** Prefix, field separators, length and alphabet (below). A `$id$` prefix names a crypt family; bare hex
   length narrows to a few algorithms; Base64 padding and `{SSHA}`-style tags name LDAP formats.
3. **Tool.** `hashcat --identify <hashfile>` lists candidate modes for the hash; `name-that-hash` (`nth`) and
   `haiti` do the same and rank guesses; `/opt/tools/john/run/john` autodetects most formats (`--list=formats` names them). Use
   two and compare; a tool's top guess is a guess.
4. **Confirm against the reference line.** `hashcat --example-hashes -m <mode>` (or `--hash-info -m <mode>`) prints
   the mode's expected layout and example; your line must match it field for field. A "Token length exception" or
   "Separator unmatched" from hashcat on a one-line run means the mode or the line is wrong, before any cracking.
5. **Prove the algorithm on a known value when you can.** On a system you own, hash a known test password with the
   candidate algorithm and compare shapes and lengths (for a bare digest: `printf %s 'known' | md5sum`). Skip this
   for a target's hash; the example-line match is the confirmation.
6. **Record** the mode, the tool and version used (`hashcat --version`), and the source, in the evidence header.

Completion: one mode or format, its source named, and the line accepted by the tool's own format check.

## Version check first: hashcat numbers moved in v8

`hashcat --version` before quoting a number. In hashcat v8, modes defined only by a stored hash recipe moved to the
40000–44000 range; the old numbers still work with `-m`, but `--identify`, `--help` and `--example-hashes` print
only the new ones, and an auto-detected hash runs under its new number. The renumbered modes that matter here:

| Format | Old mode | v8 mode |
|---|---|---|
| macOS v10.8+ (PBKDF2-SHA512) | 7100 | 40018 |
| Drupal7 | 7900 | 40020 |
| Cisco-IOS $8$ (PBKDF2-SHA256) | 9200 | 40021 |
| Django (PBKDF2-SHA256) | 10000 | 40022 |
| PBKDF2-HMAC-SHA256 (generic) | 10900 | 40024 |
| PBKDF2-HMAC-SHA1 (generic) | 12000 | 40032 |
| PBKDF2-HMAC-SHA512 (generic) | 12100 | 40034 |
| Atlassian (PBKDF2-HMAC-SHA1) | 12001 | 40033 |
| Oracle T: Type (Oracle 12+) | 12300 | 40036 |
| AIX {ssha256} / {ssha512} / {ssha1} | 6400 / 6500 / 6700 | 40015 / 40016 / 40017 |

On an older build use the old number. Both work on v8.

v8.0 and v8.1 also fixed runs that missed passwords in SAP CODVN, Kerberos 5, WPA, Bitwarden, Argon2 and NTLM
modes ([release notes](https://github.com/hashcat/hashcat/releases)): a "not recovered" from an older build is
weak evidence there, and repeating it needs a crack gate that says so. v8 adds modes for formats older builds lacked (wallets,
containers, KWallet, fscrypt, SQL Server 2025 among them): run `--identify` on this build before saying a format
has none.

## Mode table (hashcat v8)

| Hash | Shape | Mode |
|---|---|---|
| MD5, MD4, NTLM bare digests | 32 hex | MD5 `0`; MD4 `900`; NTLM `1000` (source decides: SAM/NTDS/pwdump is NTLM, a web DB is MD5 unless the code says otherwise) |
| SHA-1 / SHA2-256 / SHA2-512 | 40 / 64 / 128 hex | `100` / `1400` / `1700` |
| LM | 16 hex halves | `3000` |
| MySQL 4.1/5 | `*` + 40 hex | `300` |
| PostgreSQL md5 | `md5` + 32 hex, salted by the user name | `12` |
| MSSQL 2012–2022 | `0x0200…` | `1731` |
| Oracle 11g+ (S: type) | `S:` + hash and salt | `112` |
| phpass (WordPress, phpBB3) | `$P$` or `$H$` | `400` |
| descrypt | 13 chars | `1500` |
| md5crypt, Cisco IOS type 5 | `$1$` | `500` |
| Apache apr1 | `$apr1$` | `1600` |
| bcrypt | `$2a$`, `$2b$`, `$2y$` | `3200` |
| sha256crypt / sha512crypt | `$5$` / `$6$` | `7400` / `1800` |
| yescrypt | `$y$` | `36100` (present in v8; older builds: use John) |
| scrypt (generic) | `SCRYPT:N:r:p:salt:hash` | `8900` |
| Argon2 | `$argon2id$…` | `34000` |
| NetNTLMv1 / v1+ESS | `user::domain:lm:nt:challenge` | `5500` |
| NetNTLMv2 | `user::domain:challenge:proof:blob` | `5600` |
| Domain cached credentials v1 / v2 | `hash:user` / `$DCC2$10240#user#hash` | `1100` / `2100` |
| Kerberos TGS-REP (roast), etype 23 / 17 / 18 | `$krb5tgs$23$…`, `$krb5tgs$17$…`, `$krb5tgs$18$…` | `13100` / `19600` / `19700` |
| Kerberos AS-REP (roast), etype 23 / 17 / 18 | `$krb5asrep$23$…` | `18200` / `32100` / `32200` |
| Kerberos AS-REQ pre-auth, etype 23 / 17 / 18 | `$krb5pa$…` | `7500` / `19800` / `19900` |
| DPAPI masterkey v1 / v2 | `$DPAPImk$…` | `15300` / `15900` |
| WPA/WPA2 PMKID and EAPOL | `WPA*01*` / `WPA*02*` | `22000` (`22001` with a known PMK); `2500` and `16800` are the older capture formats that 22000 replaced |
| IKE PSK (aggressive mode) MD5 / SHA1 / SHA256 | | `5300` / `5400` / `38100` |
| SNMPv3 | | `25000` family (`25100` MD5, `25200` SHA1) |
| IPMI 2.0 RAKP | HMAC-SHA1 | `7300` |
| JWT (HS256/384/512) | `eyJ…` three parts | `16500` |
| Django SHA-1 / PBKDF2-SHA256 | `sha1$…` / `pbkdf2_sha256$…` | `124` / `40022` |
| KeePass KDBX 2/3, 4 (Argon2), 4 (AES-KDF) | `$keepass$*…` | `13400` / `34300` / `34301` |
| MS Office 2007 / 2010 / 2013+ | `$office$*2007*…` | `9400` / `9500` / `9600` |
| MS Office ≤ 2003 | `$oldoffice$0|1` / `3|4` | `9700` / `9800` |
| PDF 1.4–1.6 / 1.7 L3 / 1.7 L8 | `$pdf$…` | `10500` / `10600` / `10700` |
| ZIP (WinZip AES) / PKZIP | `$zip2$…` / `$pkzip…` | `13600` / `17200` family |
| RAR3 / RAR5 / 7-Zip | `$RAR3$` / `$rar5$` / `$7z$` | `12500` or `23700`/`23800` / `13000` / `11600` |
| SSH private key | `$sshng$…` converted by `ssh2john` | `22911` … `22951` by the key's `$n$` format; OpenSSH keys with bcrypt-pbkdf: `36800`. Read `--example-hashes` for the match |
| LUKS v1 / v2 | | `14600` legacy, `29511` … `29544` by cipher and hash; v2 argon2 `34100` |
| BitLocker / VeraCrypt | | `22100` / `29411` … `29493` by hash, key size and boot flag |
| PKCS#12 certificate file (`.pfx` / `.p12`) passphrase | `$pfx$…` from `pfx2john` | no hashcat mode — John `--format=pfx` |

A hash whose layout matches no row: read the application's hashing code or documentation, then
`hashcat --hash-info -m <mode>` for the closest candidate. A construction made of known primitives
(`md5(md5($pass).$salt)`) is a recipe-defined mode in v8 (mode 4000 with `--hash-recipe`); older builds have the
named modes for the common ones (`hashcat --help | grep -i 'md5(' `).

## John format names (the same hashes)

`/opt/tools/john/run/john --list=formats`, then `--format=<name>`: `nt`, `netntlmv2`, `netntlm`, `krb5tgs`, `krb5asrep`, `dcc2`,
`md5crypt`, `sha256crypt`, `sha512crypt`, `bcrypt`, `raw-md5`, `raw-sha1`, `wpapsk`, `ssh`, `KeePass`, `zip`,
`rar5`, `7z`, `office`, `pdf`, `bitlocker`, `pfx`. The `*2john` converters (`ssh2john`, `zip2john`, `rar2john`, `7z2john`,
`keepass2john`, `office2john`, `pdf2john`, `bitlocker2john`, `pfx2john`) read the protected file offline and print a
`name:$hash` line. John lists a format it does not support as unknown: say so instead of guessing. `pfx` is the
passphrase of a PKCS#12 certificate file (`.pfx`/`.p12`): hashcat has no general PKCS#12 mode, so John is the tool.
Reading and using the certificate once open: `skill_ref('adcs-methodology', 'adcs-relay-forgery')`.

## Input-line pitfalls

- **Dump formats**: a pwdump or secretsdump line is `user:rid:LM:NT:::`; hashcat needs the NT field alone, or
  `--username` with `-m 1000` on the whole line when the tool's format is `user:hash`. Verify with `--show` on a
  one-line file before the real run.
- **John output** carries a `name:` prefix; hashcat wants the hash only (or `--username`).
- **Crypt salts and rounds** stay in the line (`$6$rounds=5000$salt$hash`); trimming them breaks the mode.
- **Windows line endings and trailing spaces** make "separator unmatched": `tr -d '\r'`.
- **One hash per line and one mode per file.** A file that mixes formats is split by shape first.
- **Truncated hashes** (a roast blob cut by a terminal) fail the checksum or length: re-extract.

## Next steps

- Mode settled → `references/attack-budgets.md` for the speed measurement and attack plan.
- Source or extraction doubt → the owning skill in `SKILL.md` Next steps.
