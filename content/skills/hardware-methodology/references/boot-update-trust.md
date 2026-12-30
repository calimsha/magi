# Boot-Chain and Update-Path Trust

Operator-provisioned tools used here: check `command -v binwalk`, `command -v unblob`, `command -v dumpimage`, `command -v fdtdump` (both `tool_request` id `firmware-tools`), `command -v openssl`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE: see `hardware-methodology` and `references/authorization-safety.md`. Static analysis of a boot log, a flash image and a
vendor update package is offline artifact work (ungated). Anything that writes to a unit (booting a modified image from flash,
installing a modified update) is a `destructive` gate item on a sacrificial or backed-up unit the authorization lists, with the
verified backup hash in the request.

## The question

Can an attacker with physical or network access make the device run code its vendor did not sign — at boot, through its update
channel, or through a debug interface? Each answer is one of: **enforced** (a negative test shows refusal), **absent** (a test
or configuration shows no check), **not observed** (the evidence available cannot decide). "Not observed" is never reported as "secure"
or "vulnerable".

## Prerequisites

- Boot log (`skill_ref('hardware-methodology', 'debug-interfaces')`), flash/eMMC images (`skill_ref('hardware-methodology', 'flash-storage')`),
  and the vendor's public update packages (downloaded by the operator, hashed on arrival).
- For active tests: an authorized sacrificial unit with a verified backup, an isolated lab network, and an update-server fixture on
  a port the harness allocated (`listener_request`, purpose `http`).

## Step 1 — Inventory the boot chain from evidence

| Stage | Where the evidence is | What to extract |
|---|---|---|
| ROM / first-stage | SoC datasheet/reference manual (operator-supplied) | whether the SoC has secure-boot fuses and whether they are blown (`not observed` unless a unit-level read shows it) |
| Bootloader (U-Boot, vendor loader) | boot log banner; image header strings | version, signature-verification options, environment location, autoboot delay |
| Kernel + device tree | FIT/uImage in the flash dump | signed or unsigned; legacy image format accepted? |
| Root filesystem | kernel command line (`root=`), partition layout | read-only squashfs plus `dm-verity`, or writable ubifs/jffs2/ext4 with no verification |
| Application/updater | rootfs contents | where the update signature is checked, which key |

```bash
binwalk /workspace/recon/<unit>.bin                         # offsets of FIT/uImage/squashfs/DTB
dumpimage -l <fit.itb>                                      # list FIT contents (u-boot-tools); look for `signature` nodes
fdtdump <u-boot-control.dtb> | grep -A8 -i signature        # public-key nodes and the `required` property
```

**U-Boot FIT verification**:
`CONFIG_FIT_SIGNATURE` enables signing/verification; verification only covers *required* keys; `CONFIG_FIT_REQUIRE_CONFIG_SIGS`
is not set by default and should be enabled to avoid fail-open behavior;
`CONFIG_LEGACY_IMAGE_FORMAT` must not be defined when relying on signed FITs, otherwise an unsigned legacy image bypasses
the check; and the `required-mode` property in the `/signature` node picks any-of vs all-of required keys. Leads in an image dump: a
control DTB with no public key node or no `required` property, a kernel in legacy `uImage` format, `bootcmd` that boots a path
that is not `bootm` of a FIT. Whether the *built* bootloader enforces it is decided by the negative test below
(options are compile-time, visible in the shipped binary only through strings and behavior).

**Rootfs integrity**: `dm-verity` appears as `root=/dev/dm-0` / `dm-mod.create=` / `veritysetup` in the command line or init scripts
(`strings`, `grep` in the extracted tree). A writable root with no verification means a physical attacker with storage write access
owns persistence; combine with `flash-storage` write-protection findings.

## Step 2 — Update package analysis (offline)

```bash
sha256sum /workspace/recon/update-<ver>.bin | tee -a /workspace/evidence/update-hashes.txt
file /workspace/recon/update-<ver>.bin; binwalk -E /workspace/recon/update-<ver>.bin      # container? encrypted (flat high entropy)?
unblob /workspace/recon/update-<ver>.bin                                                    # extract nested containers
```

Questions, with the typical evidence:

| Question | How to decide | Weak when |
|---|---|---|
| Is the package signed? | a detached signature or a signed manifest in the container; frameworks name their files: SWUpdate images are cpio archives with `sw-description` and `sw-description.sig` (RSA, RSA-PSS, CMS or GPG); RAUC bundle signing is mandatory | no signature file; only a CRC/MD5/SHA of the payload (integrity, not authenticity) |
| What is the verification key and where does it live? | the updater binary's strings/embedded PEM; the firmware's trusted-key store; `openssl x509`/`openssl rsa -pubin -noout -text` on extracted keys | a *symmetric* key or HMAC secret in the firmware (anyone who reads one unit's firmware can sign); a private key present in the image; the same key across the whole product line |
| Who verifies? | static reading of the updater (`skill_load('binary-methodology')`) | verification happens in a web UI/JS or a script the attacker can bypass, not in the component that flashes |
| Is the payload encrypted? | entropy plot; framework decrypt options | a static key in the firmware decrypts everything (confidentiality absent, not an authenticity statement) |
| Is rollback prevented? | version/monotonic counter checked by the bootloader or updater (static reading) | any older signed package installs; known-vulnerable versions remain installable |
| Is the transport authenticated? | the updater's URL scheme and TLS settings; on an authorized unit, observe the update request through a proxy (`skill_ref('web-crypto', 'transport')` for TLS weaknesses) | plain HTTP, disabled certificate validation, a client that trusts any CA the user installs, pinning absent where the model expects it |

An unsigned or HMAC-only package whose key ships in the firmware is a high-confidence static finding; state what it enables
(arbitrary firmware on a device that accepts the package) and mark "not exercised" until the active test below runs.

## Step 3 — Active tests (authorized sacrificial unit, `destructive` gate)

Each test states its expected *refusal* and keeps a positive control.

1. **Boot-chain enforcement.** Make a one-byte change to a copy of the kernel/FIT payload, write it to the unit's boot storage
   through the tooling in `flash-storage` (a gated write), and boot. *Expected if enforced:* the bootloader rejects it (log line such as a
   signature/hash verification failure). *Positive control:* the unmodified image from the verified backup boots. If the modified
   image boots, record the evidence and **restore from the backup immediately**, hash-verifying the restore.
2. **Update enforcement.** Serve a modified package from the update-server fixture on the isolated lab network and trigger the
   unit's normal update path. *Expected:* rejection. *Positive control:* the vendor's original package installs. Keep the fixture
   on the allocated port and take it down afterwards (`record_cleanup`).
3. **Downgrade.** Offer an older *genuine* package. *Expected:* refusal where the product claims anti-rollback.
4. **Debug lock-down**, from `debug-interfaces` outcomes: UART console credentials/authentication, bootloader password,
   JTAG/SWD protection level. Record each as enforced/absent/not observed with its file.

A refused test is a *pass* and a complete result. Do not look for a way around an enforced check on the unit: that is out of the
authorization's scope unless it names it. It shows the check against a changed image, not against a fault
(`references/fault-injection.md`) or the two gaps below.

## The environment outside the signature

**Assumption:** a signed bootloader chain means unsigned code cannot boot. The authenticated loader takes any
environment whose CRC is right, and one variable selects the unverified boot path, or `bootcmd`/`bootargs` themselves
are taken from there.

**Signal:** U-Boot that looks for a saved environment in a partition or flash region of its own (`ubootenv`,
`0:APPSBLENV`, `env`), outside every signed image. The partition need not exist on the shipped unit: whoever writes the
storage can add it.

**Test:** offline, search the loader binary for the partition names it looks up and the variable names read
near the signed and unsigned boot commands; compare with the partition table; list what `bootcmd` and its scripts `run`
or `test`. That is reported exposed, "not exercised". The active test writes an environment with that one variable and
an unsigned kernel: `destructive`, on a sacrificial unit, with a verified full backup and a way to write it back that
does not need the bootloader (clip, eMMC reader), because a wrong environment can stop the boot.

**Proof:** the unsigned kernel reaches its console; the restored storage hashes as the backup and boots verified.

**Not it:** a loader that uses only its compiled-in environment, or one that reads it from inside the signed image.

**Siblings:** the A/B slot metadata and boot-reason block in `misc`, the `mtdparts` variable; check too that a recovery
image is verified like the main one.

## ESP32 Secure Boot V1: used before verified

**Assumption:** the boot ROM verifies an image before it acts on anything in it. The ROM copies each segment to the load
address the unverified header names before the digest check finishes, so a crafted image overwrites the ROM's exception
state and runs first.

**Signal:** an original ESP32 (WROOM/WROVER class) on Secure Boot V1 with flash encryption off. No key is needed, only
writable SPI flash.

**Test:** the eFuse state, `espefuse --port <tty> summary` (`espefuse.py` before esptool 5;
operator-provisioned). It reads only, but resets the chip into download mode: `state-change`. Run nothing else of that
tool: most of its commands burn a fuse, for good. `ABS_DONE_0` set is V1; read the flash encryption state in the same
output. V1 without flash encryption is reported exposed, "not exercised". Running the bypass writes a crafted image:
`destructive`, on a sacrificial unit whose flash backup is verified.

**Proof:** injected code prints on UART with no `secure boot check fail`; the original image boots again after restore.

**Not it:** Secure Boot V2, which verifies before copying (ESP32 revision 3.0 and later when V2 is the one enabled; S2,
S3 and the C series); flash encryption on.

**Siblings:** any loader that uses a length, load address or partition table it has not yet authenticated.

## Negative controls and false positives

- A device with a signed boot chain whose *updater* accepts unsigned packages has a real gap even though the bootloader is strict
  (and the reverse): report per stage.
- A package that is encrypted with a key that is not in the firmware and verifiably signed is the passing case.
- "Secure boot" marketing without a refused-modified-image result is `not observed`.
- Development units (open debug, unsigned images) differ from production: record the unit's revision and fuse state if known.

## Evidence and completion

Evidence: boot log excerpts, FIT/DTB listings, update-package hashes and structure, key material references (paths in evidence, never
pasted), test transcripts with their positive controls, backup and restore hashes. Complete when each of the boot stages,
the update signature, the update key, the update transport, rollback and each debug lock-down has one of
enforced/absent/not observed with its evidence file.
