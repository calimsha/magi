# Firmware Image Analysis — Unpacking, Credential Hunting, Emulation

Operator-provisioned tools used here: check `command -v unblob`.
If a required tool is missing, hand back its exact prerequisite; workers do not install it
(`rules/core.md` §5). Other available branches may continue without claiming the missing coverage.

Scope/ROE: see `binary-methodology`. Firmware work is offline artifact work — the image is in `/workspace`, so nothing here touches the target until a recovered service is emulated and interacted with. Recovered credentials/keys are evidence files (`rules/core.md` §8), never control-plane values.

## Triage order

1. **Identify the container format first** — `file` on the image: a raw vendor blob, a known container (`uImage` for U-Boot kernels, `cpio` initramfs, `ubi`/`squashfs`, `.trx`/`.chk` vendor headers), or a ZIP/ TAR the vendor shipped. The container decides the extraction tool.
2. **Extract in layers** (below) — most images are header → kernel + root filesystem; the root filesystem is where the findings live.
3. **Hunt credentials/keys/config in the extracted tree** (below) — the highest-yield pass.
4. **Static/dynamic analysis of interesting binaries** — `static-analysis.md`/`dynamic-analysis.md` apply unchanged to extracted binaries.
5. **Emulate when runtime behavior is needed** (below) — a service binary from the image can often be run in the pod.

## Extraction

```bash
# binwalk — signature scan: prints every embedded blob with offsets (squashfs, cpio,
# kernel, certificates, compressed streams)
binwalk <image.bin>

# extract everything binwalk found (creates _<image>.extracted/)
binwalk -e <image.bin>
# if a compressed stream extracts badly, retry the specific carve by hand:
dd if=<image.bin> of=part.bin bs=1 skip=<offset>  # then file part.bin

# unblob — alternative extractor; handles more container types and is often more
# reliable on nested/oddly-aligned streams (if installed — check `command -v unblob`)
unblob <image.bin>
```

Per-filesystem notes once extracted:

- **squashfs** (the most common embedded rootfs): `unsquashfs <file.squashfs>` unpacks the tree; on an exotic/older squashfs version that `unsquashfs` rejects, the vendor's SDK or `sasquatch` (a patched unsquashfs built for firmware work; check availability) handles nonstandard superblock variants.
- **UBI/UBIFS** (NAND flash images): extract with `ubireader_extract_files <image.ubi>` (from the `ubi_reader` package; check `command -v ubireader_extract_files`) — the raw image must be UBI, not the extracted char stream.
- **JFFS2** (NOR flash): `jffs2dump`/`jefferson`-class tools; a raw dump needs the correct erase-block size passed or the extraction silently produces garbage.
- **cramfs**, **cpio** (initramfs — often LZMA/gzip-compressed inside `uImage`): standard tools after decompression; `binwalk -e` chains these automatically in the common case.
- Vendor headers (`.trx`, `.chk`, `.rifs`, others) name themselves in `binwalk` output; strip the header with `dd` when a tool refuses the whole file.

## Credential & key hunting in the extracted tree

Do this before reversing any binary:

```bash
# hardcoded passwords/keys in config and scripts
grep -rniE "password|passwd|secret|token|api[_-]?key|private[_-]?key" <extracted-root>/etc <extracted-root>/www 2>/dev/null | head -50
# shadow file — the classic: root's hash, often crackable (mode table: web-crypto
# `skill_ref('web-crypto', 'primitives')` for hash identification; `skill_ref('linux-host-methodology', 'linux-cred-stores')` § /etc/shadow for shadow cracking)
cat <extracted-root>/etc/shadow
# certificates/keys shipped on the filesystem (a root CA or web private key in the image
# is a finding on its own)
find <extracted-root> -name "*.pem" -o -name "*.key" -o -name "*.crt" -o -name "id_rsa*" 2>/dev/null
# default web/admin creds in app config
grep -rniE "admin" <extracted-root>/etc/ <extracted-root>/www/ 2>/dev/null | grep -iE "pass|user|cred" | head
```

Record each find: an extracted credential is a finding *only when it's usable* (a shadow hash that cracks, a private key whose cert the device presents, an admin password that matches a live service login — test against an emulated instance or note "untested against live target"). Otherwise it's a lead.

**Config-intelligence pass** (feeds `internal-methodology` when the device goes live): listening services (`inetd.conf`, BusyBox init scripts), telnet/sshd/udhcpd banners, MQTT/UPnP configs, debug serial console enablement — these map the device's live attack surface before a packet touches it.

## Emulation (when runtime behavior is needed)

Run extracted binaries in the pod rather than reasoning about them statically — most firmware services are userland daemons for a Linux arch the pod can run directly or with a userspace interpreter:

- **Same-arch binaries** (ARM/MIPS on the matching host, or via `qemu-user`): `qemu-<arch> -L <extracted-root> <extracted-root>/usr/sbin/<daemon>` runs the binary against its own library tree (`-L` supplies the root for the loader). Check `command -v qemu-arm` / `qemu-mips` etc. for present architectures, else `tool_request` id `foreign-arch`.
- **Full-system emulation** (when the daemon needs the whole device: kernel modules, specific hardware, an NVRAM): firmadyne-class full-system emulation builds a bootable VM from the image; heavyweight, and depends on the image's hardware profile matching a supported platform — treat as a last resort, note the attempt honestly if the profile doesn't match.
- **Sandbox discipline**: run the emulated daemon bound to localhost in the pod and interact through the session/exec tools; a recovered credential can be proven live against the emulated vendor service without touching the target.
- Interact with an emulated web interface the same way as a live target (`web-*` skills apply to the emulated copy).

## Hardware access notes (out-of-band context, not a pod capability)

When the engagement includes the physical device (not just the image): the serial console (UART) and the boot-loader (U-Boot) shell are the standard pre-software entry points — a device that exposes UART at 115200 (the common default baud, but vendor documentation or probing decides) with an unauthenticated boot shell gives filesystem access without any software bug. JTAG debug ports serve the same role at the CPU level. These are operator-in-the-room activities (hardware wiring, safe voltages), not pod work — surface them in the hand-back as next-stage recommendations when the image analysis suggests a debug interface (init scripts referencing `console=ttyS0`, an enabled `getty` on serial), and record the *evidence* that the debug interface exists in the image config, which is the part this workflow proves.

## Stop/gate criteria

- Extracted and credential-hunted, nothing sensitive found → record the negative (a clean firmware image is a real result) and stop; don't reverse every binary "to be thorough".
- Recovered credential + emulated-instance confirmation → that is the finding; a live-target login test is a separate decision (a `cred-use` gate item per `rules/core.md` §2 — credentials recovered from evidence files are never used against the target without approval).
- Kernel modules in the image with local-privilege relevance (a device driver the kernel loads without signature verification) → note as a lead; that analysis is `code-audit-methodology`'s source-review territory once extracted.
