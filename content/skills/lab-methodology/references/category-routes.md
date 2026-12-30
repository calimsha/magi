# CTF Category Routes — Rev, Forensics, Pwn, Misc, with Toy Proofs

Run a route's **known-positive** before trusting a result. Crypto is `references/crypto-triage.md`, stego `references/stego-triage.md`.

## 1. Reverse engineering

First moves: `file` and `strings` (is the check a string compare?), `ltrace`/`strace` (does libc compare the input for you?), then disassemble (`skill_ref('binary-methodology', 'static-analysis')`, dynamic work in `skill_ref('binary-methodology', 'dynamic-analysis')`). A challenge binary runs only in the pod's sandboxed mode those references describe, never on a client host.

Toy (needs a C compiler; the check is a per-byte XOR against a table, with no libc compare to intercept):

```c
// crackme.c
#include <stdio.h>
#include <string.h>
static const unsigned char enc[] = {0x31,0x34,0x38,0x3d,0x20,0x28,0x32,0x27,0x00,0x18,0x0e,0x10,0x1e};
int main(void) {
    char buf[64];
    if (!fgets(buf, sizeof buf, stdin)) return 1;
    buf[strcspn(buf, "\n")] = 0;
    if (strlen(buf) != sizeof enc) { puts("no"); return 1; }
    for (size_t i = 0; i < sizeof enc; i++)
        if ((buf[i] ^ (0x57 + i)) != enc[i]) { puts("no"); return 1; }
    puts("yes");
    return 0;
}
```

```bash
gcc -O0 -s -o crackme crackme.c
echo flag | ltrace -e strlen ./crackme            # shows the length compare only: the byte check is inline code, not a libc call
objdump -s -j .rodata crackme                     # the table: 3134383d 20283227 00180e10 1e
python3 -c "enc=[0x31,0x34,0x38,0x3d,0x20,0x28,0x32,0x27,0x00,0x18,0x0e,0x10,0x1e]; print(bytes(e^(0x57+i) for i,e in enumerate(enc)).decode())" | tee sol.txt
./crackme < sol.txt                               # known-positive: prints yes
echo wrong | ./crackme                            # negative control: prints no
```

The recovered line is `flag{toy_xor}`. On a challenge: find the table and the transform in the disassembly (the table's address is a `.rodata` reference in the compare loop), reproduce the transform in a script, and feed the result back to the **unmodified binary** as the proof. When the constraint set is not invertible by hand, a solver (`z3`, `angr`) over the extracted constraints replaces the script; the proof step is the same.

## 2. Forensics (files, disks, memory, captures)

Owner: `skill_load('forensics-methodology')`; the CTF shortcuts on top of it:

- Flag format from the challenge statement, then `grep -a -o 'flag{[^}]*}' file` and `strings -a -el file | grep -i flag` (UTF-16LE) before anything heavier.
- Disk image: `mmls`, `fls -r`, `fls -d` (deleted), `icat`; carve with `foremost`/`photorec` when the filesystem is broken. Known-positive: the planted deleted-file image in `skill_ref('forensics-methodology', 'disk-timeline')` § Known-positive.
- Memory image: `vol -f mem windows.info`, `windows.pslist`, `windows.cmdline`, `windows.filescan` then `windows.dumpfiles`; `linux.bash` for Linux images (`skill_ref('forensics-methodology', 'memory-triage')`).
- Event logs: `chainsaw search -i 'flag' logs/`, `chainsaw hunt` (`skill_ref('forensics-methodology', 'evtx-and-logs')`).
- Protected zip/pdf/archive: free clues first; wordlist work is the `crack` gate.

**Packet-capture toy** (stdlib only): one HTTP request/response with a planted body.

```python
import struct, socket
def csum(h):
    s = sum(struct.unpack("!10H", h)); s = (s & 0xFFFF) + (s >> 16); s = (s & 0xFFFF) + (s >> 16); return ~s & 0xFFFF
def frame(sp, dp, payload, seq, ack, flags, src="10.0.0.5", dst="10.0.0.9"):
    tcp = struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, socket.inet_aton(src), socket.inet_aton(dst))
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    return b"\x02\x00\x00\x00\x00\x09" + b"\x02\x00\x00\x00\x00\x05" + b"\x08\x00" + ip + tcp
req = b"GET /download?f=notes.txt HTTP/1.1\r\nHost: files.lab.test\r\nUser-Agent: toy\r\n\r\n"
body = b"flag{toy_pcap}\n"
resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n" % len(body) + body
pkts = [(1700000000.0, frame(50000, 80, req, 1000, 5000, 0x18)),
        (1700000000.05, frame(80, 50000, resp, 5000, 1000 + len(req), 0x18, "10.0.0.9", "10.0.0.5"))]
with open("toy.pcap", "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for ts, p in pkts:
        f.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(p), len(p)) + p)
```

```bash
tshark -r toy.pcap -Y http.request -T fields -e frame.time_utc -e http.host -e http.request.uri   # known-positive: files.lab.test /download?f=notes.txt
tshark -r toy.pcap --export-objects http,out && cat out/*                                           # writes the object, prints flag{toy_pcap}
tshark -r toy.pcap -q -z follow,tcp,ascii,0                                                         # whole stream as text
```

IP checksums are valid; TCP checksums are left zero (tshark does not verify them by default). Run the same filters on the challenge capture; an empty result after the toy passed is a property of the capture (wrong capture point, encrypted, different protocol), not of the pipeline.

## 3. Pwn

`skill_load('binary-methodology')`: `checksec` for the mitigation budget, crash first, then the exploit loop (`skill_ref('binary-methodology', 'memory-corruption')`). The remote service named by the challenge is in scope as given; a local copy of the binary is where the exploit is developed. Known-positive: your exploit works against the local binary under the same libc (`ldd`/`patchelf`-matched) before the first packet goes to the remote.

## 4. Web challenges

`skill_load('web-methodology')` and the `web-*` family; on a lab the usual order (recon, auth, injection, file handling, business logic) applies unchanged. The distinction from client work is gates and consequences, not technique (`SKILL.md` Client vs lab).

## 5. Misc, OSINT, mobile, hardware, cloud

| Challenge | Route |
|---|---|
| Encoding chains (base-N, hex, URL, ROT, XOR), esoteric languages, QR/barcodes (`zbarimg`) | Peel one layer at a time and keep each intermediate in `evidence/`; CyberChef or a short script; identify the alphabet before guessing |
| Jails (Python/bash/JS sandboxes) | Enumerate allowed builtins/characters first; read the filter before payloads |
| OSINT | `skill_load('osint-methodology')`: passive only; stay on the challenge's seed material and never contact individuals, even in a CTF |
| Mobile app | `skill_load('mobile-methodology')` |
| Firmware / hardware image | `skill_ref('binary-methodology', 'firmware')` |
| Cloud lab | `skill_load('cloud-methodology')`, which routes to the AWS/Azure/GCP provider skills |

## Completion

Per solved challenge: the category route used, the toy or control that proved the pipeline, the exact commands from artefact to flag (so the write-up reproduces), and the flag in an `evidence/` file.
