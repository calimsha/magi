# Stego and Hidden-Data Triage

For challenge files that "contain something else": images, audio, documents, archives, text. Order the checks from cheapest and most common to most exotic, and prove the extraction method on a planted toy before concluding a file is clean.

## 0. Gates

Passphrase guessing against a stego container (`steghide`, `stegseek`, `outguess`, an encrypted zip inside an image) is wordlist cracking: the `crack` gate, operator's alone in every mode (`rules/core.md` §2). Before asking, exhaust the free clues and name them in `tried`: challenge text, file name, EXIF/comment fields, strings, an empty or obvious passphrase, passwords appearing elsewhere in the same challenge. A stego challenge with no password material anywhere is usually a plain-carrier one: keep looking at the carrier.

## 1. Ladder for any file

```bash
file x ; exiftool -a -u -g1 x ; strings -a -n 8 x | head -50        # real type, every metadata block, readable text
binwalk x                                                            # embedded signatures with offsets; `binwalk -e x` extracts
xxd x | head ; xxd x | tail                                          # header sanity and what follows the end marker
```

| Carrier | Checks | Tools |
|---|---|---|
| Any | Extension vs real type; text before/after the container; embedded archives | `file`, `binwalk`, `xxd` |
| PNG | Chunks and CRCs, extra chunks, data after `IEND`; header height smaller than the data's (a CRC error on `IHDR` hints the height was edited) | `pngcheck -v`, `exiftool` |
| PNG / BMP LSB | Least-significant bits across channels and orders | `/usr/local/rvm/gems/ruby-3.2.2@zsteg/wrappers/ruby /usr/local/rvm/gems/ruby-3.2.2@zsteg/bin/zsteg -a file.png` (a `session` has it as `zsteg`); extract one candidate with `zsteg -E '<params>' file.png` using the parameters it printed |
| JPEG | Data after `FFD9`; comment segment; steghide payload | `exiftool`, `steghide info file.jpg` and `steghide extract -sf file.jpg -p ''` |
| Any image | Colour channels, bit planes, palette, image-in-image | `stegsolve` (GUI), or Pillow channel splits |
| WAV/MP3 | Spectrogram text, DTMF tones, LSB in samples, SSTV | `sox in.wav -n spectrogram -o spec.png`; Python `wave` for sample LSBs |
| Text | Zero-width characters (U+200B/200C/200D/FEFF), trailing whitespace (`stegsnow`), homoglyphs | `python3 -c` over code points, `stegsnow file.txt` |
| Archive / document | Zip within zip, comment, hidden entries; PDF objects and attachments; Office embedded objects | `7z l`, `unzip -l`, `grep -ao -e /JS -e /OpenAction -e /Launch -e /EmbeddedFile f.pdf`, `olevba` |
| Network | Payload in a field (ICMP, DNS TXT, HTTP header) | `tshark` (see `references/category-routes.md`) |

`pngcheck`, `sox`: `command -v`, else `tool_request` id `forensics-tools`.

Noise discipline: `zsteg -a` prints many junk candidates on any natural image. A real hit has structure: a file signature, readable words or a flag format. A random-looking string at an unusual bit-order is not a finding.

## 2. Known-positive toys

**Trailing data after the end marker** (the most common challenge shape). Plant it, find it with the shell, and recover it:

```python
from PIL import Image                                             # Pillow
import random
msg = b"flag{toy_lsb}"
bits = [(b >> (7 - i)) & 1 for b in msg for i in range(8)]       # MSB-first bits of the message
random.seed(3)
px = [(random.randrange(256), random.randrange(256), random.randrange(256)) for _ in range(256)]
px = [((r & ~1) | bits[i] if i < len(bits) else r, g, b) for i, (r, g, b) in enumerate(px)]
img = Image.new("RGB", (16, 16)); img.putdata(px); img.save("lsb.png")          # red-channel LSB toy
open("trail.png", "wb").write(open("lsb.png", "rb").read() + b"flag{toy_trail}")  # trailing-data toy
```

```bash
off=$(grep -obUaP 'IEND' trail.png | head -1 | cut -d: -f1)
tail -c +$((off + 9)) trail.png        # IEND is 4 bytes + 4-byte CRC after the offset -> prints flag{toy_trail}
strings -n 8 trail.png | tail -1       # same through strings
binwalk trail.png                      # signature scan: lists the PNG and any embedded signatures (plain text appended after IEND has none)
```

**LSB in the red channel**, extracted without any stego tool so the method is proven independent of zsteg:

```python
from PIL import Image
bs = [r & 1 for r, g, b in Image.open("lsb.png").convert("RGB").getdata()]       # row-major, red channel
print(bytes(int("".join(map(str, bs[i:i + 8])), 2) for i in range(0, 8 * 13, 8)))  # -> b'flag{toy_lsb}'
```

Then `zsteg -a lsb.png` must list a candidate whose decoded text is the planted flag; note which channel/bit-order/pixel-order it reports and reuse those parameters with `-E` on the challenge. If zsteg shows nothing on the toy, fix the tool path before trusting its silence on the challenge. (Challenge encoders vary in bit order and channel set; the tool tries them all.)

## 3. Negative control

Re-save a clean image of the same size through Pillow with no payload and run the identical ladder: it must produce no structured hit. If the clean file "yields" a flag-shaped string, the extraction rule is too permissive.

## 4. Stop and route

When the carrier is clean at every layer, the hidden data may be in the *challenge's other files* (a hint in a filename, a second attachment, the web page that served it). Re-read the challenge statement for the unusual word, then `references/category-routes.md` for the neighbouring categories.

## Completion

The carrier type is verified (not trusted from its extension); every ladder row for that type ran with output kept in `evidence/`; the extraction method was proven on a toy; any passphrase work went through the `crack` gate; the flag and the chain of offsets/parameters that produced it are in the write-up.
