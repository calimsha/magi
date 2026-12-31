# Document and media processing pipelines

Use when an upload, import, thumbnail, "convert to PDF", video-preview or HTML-to-PDF feature hands your bytes or URL to a server-side converter. Upload-validation bypasses (extension, MIME, polyglot placement) stay in `skill_ref('web-business-logic', 'file-upload')`; this file covers what the converter does with the content once accepted.

Gates (core rules): conversion pipelines are state-changing only when they write files, so keep to read-only proofs. Proof ladder, strongest allowed first: (1) engine + version fingerprint, (2) OOB canary (interactsh/Collaborator DNS or HTTP, never a callback to infra you do not control), (3) read of a harmless known file (`/etc/hostname`, `/etc/os-release`). No webshells, no data dumps, no reverse shells. RCE classes: version fingerprint + OOB DNS only, and only when the operator gate permits; otherwise report as "version in affected range, not exercised".

## 1. Fingerprint the converter first

Do not fire engine payloads blind. Establish which engine runs, then take only that section. Completion: one named engine + version (or "unknown, evidence: …") per pipeline.

| Signal | How | Reads as |
|---|---|---|
| Output metadata | `exiftool out.png out.pdf`; `strings out.* \| head`; `pdfinfo out.pdf` | PDF `Producer`/`Creator`: `wkhtmltopdf`, `Skia/PDF` (headless Chrome/Puppeteer), `WeasyPrint`, `LibreOffice`, `pdfTeX`/`LaTeX`, `GPL Ghostscript`. PNG/JPEG comment or `Software` tag, `date:create` chunks: ImageMagick/GraphicsMagick. MP4 `encoder` tag `Lavf…`: ffmpeg |
| Error strings | Send a truncated/garbage file with each allowed extension | `convert-im6.q16: …`, `magick: …` (ImageMagick); `GPL Ghostscript … Error:`; `Unable to … soffice`; `ffmpeg … Invalid data found when processing input`; `! LaTeX Error`; `ProtocolUnknownError` (wkhtmltopdf/Qt) |
| Format sniffing | Same bytes named `.png`, `.svg`, `.mvg`, `.ps`, `.eps`, `.pdf`, `.djvu`; ImageMagick sniffs content over extension, so a mislabelled file reveals which coder parsed it | Different error per name = content-sniffing converter |
| Timing | Image with huge declared dimensions, or a page with a slow remote subresource | Latency scaling with the remote delay = renderer fetching subresources (PDF generator) |
| OOB | SVG/HTML/playlist referencing your canary URL: `<image href="http://CANARY/a.png"/>`, `<img src=//CANARY/a>` | Interaction + User-Agent identifies the fetcher (`Qt`/`wkhtmltopdf`, `HeadlessChrome`, `WeasyPrint`, `Lavf/…` for ffmpeg, `ImageMagick`/curl via delegate) |

`LibreOffice` named, `.ods` accepted: `references/document-media-exiftool-office-pdf.md` § A spreadsheet that loads its data source on conversion.

Negative control for every probe: the same file with the canary host replaced by an unresolvable name, to confirm interactions come from your payload and not an AV scanner or CDN prefetcher (a scanner fetching the upload, from a separate IP/UA, is a different component).

## 2. ImageMagick / GraphicsMagick

Fingerprint: `convert`/`magick` error strings, `identify` metadata, `exiftool` on output (`png:` text chunks, `date:create`). Check config you can observe: `policy.xml` (often `/etc/ImageMagick-6/policy.xml`, `-7/policy.xml`) is the control; Debian/Ubuntu ship policies that disable `MSL`, `MVG`, `HTTPS`, `URL`, `EPHEMERAL`, `@*` and, in recent versions, `PS`/`EPS`/`PDF`/`XPS` coders. Test, don't assume: gray-box `convert -list policy`; black-box, a coder that errors with `attempt to perform an operation not allowed by the security policy` is blocked and is itself the evidence.

Ordered steps:

1. **ImageTragick class (CVE-2016-3714, CISA KEV; fixed ImageMagick 6.9.3-10 / 7.0.1-1)** — shell metacharacters in delegate-invoked coders (MVG, MSL, EPHEMERAL, HTTPS/URL, TEXT, SHOW, WIN, PLT). Almost always patched or policy-blocked; test only when the version fingerprint is ≤ the fixed versions or the policy is absent. Inert proof, OOB DNS only, via the `url(https://…)` delegate form with the canary host in place of any command argument; no `;`/`|` command payloads that write or fetch content.
2. **CVE-2022-44268 (PNG text-chunk file read; ImageMagick ≥ 7.1.0-49 affected, check release notes for the fixed build)** — a PNG with a `tEXt`/`zTXt` chunk keyword `profile` whose value is a file path makes the converter embed that file's bytes as a raw profile in the *output* PNG. Needs the converter to process the PNG (resize, convert) and the output to be retrievable by you. Proof: path `/etc/hostname`; fetch the converted output; `identify -verbose out.png` shows `Raw profile type:` followed by hex of the file; decode the hex. Negative control: an identical PNG with no `profile` chunk, and a path to a nonexistent file (should produce no profile). If the output is re-encoded or stripped (e.g. ImageMagick `-strip`, or a different library), the class does not apply.
3. **Coder smuggling** — for files you can name freely, the content decides the coder (`push graphic-context`/MVG, `<image>` MSL, SVG). Test SVG separately: an SVG with an external `<image href>` to the canary shows whether the SVG renderer (internal MSVG or librsvg delegate) fetches remotes; `href="file:///etc/hostname"` local-file embedding works in some renderers and is the harmless read proof. Prefix coders such as `url:`, `ephemeral:`, `msl:`, `label:@file` apply only when you control a filename/path argument, not file content.
4. **Pipe/blob RCE** — CVE-2023-34152 (OpenBlob with `--enable-pipes`) applies only to builds compiled with pipes and to attacker-controlled filenames; report as version/build-config finding unless OOB DNS is permitted.

Evidence: output file + decoded content (known file only), policy listing or error string. Cleanup: delete any uploaded artefacts you can; no persistent state is created by these probes. Completion: each coder family marked blocked/allowed/vulnerable with the evidence line.

## 3. Ghostscript (and PostScript/EPS in "image" uploads)

Fingerprint: a `.eps`/`.ps`/`.pdf` accepted and rasterised; `GPL Ghostscript` Producer; ImageMagick delegating to `gs` for EPS/PS/PDF (if its policy blocks these coders, Ghostscript is not reachable through it). Ghostscript runs with `-dSAFER` (default since 9.50) that blocks file/pipe writes and `%pipe%` use; bypass classes are version-specific:

- CVE-2018-16509 — restoration-of-privilege flaw with `/invalidaccess`, `pipe` execution; fixed in 9.24.
- CVE-2023-36664 — `%pipe%`/`|` permission validation; fixed 10.01.2. Triggered by a *filename* beginning with `%pipe%`/`|` in a document (e.g. via LibreOffice/Inkscape embedded EPS).
- CVE-2024-29510 — format string in uniprint device, SAFER bypass; before 10.03.1. Tool-level exploit chains exist; treat as version finding unless gated.
- Other SAFER bypasses recur; check the Ghostscript release notes for the observed version.

Safe proof, SAFER-neutral: a PostScript that draws text and reads nothing proves the interpreter runs (`%!PS` + `/Helvetica findfont 20 scalefont setfont 10 10 moveto (GSPROBE) show showpage`; output contains the text). File-read proof where SAFER permits reads (reading is allowed under SAFER only for permitted paths): `(/etc/hostname) (r) file 100 string readline pop ... show`. Version proof: `systemdict /revision get` printed as text; pair with the NVD range, and for CVE-2023-36664/16509 an OOB DNS only if gated (`%pipe%nslookup <canary>` form; no output-bearing commands). Negative control: the same PostScript with SAFER-blocked operation (`(x) (w) file`) should yield `invalidfileaccess`; a successful write means SAFER is off, which is itself the critical finding, stop and report. Completion: interpreter reachable yes/no, version, SAFER status.

Companion reference: `skill_ref('web-injection-other', 'document-media-exiftool-office-pdf')`.
