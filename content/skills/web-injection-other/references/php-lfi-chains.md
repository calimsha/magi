# LFI Escalation in PHP — Filter Chains, File Sources and Conditions

Extends the LFI/RFI section of `file-command-injection.md`. Question: *the inclusion is confirmed — what escalates it, under which conditions, and how to prove it harmlessly.* Escalation to code execution is **gated**: in an engagement it needs approval naming the target and the marker; in a lab only the lab boundary. Proofs execute a **marker expression** (`<?= 7*191 ?>` → `1337`), never a shell, and leave no file or only an owned, removed fixture.

## Step 1 — Classify the sink before choosing a technique

| Observation | Sink class | Routes |
|---|---|---|
| Included file is *executed* as PHP (the `.php` of another page renders, `?file=index` runs) | `include`/`require` | filter chain, session/log/upload file inclusion, wrappers |
| File contents are returned as text; PHP source of `.php` shows raw | `readfile`/`file_get_contents`/`fopen`+echo | read-only: source disclosure, filter-oracle read, `phar://` deserialization trigger via filesystem functions → `skill_ref('web-injection-deserialization', 'php')` |
| Response differs only (200 vs 500/blank) | blind include/read | filter-chain error oracle (read), timing/size differential |
| A forced suffix/prefix is appended | extension/prefix constraint | `%00` truncation stopped working in PHP 5.3.4 and long-path truncation in 5.3, so on current PHP the suffix is binding: you reach only files whose names end with it. A filter chain needs a `resource=` that still resolves with the suffix appended; test that empirically against your own file before assuming it works, and treat a binding suffix as a mitigating condition in the report |

Gather: PHP version (`X-Powered-By`, error pages, `phpinfo` if exposed), `allow_url_include`/`allow_url_fopen`, `open_basedir`, `disable_functions`, OS (Linux glibc vs Alpine/musl), and whether the app writes anything attacker-influenced to disk (uploads, sessions, logs).

## Step 2 — PHP iconv filter chains (code execution without any writable file)

**Mechanism**: a chain of `convert.iconv.*` and base64 filters over a throwaway resource (`php://temp`) prepends specific bytes one character at a time, so `include('php://filter/<chain>/resource=php://temp')` evaluates attacker-chosen PHP. It needs **no `allow_url_include`** and **no file write**. Generator: [`synacktiv/php_filter_chain_generator`](https://github.com/synacktiv/php_filter_chain_generator).

**Conditions (all must hold):**
1. The sink is an *include/require-class* call and accepts `php://filter/...` (no scheme allow-list, no `realpath` check that rejects `php://`).
2. PHP's `iconv` extension is present and the system iconv supports the charsets the chain uses (**glibc**; Alpine/musl images typically fail).
3. The full URL fits the transport: chains for even short payloads run to several kilobytes. GET limits (web server/WAF ~8 KB) can block it; send via POST if the app reads `$_REQUEST`/`$_POST`, or keep the payload very short.
4. `open_basedir`/`disable_functions` do not matter for the marker expression; they matter for any later step.

**Safe proof (lab or approved):**
```bash
python3 /opt/tools/php_filter_chain_generator/php_filter_chain_generator.py --chain '<?= 7*191 ?>'      # prints php://filter/convert.iconv... chain
curl -s --data-urlencode "file=<generated chain>" https://TARGET/include.php | grep -c 1337
```
Success = `1337` appears. Negative control: the same request with `resource=php://temp` and no chain returns no marker. Check the generator's `--help`; if it is not on the pod, hand back the prerequisite (executable path), do not reimplement it.

**Blind read variant ("filter oracle")**: when output is not returned but errors differ, an oracle technique reads file contents one character per request: high request volume, so cap and rate-limit, confirm scope first, not a default step.

## Step 3 — File-source escalation (when a controllable file exists on disk)

| Source | Needs | Safe-proof shape |
|---|---|---|
| **PHP session file** `/var/lib/php/sessions/sess_<PHPSESSID>`, `/tmp/sess_<id>`, `session.save_path` | an attacker-controlled value stored in the session (username, profile field), readable path, no `open_basedir` block | store `<?= 7*191 ?>` as **your own** profile value, include your own session file; mind session serialization (`session.serialize_handler`) so the marker survives |
| **`session.upload_progress` session write** (`PHP_SESSION_UPLOAD_PROGRESS` field) | `session.upload_progress.enabled=On` (default), `session.save_path` reachable through the include and writable by the PHP user, a multipart POST that stays in flight long enough to include | send a multipart POST with your chosen `PHPSESSID` (in cookie or body), the `PHP_SESSION_UPLOAD_PROGRESS` field and a file whose **filename** carries the marker (`<?= 7*191 ?>`, not the file content); include `sess_<PHPSESSID>` while the upload is in progress — details below |
| **Web/app logs** (`/var/log/apache2/access.log`, `error.log`, nginx logs, `auth.log` via SSH username, mail logs) | read permission for the PHP user (often denied on modern distros), predictable path | one request whose `User-Agent`/path carries the marker, then include the log; this writes to a log that cannot be cleaned — **do not use on real targets without approval naming that log**; prefer a lab |
| **`/proc/self/environ`, `/proc/self/fd/N`, `/proc/self/cmdline`** | same-user readable; environ carries request headers only under CGI-style SAPIs; `fd/N` can reach a log or upload temp handle | probe `fd/0..15` for known content first; most FPM setups do not expose headers in environ |
| **Upload temp file** (`/tmp/phpXXXXXX` during a multipart upload) | a way to learn the random name (phpinfo with `file_uploads`) and win the race | lab only; racing is request-intensive |
| **Uploaded avatar/attachment** | an upload feature whose stored path you can predict | upload a polyglot containing the marker; include it → ties to `skill_ref('web-business-logic', 'file-upload')` for extension/content checks |
| **`pearcmd.php` (`register_argc_argv=On`, e.g. PHP docker images)** | `/usr/local/lib/php/pearcmd.php` or `/usr/share/php/pearcmd.php` reachable by include and argv from query string | writes an attacker-named file via `config-create` — it **creates a file on the host**: lab/approved only, name an owned path and remove it |
| **`phar://` + file functions** | an upload that survives and a filesystem function on the path | deserialization route → `skill_ref('web-injection-deserialization', 'php')` |
| **`data://`, `php://input`, `expect://`** | `allow_url_include=On` / `expect` extension | check the setting before attempting |

### `session.upload_progress` — a session file with no application cooperation

Ordinary session inclusion needs the app to have stored an attacker value in your session. With `session.upload_progress.enabled=On`, PHP itself writes the upload progress record for an in-flight multipart POST into the session file named by the client-supplied session id, and the record contains the uploaded file's raw filename. That gives a file with attacker-controlled PHP in it without any app feature storing a value there.

1. **Confirm the conditions**: PHP version and settings (`phpinfo` if exposed, or defaults) and the session save path (`/var/lib/php/sessions`, `/tmp`, or the pool's `session.save_path`); the LFI must be able to reach `sess_<id>` and the sink must execute PHP (see Step 1).
2. **Fix the session id**: choose your own `PHPSESSID=<id>` and send it as a cookie or a POST field. The progress field must be named `PHP_SESSION_UPLOAD_PROGRESS`; put the execution marker (`<?= 7*191 ?>`) in the uploaded filename, not in the file body, because the progress record stores the filename and strips body content.
3. **Send the upload slowly enough to keep it in flight.** A small local file finishes before the second request runs; stream a larger body over a slow connection (or a chunked body with a pause) and issue the include request for `sess_<id>` concurrently. A filename long enough in the progress record also helps the marker survive the session serializer.
4. **Prove, then stop**: the include response contains `1337`. One concurrent pair is the proof; do not loop the upload or the include (request-intensive, and racing the session cleanup is noisy). Clean up any session file you created where the app or operator can do so; the session record is normally removed after the upload completes, so check before finishing.
5. **Edge verdict.** If a CDN/WAF blocks `PHP_SESSION_UPLOAD_PROGRESS` or the multipart path with a 403 while the origin is unverified, record the host as **edge-mitigated (origin unverified)**, not remediated; only an origin that rejects the field or disables upload progress is mitigated (`skill_ref('external-methodology', 'origin-and-cdn')`). The same field is the harmless exposure probe when no LFI exists: one ordinary multipart POST with the field and a small file shows whether the feature is honoured (`2xx`/`3xx`), and a block page tells which layer blocked it.

PHP2Shell (CVE-2026-109618 and CVE-2026-109619) is a separate PHP-core RCE class that also runs through the default `session.upload_progress` multipart path: PHP 8.2 before 8.2.35, 8.3 before 8.3.36, 8.4 before 8.4.27 and 8.5 before 8.5.12, with `session.upload_progress.enabled=On` and multipart uploads accepted, where fatal OOM errors and stale global state leave request-owned pointers in persistent state for a following request (confirmed on Apache mod_php; FPM is susceptible through state published after startup). Treat a version banner only as a lead for `cve-research`, never as proof. The technique above depends only on the default `session.upload_progress` setting and works across PHP versions where it is on.

## Completion criteria

Record: sink class, PHP version and iconv/libc condition, which preconditions held or failed (each failed precondition is a result, not a retry), the marker proof and negative control, every file created or log line written with its cleanup (`record_cleanup`), and the remediation (never pass user input to include; allow-list file names; `open_basedir`; do not expose `php://` filter wrappers).
