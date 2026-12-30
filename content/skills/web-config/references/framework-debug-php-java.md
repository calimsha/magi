# Framework Debug Surfaces, Leaked Secrets and Framework N-days

*Version and prerequisite triage first, harmless proof second*: confirm the surface, confirm the version that makes it exploitable, prove the prerequisite with a request that changes nothing, and stop at the proof grade you are cleared for (`skill_ref('web-methodology', 'effect-proofs')`). Anything that executes code, writes a file or changes configuration on the target is `state-change` (and `capability` where the proof comes from a finding); run no destructive endpoint (`shutdown`, `restart`, env POST, file-write solutions). A secret or heap dump you find is evidence: record its presence and location, do not mine it for other users' data or reuse credentials without the `cred-use` gate (`rules/core.md` §2).

## 1. Quick probe: which framework, which surface (read-only)

| Signal | Request | Means |
|---|---|---|
| Werkzeug/Flask debugger | `Server: Werkzeug/x.y.z`; `GET /console`; `GET /?__debugger__=yes&cmd=resource&f=style.css` (returns the debugger CSS) | debugger or standalone console reachable (§5) |
| Laravel debug | 500 page with Ignition/Whoops UI and an Environment/Context panel; `GET /_ignition/health-check` returns `{"can_execute_commands":...}` | `APP_DEBUG=true` (§3) |
| Symfony | `GET /_fragment` → **403** (route live, unsigned) vs **404** (fragments off); `/_profiler`, `/_wdt/<token>` | fragments/profiler enabled (§2) |
| Spring Boot | `GET /actuator` (JSON `_links`); `/actuator/health`; `/env`, `/heapdump` on Boot 1.x without `/actuator` prefix; `management.server.port` may differ | actuator exposure (§4) |
| Django | request an unknown URL: the yellow "Page not found … Using the URLconf defined in …" page, or a traceback with a Settings block | `DEBUG=True` (§6) |
| Any | `/.env`, `/.env.local`, `/config.json`, `/phpinfo.php`, `/_profiler/phpinfo` | secret source for §2/§3/§6; see `references/files-admin.md` |

Done with the probe when you have the framework, its version (headers, error pages, `composer.lock`/`pom.xml`/`requirements.txt` if exposed, dependency banners) and a yes/no for each prerequisite below.

## 2. Symfony: `/_fragment`, `APP_SECRET`, signed URIs

**Mechanism.** The fragment listener serves `/_fragment` only for a request whose URI carries a valid `_hash`, an HMAC-SHA256 of the absolute URI keyed with the kernel secret (`APP_SECRET`/`kernel.secret`) and encoded with plain `base64` (`UriSigner::computeHash`: `base64_encode(hash_hmac('sha256', $uri, $secret, true))`). The `_path` query parameter is parsed into request attributes, including `_controller`. Only safe methods are accepted.

**Prerequisites, all required.**
1. `/_fragment` is live (403 for an unsigned GET, not 404).
2. The secret is known to you from an *authorized* disclosure: `.env`, `.env.local`, `/_profiler/<token>?panel=request` (server/env variables), phpinfo, a debug page, a source map or repo. A secret that is merely guessable (`ThisTokenIsNotSoSecretChangeIt`, the framework recipe default) is tested by the signature oracle below, not by running anything.
3. The version decides the impact. From Symfony **6.4**, `ControllerResolver::allowControllers()` and the `_check_controller_is_allowed` attribute restrict `_controller` to `#[AsController]` services and registered controller types; arbitrary PHP callables as `_controller` (the `system`-style chain) apply to **older** versions only. On 6.4+ a known secret still lets you call any allowed application controller with chosen arguments, bypassing the firewall that guards the main request path (verify on a local copy of the same version).

**Safe proof, in order.**
1. *Signature oracle (reached/accepted)*: sign a harmless fragment URL and compare, on the exact scheme/host the app sees (the signed string includes `getSchemeAndHttpHost()`; behind a proxy the trusted-proxy view must match):
   ```bash
   # use the project's own class so the canonical form (sorted params, base URL) matches
   php -r 'require "vendor/autoload.php"; echo (new Symfony\Component\HttpFoundation\UriSigner($argv[1]))->sign($argv[2]), PHP_EOL;' \
       "$APP_SECRET" 'https://<TARGET>/_fragment?_path=_controller%3Dphpversion'
   ```
   (6.4+ uses `Symfony\Component\HttpFoundation\UriSigner`; older versions have `Symfony\Component\HttpKernel\UriSigner`.) The unsigned or wrongly signed URL must return 403; a correctly signed one must *not*. A non-403 answer (200, or 500/400 with a controller error) proves the secret is valid; stop there for a configuration finding.
2. *Execution proof, only if cleared and only on a version without the allowlist*: `_controller=phpversion` (returns a string, no side effects) with a unique marker argument, then read the response. Do not call `system`, `exec`, `passthru`, `file_put_contents` or `phpinfo` on a target.
3. Compare with a local lab copy of the identical Symfony version when you must show the allowlist status; do not generalize across versions.

**Report.** The finding is "kernel secret disclosed, fragment endpoint accepts attacker-signed requests", severity by version (callable RCE below 6.4, controller invocation on 6.4+). Recommend rotating `APP_SECRET`, removing `/_fragment` from public routing (or restricting to the internal proxy) and removing the secret source.

## 3. Laravel: debug mode, Ignition, `APP_KEY`

- **Debug exposure**: with `APP_DEBUG=true`, error pages disclose stack traces, source excerpts, configuration and the environment (`APP_KEY`, DB credentials) depending on version. This is already a high finding; record which keys are present without copying their values into the report body.
- **Ignition RCE (CVE-2021-3129)**: `facade/ignition` before **2.5.2** (branch fixes 2.4.2, 1.16.14, 1.6.15; GHSA-4qwp-7c67-jmcc) exposes `/_ignition/execute-solution`; with `APP_DEBUG=true` a crafted `viewFile` parameter reaches `file_get_contents`/`file_put_contents`, chaining through log files and a PHAR to code execution. The harmless applicability check is `GET /_ignition/health-check`: `{"can_execute_commands":true}` means the solution runner is enabled and the app can write its own files. Read `composer.lock`/`vendor/composer/installed.json` if exposed and compare `facade/ignition` with those fixed versions (the successor package `spatie/laravel-ignition` has this chain fixed). Do not send `execute-solution` payloads: file writes are `state-change`, and the PHAR chain leaves artifacts.
- **`APP_KEY` known** (from `.env`, debug page, backup): the key signs and encrypts cookies, sessions, signed URLs (`URL::signedRoute`) and encrypted model attributes. Impact depends on version: PHP object injection through the decrypted cookie applies where cookie serialization is on (CVE-2018-15133 affected laravel/framework ≤ 5.5.40 and 5.6.0-5.6.29; check `EncryptCookies::serialized()` and the framework version on your target, current defaults avoid it); forging a signed URL to a route you are allowed to reach is a harmless proof. PHPGGC gadget chains require a separate gate and a lab check; report the key disclosure at full severity without them.
- **Cleanup**: none required for read-only probes; disable nothing.

## 4. Spring Boot Actuator

Which endpoints are web-exposed depends on version and configuration: Boot 1.x exposed most sensitive endpoints unless secured; Boot 2.x and 3.x expose only `health` over HTTP by default and need `management.endpoints.web.exposure.include` to add more. The base path may be `/actuator`, a custom prefix, or a separate `management.server.port`.

Read-only checks, from least to most sensitive:
1. `GET /actuator` lists exposed endpoints; `/actuator/health` (check `show-details`), `/actuator/info`.
2. `/actuator/mappings`, `/actuator/beans`, `/actuator/conditions`: full route/class inventory, including internal/admin endpoints that feed `web-api`/`web-authz` tests.
3. `/actuator/env`, `/actuator/configprops`: property values. Boot 2.x+ sanitizes keys matching `password|secret|key|token|…`, and 3.x masks values unless `management.endpoint.env.show-values` is set to `ALWAYS`/`WHEN_AUTHORIZED`; unsanitized custom keys and connection URLs with embedded credentials still leak. Look at `propertySources` for `spring.datasource.url`, `*.client-secret`, `jwt.secret`.
4. `/actuator/httptrace` (Boot 3: `/actuator/httpexchanges`), `/actuator/sessions`, `/actuator/logfile`, `/actuator/threaddump`: recent requests with `Cookie`/`Authorization` headers and session IDs.
5. `/actuator/heapdump`: an HPROF snapshot holding live secrets and session tokens. **Record it from the `/actuator` `_links` listing and do not request it**: producing a dump is heavy on the JVM (it pauses the application) and the file is a credential store. Fetching it needs the operator's approval (`noise`), and even then you only confirm the `JAVA PROFILE 1.0.2` magic and size; never mine the dump.
6. `/actuator/jolokia` (only with the Jolokia dependency): `GET /actuator/jolokia/list` enumerates MBeans read-only. Writing MBean operations is `state-change` and out of scope for a probe.

Never call `POST /actuator/env`, `/actuator/restart`, `/actuator/shutdown`, `/actuator/loggers` (POST), or `/actuator/refresh`: they alter running configuration and, in Spring Cloud setups, have been chained to code execution; mark as "present, untested by design" in the report. Evidence: the endpoint list response, plus one sanitized excerpt per class of leak.

Companion reference: `skill_ref('web-config', 'framework-debug-python-ndays')`.
