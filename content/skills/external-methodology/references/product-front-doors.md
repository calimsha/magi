# Product Front Doors — What a Business Product Answers Before Its Login

Scope/ROE: an ERP, service desk, SSO, file-transfer, remote-support or mail product reached from the Internet. A
provider-hosted tenant belongs to the provider until the scope names it (`rules/core.md` §1). Each test below is a
few read requests at the ROE rate. One that puts an expression into an input is an injection test: on an exposure
row (`references/exposure.md`) `record_lead` it for `injection` instead. Product and exact build go to the CVE
helper; a build below the vendor's fix is `affected-unverified`, no more. Exploiting any of these is a
`state-change` or `destructive` gate with an ROE line.

## A servlet tier behind the login page (Oracle E-Business Suite)

**Assumption:** every handler sits behind the login page. Servlets answer on their own, and a report template is
server-side code: a flaw in one servlet gives the session that saves and previews it.

**Signal:** `/OA_HTML/` in URLs, `AppsLogin`, `ebs` in host or certificate names.

**Where:** `/OA_HTML/SyncServlet`, `/OA_HTML/configurator/UiServlet`; template upload and preview reached through
`OA.jsp` and `RF.jsp`.

**Test** (GETs, with a random path as the control):
```bash
curl -sk -o /dev/null -w '%{http_code} %{size_download}\n' https://<TARGET>/OA_HTML/SyncServlet
curl -sk -o /dev/null -w '%{http_code} %{size_download}\n' https://<TARGET>/OA_HTML/configurator/UiServlet
curl -sk -o /dev/null -w '%{http_code} %{size_download}\n' https://<TARGET>/OA_HTML/no-such-<random>
```
Never `POST` to a servlet, upload a template or preview one.

**Proof:** a servlet answers unlike the control: reachable before login. The patch level comes from the owner's
patch list, not from the response.

**Not it:** a proxy answering every path alike; a WAF block page.

**Siblings:** PeopleSoft, JD Edwards and other integration endpoints beside a portal.

## A guest's input evaluated as script (ServiceNow)

**Assumption:** a guest has no roles and script runs sandboxed, so public input is data. A filter value starting
`javascript:` is evaluated, and a Script Include marked "Sandbox Enabled" is callable from the sandbox yet runs in
its own unsandboxed scope.

**Signal:** a `service-now.com` or custom portal, `/sp`, `/navpage.do`, `sysparm_` parameters, a public catalogue.

**Where:** `/assessment_thanks.do?sysparm_assessable_type=`, public list and `sysparm_query` filters, the
forgotten-password username; with provided access, the Script Includes marked sandbox-enabled. Those that were
client-callable before the Xanadu release (September 2024) were marked so by default. Routes and server code are
records (`sys_ws_operation`, `sys_script_include`), not files: a path wordlist misses them.

**Test:** on a public list or search whose filter value `<ab>` returns rows, send the same value as a
concatenation, then a literal that matches nothing:
```bash
curl -sG 'https://<TARGET>/<public-page>' --data-urlencode "<filter-param>=<ab>"
curl -sG 'https://<TARGET>/<public-page>' --data-urlencode "<filter-param>=javascript:'<a>'+'<b>'"
curl -sG 'https://<TARGET>/<public-page>' --data-urlencode "<filter-param>=<a>no-such<b>"
```
A negative clears nothing.

**Proof:** the first two return the same rows and the third none: guest input is evaluated. That is documented
behaviour, not yet a finding. The finding is a build below the fix, or a sandbox-enabled Script Include, read with
provided access, that passes its argument to an evaluator.

**Not it:** browser-side script; the literal text echoed. Guarded Script (2026) allows only a single expression: it
stops the published escapes, not a call to such a Script Include.

**Siblings:** other platforms whose endpoints and scripts are database rows.

## A request header that picks a template (Apereo CAS)

**Assumption:** the login page only selects among configured themes. The `theme` request header is put unchecked
into the template name, which the engine can evaluate as a Spring expression, on a stock deployment too.

**Signal:** `/cas/login`, a hidden `execution` field, applications redirecting to CAS.

**Test:** the stock footer prints the release, so read it first:
```bash
curl -sk https://<TARGET>/cas/login | grep -A3 'class="version"'
```
Only if it is hidden, and as an injection test: `-H 'theme: __${7*7}__::x'` beside `-H 'theme: 77::x'`. Thymeleaf
parses a view name as an expression only when it holds `::`, so `${7*7}` alone shows nothing. A negative clears
nothing. Never a type reference (`T(...)`), a process or a command.

**Proof:** a release below the fix of the latest disclosure that covers its line. For the header, `49` in an error
the control does not give.

**Not it:** an error page for both headers (an unknown template), a proxy that strips the header, a release line no
advisory lists. A release fixed for one disclosure can be below the next.

**Siblings:** any pre-login page that resolves a theme, locale or view name from the request
(`skill_ref('web-injection-ssti', 'java')`).

## A broker that forgets who signed in (Keycloak)

**Assumption:** a sign-in at an external provider authenticates the person who did it. A broker that records only
that the step succeeded, not for whom, can hand the session to another user, past his password and MFA, once the
login's selected user is changed.

**Signal:** `/realms/<realm>/`, identity-provider buttons on the login page.

**Where:** `/realms/<realm>/broker/after-post-broker-login`. The path needs a provider with a post-login
flow, "Forgot password" enabled and a login that asks for the username before the password.

**Test:** read the login page for those signs; the owner gives the build and the provider's post-login flow. The
proof itself is a `state-change` gate, on tester accounts A (linked to the provider) and B only, in one browser
session through a proxy:
1. Sign in at the provider as A; hold the redirect to `after-post-broker-login` unsent.
2. Open `/login-actions/reset-credentials` with that session's `client_id`, `tab_id` and `client_data`; submit a
   random username that does not exist.
3. Open `/login-actions/authenticate` with the same three values and submit B's username, no password.
4. Send the held request with the `session_code` of the password form now shown; read `preferred_username` in the
   token. Then end B's session.

**Proof:** a token for B obtained with A's credentials alone; the control, a run that lets step 1's redirect go
through, gives A.

**Not it:** a realm with no identity provider; a session for A or a user-conflict error (fixed build). A missing
sign closes this path only: test the first-login flow of an unlinked identity for the same flaw.

**Siblings:** linking by e-mail or SAML NameID in any identity product (`skill_ref('web-authz', 'oidc')`).

## A database manager outside the application's login (Odoo)

**Assumption:** the database manager is guarded by its master password. Its routes are declared `auth="none"`, and
while the password is still the default the first caller to submit one sets it; a packaging can lose it (on NixOS the
generated one did not survive a restart).

**Signal:** port 8069, `/web/login` with `/web/assets/`, "Odoo" in the title or page.

**Where:** `/web/database/manager`, `/web/database/selector`, `/web/database/list`.

**Test** (one GET, one read-only POST; stop at the names):
```bash
curl -sk https://<TARGET>/web/database/manager | grep -iE 'not protected|disabled by the administrator|o_database_action'
curl -sk https://<TARGET>/web/database/list -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","method":"call","params":{},"id":1}'
```
Submit no form of that page: a master password sent with any of them can become the server's.

**Proof:** database names returned to an anonymous caller, or the manager's backup and delete buttons served: an
exposed control surface. The page's own warning that the manager "is not protected" shows the default password.

**Not it:** the vendor's SaaS; a 200 page saying the manager "has been disabled by the administrator"
(`list_db = False`), for which `list` answers an access error; a block at the proxy.

**Siblings:** setup and database consoles of other self-hosted products (`skill_ref('web-config', 'files-admin')`).

## File transfer: protocol handling before login (CrushFTP, Cleo, MOVEit)

**Assumption:** the login page, or a proxy before it, is the boundary. File-system mapping, page templates, uploads,
AS2 validation and SQL queries (MOVEit) all parse input before any account, over plain HTTPS.

**Signal:** `mft`, `transfer`, `edi` host names, AS2 or SFTP beside HTTPS, `/WebInterface/` (CrushFTP),
`/human.aspx` (MOVEit).

**Where:** which protocols are on, whether Cleo's autorun directory is set (ask the owner; a request with a `VLSync`
header read and wrote files by path, and a file written to the `autorun` folder is executed at once), and whether the
vendor's own DMZ instance fronts the server. For CrushFTP's DMZ instance: record it, do not clear on it.

**Test** (reads only; ask the owner for build and configuration):
```bash
curl -skI https://<TARGET>/
curl -sk https://<TARGET>/WebInterface/Resources/js/login.js | head
```
No virtual-path request, upload or AS2 message.

**Proof:** product and exact build against the vendor's latest fixed build, with each configuration prerequisite
stated. Cleo's first fix was bypassed: a build that only has that one is still affected.

**Not it:** a bare FTP or SSH banner, a provider's SaaS, a CDN page.

**Siblings:** GoAnywhere, WS_FTP, vendor file-share portals.

## A remote-support server kept in files (SimpleHelp)

**Assumption:** only signed-in technicians reach the console's data. A server that keeps its state as files,
encrypted under a key built into the product, gives everything to one unauthenticated path traversal; a technician
role whose admin functions are not checked server-side then becomes administrator.

**Signal:** an MSP support portal, a `Server: SimpleHelp` header, `/allversions` answering.

**Test:**
```bash
curl -sk https://<TARGET>/allversions
curl -skI https://<TARGET>/ | grep -i '^server:'
```
Request no traversal path and no configuration file.

**Proof:** a build below the vendor's fix on a reachable server. A file read is a read of credentials and waits for
its gate.

**Not it:** the header with no version, a vendor-hosted console, a patched build.

**Siblings:** other remote-support and RMM consoles, each one a path into every endpoint it manages
(`skill_ref('internal-methodology', 'edge-appliances')`).

## A mail gateway: the message is the request

**Assumption:** a closed admin page closes the appliance. Header and content parsers run on whatever is delivered to
the MX, and a flaw in one has given root.

**Signal:** MX records on the client's own addresses, an appliance SMTP banner, a gateway admin login (Cisco Secure
Email/AsyncOS, FortiMail, Barracuda), or a mail server that filters for itself (Zimbra).

**Test:** the SMTP row of `references/perimeter-services.md`, and the portal's fingerprint:
```bash
nmap -sV -p25,443,465,587 <ip>
```
Send no crafted header, MIME part or attachment. Any test message needs your own sender and recipient, an ROE line
and a `state-change` gate. The vendor's compromise indicators in the gateway log are the owner's to check.

**Proof:** a build below the vendor's fix, with mail from outside reaching it. Ask the owner for the scanning
engines' versions too: one fix shipped as an anti-spam engine update, which the system build does not show.

**Not it:** a cloud mail-security tenant (the provider patches it); a generic MTA banner.

**Siblings:** antivirus, sandbox and DLP engines in the same delivery path; the webmail beside it, SOGo (`/SOGo/`):
`skill_ref('web-authz', 'path-traversal')` § A static file route that takes a backslash for a separator.
