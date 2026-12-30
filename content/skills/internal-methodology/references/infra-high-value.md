# High-Value Infrastructure — Backup Platforms, Monitoring/NMS, RMM

Hypervisor management planes (vCenter, ESXi, Proxmox, Hyper-V) are `references/hypervisors.md`. When exploitation crosses into AD technique (e.g. a domain-privileged Veeam service account), `ad-methodology` takes the chain from there.

⚠️ Version-gated (Aug 2026): CVE rows are representative anchors for the
*shape* of each platform's attack surface — verify current advisories at
engagement time.

## Backup platforms

**Veeam**: the backup server holds credentials for every guest it protects.

```powershell
# From any shell on the Veeam server (Veeam.Backup.Service runs as SYSTEM):
# Credential store — every guest's backup-credential, readable via the
# Veeam.SQL instance (VeeamBackup) tables:
Get-DbaDbTable -SqlInstance localhost\VeeamBackup -Database VeeamBackup |
  Where-Object Name -match 'cred'
# or the CLI's own session: Veeam.Backup.Manager exposes credentials to
# anyone with local admin — the standard path is lsass + Veeam creds together.
veeamconfig / veeam.console  # enumerates jobs, repos, and stored creds
```

- Historical CVE anchors: Veeam ONE / VBR unauth deserialization and
  credential-disclosure bugs (e.g. CVE-2023-27532 — backup-session
  credential leak from the service); check the build.
- Job manipulation: an edited job that prepends your script/credential-restore runs SYSTEM-context code on every guest the job touches (flag it: state-changing, disrupts the client's recovery path).
- Other platforms, same shape: Commvault (CVE-2024-49061-style web RCE lineage), Nakivo, Zerto, Backup Exec. Record repository immutability/retention configuration as a defensive finding.

### Reaching the backup server without its administrator

**Assumption:** only backup administrators can touch the backup service. A Veeam server joined to
the domain lets any authenticated domain user talk to its .NET services, which have deserialised client data
behind a blocklist. Low product roles (Backup Viewer) have also reached code execution on the server
(October 2026, version 12 only).

**Signal:** the backup server is a member of the production domain; viewer accounts handed to helpdesk or
monitoring.

**Test:** `nxc smb <host>` shows the domain it belongs to; `nmap -sV -p 443,9392,9401,9419 <host>` the services
(version 12: console 9392, backup service 9401; version 13 moved console and REST API to 443; 9419 is the older
REST API port); the build goes to the `cve` helper. Running a deserialisation chain executes code on the
recovery system: `state-change` gate.

**Proof:** without exploiting, domain membership, an unfixed build and the role that precondition needs.

**Not it:** a workgroup server (no domain user can authenticate to it; record it as the hardening that holds).

**Siblings:** any management console joined to the domain it protects or manages.

## Monitoring / NMS platforms

Reachable web+SNMP surfaces with **read credentials to the whole network in
plaintext**:

- **Zabbix** — the API (`/api_jsonrpc.php`) with any user credential:
  `item`/`script` creation is OS-command execution on every monitored host (Zabbix-agent remote commands) — 2024–25 CVEs CVE-2024-22120 (SQLi→RCE), CVE-2024-42327 (audit-log SQLi). Guest agents hold the
  `zabbix` user's PSK/PSK-identity — harvest from agent configs
  (`/etc/zabbix/zabbix_agentd.conf`) on any owned box.
- **Grafana** — default-cred / anonymous-access dashboards leak internal
  topology (hostnames, panels querying every datasource); CVE-2021-43798
  (plugin path traversal → arbitrary file read) still turns up on old
  builds; API tokens in provisioning files on the host. Chained with
  datasource credentials (often a DB DSN) this pivots to the data layer.
  Full proxy, credential-harvest and CVE detail:
  `skill_ref('web-config', 'known-products-java-infra')` (Grafana).
- **PRTG** — probe credentials, and the historical unauth
  CVE-2023-32781 (credential disclosure); the PRTG server's
  `ProgramData\Paessler` config holds every probe's credential set.
- **LibreNMS / phpIPAM / Observium** — the
  unauth-install/install-RCE lineage plus SNMP-community reuse.
- **SNMP itself** at scale: a read-write community string on the segment's
  switches is configuration control (VLAN rewrites = segmentation bypass);
  `default-creds.md` covers the guessing layer.

### Observability stack — Prometheus, Alertmanager, Loki, Tempo, Jaeger and Grafana

Common ports: Grafana `:3000` (`/api/health`, `/api/frontend/settings`), Prometheus `:9090` (`/-/ready`, `/api/v1/status/config`, `/api/v1/targets`), Alertmanager `:9093`, node exporter `:9100`, Loki `:3100` (`/loki/api/v1/query_range`), Jaeger UI `:16686`. The default is no auth on Prometheus and Alertmanager; a reachable endpoint is a read-only exposure finding until the sensitive data it returns is named.

Grafana data-source proxy SSRF, credential harvest, snapshot/plugin CVEs and the `/api/health` version gate are the Grafana card in `skill_ref('web-config', 'known-products-java-infra')`; an anchor such as CVE-2024-9264 is a lead until the helper matches the build and precondition (`duckdb` on `$PATH`).

**A viewer is not read-only** where the server evaluates what the viewer writes. Grafana's SQL Expressions run a
query engine inside the server process (on by default from 13.1), and a Viewer, anonymous viewers included, has
corrupted its memory with a recursive query.

**Signal:** Viewer or anonymous access.

**Test:** check `/api/frontend/settings` for the build (it can be hidden from anonymous visitors) and
`featureToggles.sqlExpressions`, then the `cve` helper; do not send the crashing query (it takes monitoring down:
gate).

**Not it:** the toggle off; externally shared dashboards, which run no queries.

**Siblings:** any formula, template or report expression a low role writes and the server evaluates.

The rest of the stack:

1. **Prometheus inventory and leaked creds.** `/api/v1/status/config` masks secret-typed fields as `<secret>` — do not report those; usernames and URL-embedded credentials (`user:pass@host`), `remote_write`/`remote_read` internal endpoints and target/cloud-discovery metadata are what leak. PromQL recon: `up`, `node_uname_info`, `node_dmi_info`, `node_network_info`, `kube_pod_info`, `kube_node_info`, `*_build_info`, label values; `/federate?match[]=...` pulls bulk series. Versions from `*_build_info` go to the `cve` helper.
2. **Alertmanager and log/trace stores.** Alertmanager config (`GET /api/v2/status`) holds plaintext Slack/PagerDuty/SMTP secrets, and `POST /api/v2/silences` on a default deployment suppresses alerts (a detection-evasion impact; state change, gate). Loki, Tempo and Jaeger hold request bodies, headers, tokens, cookies, SQL and stack traces from real traffic: query for `authorization`, `password`, `token`, `set-cookie` and PII — one logged bearer token is an account takeover.

## RMM servers (on-premises remote monitoring and management)

**Assumption:** the console is one more web application on the management network. An on-premises RMM
server (N-able N-central and its peers) runs scripts and remote-control sessions on every enrolled endpoint, so
a pre-authentication upload, path traversal or expression injection on it is code execution on the whole estate,
and for a service provider on every client it manages.

**Signal:** the console's login page reachable from a user segment or the Internet.

**Test:** product and version from that page, then the `cve` helper; with a provided account, the count of
enrolled devices (read-only).

**Proof:** of reach, that device list. Never push a script or open a remote session to prove it: the fleet
sign-off of `skill_load('sccm-methodology')` applies. Look for earlier compromise while there: tunnel clients
(cloudflared) and administrator accounts nobody knows.

**Not it:** a vendor-hosted tenant (the vendor's system, outside scope); a console reachable only from
the management network (record the control).

**Siblings:** SCCM, Intune, ScreenConnect (`references/edge-appliances.md`).

## Testing order (any of these discovered)

1. Fingerprint + current CVE check: the exact product/version and its evidence go to the `cve` helper (`internal-methodology` → Version-specific vulnerabilities).
2. Default/weak credentials before exploitation.
3. Inventory and metadata first on success. If a credential is required for the approved proof, use the
   narrowest version-matched store/read path for one approved host rather than dumping the platform.
4. Check the **blast-radius asymmetry**: what does the platform manage
   (every VM? every host? every switch?), and report severity against that
   reach, not against the box.
5. Destructive actions (job edits, snapshot deletes, config pushes) are
   **hard-stop gates** — these platforms are the client's recovery path
   and stability backbone; surface, don't exercise.

## Next steps

Harvested AD-capable credentials → `ad-methodology`. VM disk access →
`ad-methodology` → credential-access (offline DC disk extraction). Internal
pivoting → `references/pivot-ligolo-chisel.md`. Cleanup per `skill_ref('windows-host-methodology', 'windows-cleanup')` / `skill_ref('linux-host-methodology', 'linux-cleanup')` applies double on infrastructure platforms.
