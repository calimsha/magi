
# Cloud GCP Security & Detection — Security Command Center & Cloud Logging

Companion references: `references/security-detection-monitoring.md`.

**Operator-provisioned tools:** check `command -v gcloud`. These commands are absent from the Exegol
FULL image; if missing in the assigned pod, hand back the exact prerequisite. Workers never install
tools (core.md §5).

> [!CAUTION]
> **A "know what you're up against" reference, not a default playbook.** Muting SCC
> findings, shortening/deleting log-bucket retention, disabling/redirecting log
> sinks, or suppressing Cloud Monitoring alerts reduces the client's own visibility
> into their environment — including unrelated concurrent incidents — while the
> change stands. **Only reduce coverage with clear, specific written authorization.**
> Document what was actually done (not just attempted), incl. whether reverted.

## Scope

- **Security Command Center** — Overview/Vulnerabilities/Compliance/Assets/Findings/Sources/Posture panels; Premium/Enterprise Threats dashboard and its three detection layers (log-based Event Threat Detection + custom modules, agentless VM Threat Detection, runtime Container Threat Detection); `gcloud scc findings`/`sources`/`notifications`; finding-visibility reduction (`securitycenter.muteconfigs.create`/`update`, `findings.bulkMuteUpdate`, `findings.setMute`, `findings.update --state=INACTIVE`) — none stop generation, only default-view visibility.
- **Cloud Logging** — Admin Activity/System Event/Access Transparency (always-on) vs Data Access (opt-in) split, `_Required` vs `_Default` buckets + retention, log router/sinks (default + exclusion filters), log views (`_AllLogs`/`_Default`), coverage-reduction primitives (exempted-principal audit-config, `logs.delete`, `buckets.update`/`delete`, `sinks.update`/`delete` — disable/exclude/redirect/swap-writer, `views.*`, `logMetrics.*`, `sinks.create` for exfil routing, mitigated Storage-sink bucket-hijack).
- **Cloud Monitoring** — alert policies/conditions/notification channels/dashboards/snoozes; suppression/deletion via `alertPolicies.delete`/`update`, `snoozes.create`/`update`, `notificationChannels.delete`/`update`.
- **Stackdriver (legacy)** — Ops Agent + default syslog VM telemetry, App Engine/ALB/VPC-Flow-Log request-metadata exposure, Logs Writer/Viewer/Private-Logs-Viewer role split gating Data Access log visibility.

## Security Command Center

Security Command Center (SCC) is GCP's aggregation point for security
posture, findings, and (at Premium/Enterprise tiers) threat detection. Its
console is organized into: **Overview** (results dashboard), **Threats**
(Premium/Enterprise only — Standard tier findings still show on the
Findings page), **Vulnerabilities** (misconfigurations), **Compliance**
(PCI-DSS/NIST 800-53/CIS-style checks over the org), **Assets** (resource
inventory), **Findings** (a table aggregating findings from every GCP
security section, not just SCC itself), **Sources** (per-section finding
summaries), and **Posture** (Premium/Enterprise, org-level — policy-based
constraint templates for continuously assessing environment configuration).

### Threat detection layers

SCC organizes threat detection into three layers:

- **Log-based detection (Event Threat Detection)** — findings from matching
  **Cloud Logging** events against built-in detection rules; with
  org-level activation it can also scan Google Workspace logs. **Custom
  modules** let an org define its own detectors (custom parameters,
  severity, remediation guidance) alongside the built-in ones.
- **Agentless detection (Virtual Machine Threat Detection)** — scans
  Compute Engine VMs from the hypervisor for malicious applications
  (crypto-miners, kernel-mode rootkits) without a guest agent.
- **Runtime detection (Container Threat Detection)** — analyzes low-level
  guest-kernel behavior and executed scripts in running containers; can
  also write findings to Cloud Logging.

Because Threats requires a paid tier, it's worth confirming during recon
whether it's even enabled before assuming SCC is watching for anomalous
behavior — a Standard-tier org only gets Vulnerabilities-style findings.

### Enumeration

```bash
# Get a source
gcloud scc sources describe <org-number> --source=5678
## If the source is missing, verify the parent resource, activation, and IAM permissions

# Get notifications
gcloud scc notifications list <org-number>

# Get findings from enabled sources
gcloud scc findings list <org-number>
```

The Google Cloud CLI also supports folder or project parents where
applicable, not just organization. For notification configurations created
with the SCC API v2 or stored in a non-global location, pass the matching
`--location` to `gcloud scc notifications list`.

### Reducing finding visibility

None of the following stop findings from being **generated** — they only
control whether a finding shows up in the default SCC view/reports. Muted
findings remain queryable and available for audit/compliance records.

```bash
# Create a muteconfig to hide matching findings from the default view
gcloud scc muteconfigs create my-mute-config --organization=123 \
  --description="This is a test mute config" --filter="category=\"XSS_SCRIPTING\""

# Update an existing muteconfig's filter or description
gcloud scc muteconfigs update my-test-mute-config --organization=123 \
  --description="This is a test mute config" --filter="category=\"XSS_SCRIPTING\""

# Bulk-mute existing findings matching a filter
gcloud scc findings bulk-mute --organization=929851756715 --filter="category=\"XSS_SCRIPTING\""

# Mute a single finding by source and finding ID
gcloud scc findings set-mute 789 --organization=organizations/123 --source=456 --mute=MUTED

# Mark a finding inactive (e.g. to indicate it as erroneous)
gcloud scc findings update myFinding --organization=123456 --source=5678 --state=INACTIVE
```

The relevant permissions are `securitycenter.muteconfigs.create`,
`securitycenter.muteconfigs.update`, `securitycenter.findings.bulkMuteUpdate`,
`securitycenter.findings.setMute`, and `securitycenter.findings.update` —
check for these during IAM enumeration.

## Cloud Logging

Cloud Logging centralizes log data from GCP resources and can be extended
to on-prem/other-cloud sources via the Ops Agent, client libraries, or the
Logging API. It automatically collects from services like App Engine,
Compute Engine, and Cloud Functions.

### Audit log categories — what's on by default

Every project (and higher-level resource) automatically gets a `_Required`
and a `_Default` log bucket. `_Required` cannot be deleted or have its log
types changed, and holds:

```
LOG_ID("cloudaudit.googleapis.com/activity") OR LOG_ID("externalaudit.googleapis.com/activity")
OR LOG_ID("cloudaudit.googleapis.com/system_event") OR LOG_ID("externalaudit.googleapis.com/system_event")
OR LOG_ID("cloudaudit.googleapis.com/access_transparency") OR LOG_ID("externalaudit.googleapis.com/access_transparency")
```

- **Admin Activity** ("Admin Write" — metadata/configuration-changing
  calls) — **always logged, cannot be disabled.**
- **System Event** — Google-generated system actions, not user-initiated;
  routed into the same always-on `_Required` bucket.
- **Access Transparency** — logs of Google-staff access to customer
  content (separate feature gate, but routed the same way once enabled).
- **Data Access** (subdivided into **Admin Read**, **Data Read**, **Data
  Write**) — **disabled by default**, enabled per-service via
  `console.cloud.google.com/iam-admin/audit`, either as a default
  configuration (all Admin Read/Data Read/Data Write, with optional
  exempted principals) or per-service. Exception:
  **BigQuery Data Access logs are on by default**; everything else needs
  explicit enablement. Because Data
  Access covers many read operations (`GetIamPolicy`, `testIamPermissions`,
  and other read calls can fall under it depending on the service),
  **the absence of a log entry for a read operation is not proof the
  operation didn't happen** — check whether `ADMIN_READ`/`DATA_READ` is
  enabled for that service first.

`_Default` gets everything **not** covered by the `_Required` filter — i.e.
whatever Data Access logging has been opted into, plus non-audit
application/platform logs. Retention is configurable 1–3650 days on
user-defined buckets and `_Default`; `_Required` has a fixed, non-editable
400-day retention.

### Log router (sinks) and exclusion filters

Sinks route matching log entries to a destination (Pub/Sub, BigQuery, Cloud
Storage) based on a filter. `_Required` and `_Default` each get a default
sink pointed at their matching bucket, using the same inclusion/exclusion
filter logic shown above. **Exclusion filters** on a sink prevent matching
entries from being routed/stored (reducing chargeable log volume) but are
applied *after* the Logging API already received the entry — they don't
reduce `entries.write` quota usage, and they don't stop the entry existing
transiently before exclusion.

### Log views

Every bucket automatically gets an `_AllLogs` view (shows everything,
deletable but not otherwise editable) and `_Default` bucket additionally
gets a `_Default` view (everything **except** Data Access audit logs,
also not editable). Custom views + an IAM condition scope a principal to
exactly one view:

```json
{
  "bindings": [
    {
      "members": ["user:username@gmail.com"],
      "role": "roles/logging.viewAccessor",
      "condition": {
        "title": "Bucket reader condition example",
        "expression": "resource.name == \"projects/PROJECT_ID/locations/LOCATION/buckets/BUCKET_NAME/views/VIEW_ID\""
      }
    }
  ],
  "etag": "BwWd_6eERR4=",
  "version": 3
}
```

### Enumeration

```bash
# List buckets
gcloud logging buckets list
gcloud logging buckets describe <bucket-name> --location <location>

# List logs (only logs that currently contain entries are listed)
gcloud logging logs list

# Log-based metrics
gcloud logging metrics list
gcloud logging metrics describe <metric-name>

# Log sinks
gcloud logging sinks list
gcloud logging sinks describe <sink-name>

# Log views
gcloud logging views list --bucket <bucket> --location global
gcloud logging views describe <view-id> --bucket <bucket> --location global   # e.g. _AllLogs or _Default

# Linked BigQuery datasets
gcloud logging links list --bucket _Default --location global
gcloud logging links describe <link-id> --bucket _Default --location global

# Read entries
gcloud logging read "logName=projects/your-project-id/logs/log-id" --limit=10 --format=json
gcloud logging read "timestamp >= \"2023-01-01T00:00:00Z\"" --limit=10 --format=json
# --bucket=_Required / --view=_Default select a non-default bucket/view; also pass --location
```

### Reducing log coverage

```bash
# Exempt a principal from generating selected Data Access logs
# (console: iam-admin/audit/allservices and iam-admin/audit)
# — an attacker who can reach this can operate without Data Access
# audit trail for that service without touching any log-router config

# logging.logs.delete — wipe all entries from a log in the _Default bucket
gcloud logging logs delete <log-name>

# logging.buckets.update — shorten retention (or change description)
gcloud logging buckets update bucketlog --location=<location> \
  --description="New description" --retention-days=1
# (_Required's 400-day retention is fixed and cannot be changed this way)

# logging.buckets.delete
gcloud logging buckets delete BUCKET_NAME --location=<location>

# logging.links.delete — drop a linked BigQuery dataset
gcloud logging links delete <link-id> --bucket <bucket> --location <location>

# logging.views.delete / logging.views.update — remove or narrow a view
gcloud logging views delete <view-id> --bucket=<bucket> --location=global
gcloud logging views update <view-id> --log-filter="resource.type=gce_instance" \
  --bucket=<bucket> --location=global --description="New description for the log view"

# logging.logMetrics.update / .delete — tamper with or remove log-based metrics
gcloud logging metrics update <metric-name> --description="Changed metric description" \
  --log-filter="severity>CRITICAL" --project=PROJECT_ID
gcloud logging metrics delete <metric-name>

# logging.sinks.update / .delete — the log router itself
gcloud logging sinks delete <sink-name>
gcloud logging sinks update <sink-name> --disabled
gcloud logging sinks update SINK_NAME --add-exclusion="name=exclude-info-logs,filter=severity<INFO"
gcloud logging sinks update <sink-name> new-destination
gcloud logging sinks update SINK_NAME --custom-writer-identity=attacker-service-account-email --project=PROJECT_ID
gcloud logging sinks update SINK_NAME --clear-exclusions   # e.g. to flood a destination with noise
```

`logging.sinks.create` establishes a standing export channel — a
persistence technique letting a compromised identity route matching logs
to a destination it controls:

```bash
gcloud logging sinks create <sink-name> <destination> --log-filter="FILTER_CONDITION"
```

### Log-router tampering: sink destination bucket-name hijack

Bucket names are globally unique and
reusable after deletion, so an identity with
`storage.buckets.delete`/`storage.objects.delete`/`storage.objects.list` —
without `logging.sinks.update` — can delete a sink's destination bucket and
recreate the name under an attacker project, redirecting future log exports
without touching the sink config. Cloud Logging stops routing when
the destination bucket's parent project changes (sink marked misconfigured)
— verify current behavior; the name-reuse pattern remains worth checking
for any sink/destination pair.
