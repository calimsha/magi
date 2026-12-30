
# Cloud AWS Security & Detection — Security Hub, Shield, Cost/Advisor, Detective & WAF

ROE/severity caveats: see `references/security-detection-logging.md` (and `cloud-aws-methodology`). Companion reference: `references/security-detection-guardrails.md`.

## Security Hub

Security Hub aggregates findings from GuardDuty, Config, Inspector,
Macie, third-party integrations, and its own CIS-benchmark checks into
one place per account.

**Check cross-Region aggregation before claiming a visibility gap.** Security Hub
CSPM can aggregate findings across accounts and from linked Regions into a home
Region. Enumerate the finding aggregator, home Region and linked Regions, and
check whether Security Hub and its upstream sources are enabled in each relevant
Region. An unlinked Region may still have local findings; absence from the home
Region is not proof of absent detection. Aggregation does not itself enable
Security Hub in disabled Regions.

```bash
aws securityhub describe-hub
aws securityhub get-enabled-standards
aws securityhub get-findings
aws securityhub list-members
```

No Security Hub-specific bypass beyond the region-scoping gap and tampering
with its upstream sources (GuardDuty, Config, Inspector).

## Shield

Shield provides DDoS protection at L3/L4 (Standard, integrated
with CloudFront/Route 53) and additionally L7 (Advanced, covers
EC2/CloudFront/ELB/Route 53). No attacker-side evasion angle: its relevance is *not*
tripping it (avoid DoS-looking patterns against Shield-protected resources
unless DoS testing is explicitly authorized, per the root ground rules on
loud/destructive actions) and Firewall Manager applying Shield Advanced
org-wide (see `references/security-detection-guardrails.md` § Firewall Manager).

## Cost Explorer & Trusted Advisor

- **Cost Explorer** tracks spend and can alert on cost/usage anomalies
  via **Budgets**. Anomalous resource usage from an engagement (spun-up
  compute, data transfer from exfiltration) can itself surface here as
  a cost anomaly independent of any logging/detection service.
- **Trusted Advisor** surfaces best-practice recommendations across
  cost, performance, security, and fault tolerance. Its **Security**
  checks (open high-risk security-group ports, public S3 write/list,
  weak password policy) show what the client's own tooling already flags;
  an unresolved finding may point at a working attack path. Full feature set
  requires a Business/Enterprise support plan; without one, only six core
  checks are available.

Treat both as recon signal; neither is a primary detection control like
CloudTrail/GuardDuty/Config.

### A posture check the resource owner can blind

**Assumption:** a green check means the resource is not exposed. A checker learns a
bucket's exposure through read APIs that the bucket's own policy can deny.
**Signal:** a resource policy with a `Deny` on configuration-read actions, such as `*` denied
`s3:GetBucketPolicyStatus`, `s3:GetBucketPublicAccessBlock` or `s3:GetBucketAcl`. AWS fixed
Trusted Advisor's S3 permission check for these by late June 2025; the class remains for any
scanner.
**Test:** read the policy (`aws s3api
get-bucket-policy`), then ask the exposure question directly, not the checker: `aws s3 ls
s3://<bucket> --no-sign-request`.
**Proof:** anonymous access works while the client's dashboard is clean.
**Not it:** a hardening `Deny` on a bucket that grants nobody outside.
**Siblings:** CSPM roles shut out by a resource policy or SCP.

## Detective

Amazon Detective is a downstream *investigation* tool over VPC Flow Logs,
CloudTrail, and GuardDuty findings, not itself a
detection/alerting source — nothing to enumerate or evade during active
testing beyond what already applies to its three upstream data sources
(CloudTrail, VPC Flow Logs feeding CloudWatch: `references/security-detection-logging.md`;
GuardDuty: `references/security-detection-guardrails.md`).

## WAF

AWS WAF inspects HTTP(S) requests against **Web ACLs** (collections of
**Rules**/**Rule Groups**, evaluated in order, each request ending in
Allow/Block/Count/CAPTCHA/Challenge) attached to CloudFront, ALBs, API
Gateway, AppSync, Cognito, App Runner, or Verified Access. Rate-based
rules throttle by source IP over a 5-minute window (2,000-request
minimum threshold). WAF activity reports to CloudWatch
(AllowedRequests/BlockedRequests/CountedRequests/PassedRequests).

```bash
aws wafv2 list-web-acls --scope REGIONAL --region <region>
aws wafv2 get-web-acl --name <value> --id <value> --scope REGIONAL --region <region>
aws wafv2 get-web-acl-for-resource --resource-arn <arn>
aws wafv2 list-rule-groups --scope REGIONAL --region <region>
```

### Evading/tampering with WAF

> [!CAUTION]
> Same authorization bar as `references/security-detection-logging.md` sets — a disassociated or weakened Web ACL
> leaves the protected application/API exposed to every attack class the
> WAF was blocking, for every other visitor to that resource, not just
> the tester.

```bash
# Delete a rule group or Web ACL outright, or flip its default action to Allow
aws wafv2 delete-web-acl --name <value> --id <value> --lock-token <value> --scope REGIONAL --region <region>
aws wafv2 update-web-acl --name <value> --id <value> --default-action Allow={} ...

# Disassociate the Web ACL from the protected resource entirely
aws wafv2 disassociate-web-acl --resource-arn <value>

# Overwrite a trusted IP set with attacker-controlled addresses
aws wafv2 update-ip-set --name <value> --id <value> --addresses <attacker-ip>/32 --lock-token <value> --scope REGIONAL --region <region>

# Remove logging so blocked/allowed traffic stops being recorded
aws wafv2 delete-logging-configuration --resource-arn <value>

# Delete the API key backing a CAPTCHA integration (breaks the CAPTCHA, may DoS or bypass it)
aws wafv2 delete-api-key --api-key <value> --scope REGIONAL --region <region>
```

All Delete/Update operations require the resource's current **lock
token** (obtained via the matching `list`/`get` call) — fetch it first.

## Next steps

- Check the evasion permission sets (`guardduty:UpdateDetector`, `cloudtrail:StopLogging`, `wafv2:DeleteWebACL`) during IAM enum → `references/iam-enumeration.md`
- Lambda log-redirection + off-control-plane (EKS API) CloudTrail blind spots → `references/security-detection-logging.md`
- S3-KMS/KMS ransomware escalated via log tampering; CloudTrail log-bucket tampering → `references/storage-data.md`, `references/secrets-kms-persistence.md`, `references/security-detection-logging.md`
- SNS/SQS/EventBridge as alarm/stream/publishing destinations → `references/messaging-integration.md`

**Every detection-evasion state change actually made** must be recorded with
`record_cleanup(what, where, cleanup_kind="state-change", removal)`: name the
control, when it changed, and the restoration procedure. Update the returned cleanup
ID to `status="resolved"` only after reverting and verifying. Summarize residual
monitoring gaps and their evidence references in `handback.summary` (`roles/handler.md` "Hand-back").
