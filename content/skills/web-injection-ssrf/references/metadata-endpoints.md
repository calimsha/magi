# SSRF — Cloud Metadata Endpoints (inline confirmation)

Confirm **impact from a web context**: which metadata endpoint answers, under what request shape, and what the first response proves. Deep exploitation lives in the provider skills: `skill_ref('cloud-aws-methodology', 'compute-ec2-access')`, `skill_ref('cloud-azure-methodology', 'compute-vms')`, `skill_ref('cloud-gcp-methodology', 'compute-engine')`. Do not act on a stolen credential beyond reading it here; a live role assumption is the cloud skill's own sign-off decision.

Metadata reads below use HTTP GET; AWS IMDSv2 first requires a token-issuing **PUT**. `file://` cannot fetch these HTTP endpoints, so a filter blocking plain `169.254.169.254` still needs the `filter-bypass.md` catalogue (decimal/octal forms apply unchanged).

## AWS EC2 — IMDS (169.254.169.254)

**IMDSv1** (legacy, still widespread):
```http
GET http://169.254.169.254/latest/meta-data/
```
No headers needed. The directory listing names instance identity; the highest-value child paths: `/latest/meta-data/iam/security-credentials/` (instance role name), then `/<role-name>` (a JSON body with `AccessKeyId`, `SecretAccessKey`, `Token`).

**IMDSv2** (token-first): when tokens are required, metadata GETs without a valid token are refused. The **PUT response hop limit** controls whether the token response reaches a container or forwarded path; it does not block later use of a token already obtained:
```http
PUT http://169.254.169.254/latest/api/token
X-aws-ec2-metadata-token-ttl-seconds: 21600
```
Then send the returned token in `X-aws-ec2-metadata-token: <token>` on metadata GETs. Completing both steps through SSRF requires **PUT control, control of the required headers, visibility of the token response, and replay of that token on a subsequent GET from the same instance**; header control alone is insufficient for a GET-only sink. A `401` from an unauthenticated metadata GET shows reachability, not credential access.

Confirm-impact bar: a credential body read through the sink proves cloud credential exposure; severity follows the identity's demonstrated scope and privileges. An IMDSv2 `401` alone is Low/Info reachability of a mitigated endpoint unless the full token exchange and metadata read are also proven.

## Azure — IMDS (169.254.169.254)

Requires a header — plain GET returns an error:
```http
GET http://169.254.169.254/metadata/instance?api-version=2021-02-01
Metadata: true
```
Key paths: `/metadata/instance` (VM identity, tags), `/metadata/identity/oauth2/token?api-version=2018-02-01&resource=<target-resource>` (managed identity token — `resource=https://management.azure.com/` for ARM). If the SSRF can't set `Metadata: true`, record the endpoint as blocked-by-design. Azure also rejects any request carrying `X-Forwarded-For`, so a fetch routed through a proxy that adds it fails even with the right header.

## GCP — metadata server (metadata.google.internal, also 169.254.169.254)

Requires a header too:
```http
GET http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token
Metadata-Flavor: Google
```
Key paths: `/computeMetadata/v1/instance/service-accounts/` (list), then `.../default/token` (access token), `.../default/email` (identity). The response's `access_token` is a live OAuth token for the service account's scopes. Requests carrying `X-Forwarded-For` are rejected as well, so proxy-routed fetches can fail despite the header.

## Other credential endpoints worth probing once

- **ECS container credentials**: `http://169.254.170.2/v2/credentials/<uuid>` (AWS_CONTAINER_CREDENTIALS_RELATIVE_URI env var shapes the path) — task-role credentials, same Critical class.
- **GKE metadata**: same GCP server; workload-identity pods get tokens scoped to the bound service account (the annotation-based binding: `containers-methodology`).
- **DigitalOcean droplet metadata**: plain GETs to `http://169.254.169.254/metadata/v1/...`, no header; serves `user-data` (a common place for bootstrap secrets) and instance data rather than an IAM-style token. Reading `user-data` is the finding.
- **IBM Cloud VPC metadata**: disabled by default per instance; when enabled, `http://api.metadata.cloud.ibm.com` needs a token from a PUT to `/identity/v1/token` with `Metadata-Flavor: ibm`, then `Authorization: Bearer`. A GET-only sink cannot complete it, and silence from an instance with metadata disabled is not evidence of a block.
- **EKS Pod Identity**: credentials are served from the node-resident **Pod Identity Agent** at `http://169.254.170.23/v1/credentials`; the request must present the pod's projected token as its `Authorization` header (read from `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`), so only a header-controlling sink can reach it. **IRSA** has no SSRF-fetchable endpoint (the pod exchanges a projected web-identity token with STS). On EKS, node-level IMDS still applies if the hop limit allows (what an SSRF from a pod usually hits).

## Decision points

1. Sink GET-only, no header control → try AWS IMDSv1 (no header needed) and DigitalOcean (plain GET). Positive = Critical for credentials; `user-data` is judged by its content. Negative on AWS does **not** mean no metadata exposure (IMDSv2 present) — check whether any sink variant sets headers before recording a clean verdict.
2. Sink with header control (webhook header config, header-injecting fetch) → Azure and GCP are reachable if the path adds no `X-Forwarded-For`; prefer their token paths (single-step token issuance). AWS IMDSv2 and IBM additionally need PUT control and a visible token response.
3. Either way, once a credential/token body is returned, **stop and route** — do not assume roles or make authenticated cloud API calls from this skill. Record the evidence file reference (`record_cred` with an `evidence/` pointer per `rules/core.md` §8), load the provider skill, and let its read-before-you-act order take over.
