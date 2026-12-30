---
name: cloud-aws-methodology
description: "AWS accounts, roles and access keys: IAM and STS escalation, EC2, Lambda and EKS credentials, S3/KMS/RDS data, Cognito, Bedrock, CloudTrail and GuardDuty. Covers read-before-you-act permission enumeration (ReadOnlyAccess/SecurityAudit baselines, GetAccountAuthorizationDetails, SimulatePrincipalPolicy, forced-error confirmation), account/org/federation basics (management vs member, SCP vs RCP, ARN/trust-policy structure), cost/blast-radius sign-off guidance, reachability-driven severity framing, an IAM-first testing order, and routing to per-service deep references — IAM/STS/SSO/Cognito/Organizations privesc (iam:PassRole, trust-policy rewrite), EC2/IMDS/Lambda/ECS/EKS compute-role theft, S3/RDS/DynamoDB/SageMaker data abuse, SNS/SQS/API-Gateway/EventBridge messaging, and CloudTrail/GuardDuty/Config detection evasion. Use for ANY AWS engagement — scoping, deciding what to test after IAM recon, judging whether an action needs sign-off, or reaching a specific AWS technique (this spine routes to the reference that covers it)."
cwe: [CWE-200, CWE-269, CWE-284, CWE-287, CWE-306, CWE-522, CWE-778, CWE-918]
---

# Cloud AWS Methodology — Routing Spine & Engagement Guidance

**Operator-provisioned Python dependencies:** `boto3` are absent from the default Exegol FULL
`python3`. Check the interpreter that will run the procedure with `python3 -c "import boto3"` (or
the operator-supplied interpreter). If an import is missing, hand back the exact library and
interpreter prerequisite; workers never install it (core.md §5).

## Mandatory Prerequisite Enumeration

Before any service testing, confirm the authorized account and credential use in the
RoE. Identify the principal with `aws sts get-caller-identity`, then open
`references/iam-enumeration.md`: read accessible identity policies and trust relationships, use permission
simulation where available, and record the permission limits before any mutation. Do not expand scope because a
credential reaches another account.

A recovered credential does not require loading every service catalogue. Load
`references/compute-ec2-access.md` only for an EC2/IMDS origin or compute surface; IAM enumeration
remains the first prerequisite. The read-before-you-act rules below apply throughout.

## Reference Index

Load the required IAM prerequisite first, then only the service references relevant to the
assignment. Large catalogues are split by topic; each reference lists its companions.

| Reference | Covers |
|---|---|
| `references/iam-enumeration.md` | **Always first.** Read-only: identity, users, groups, roles, policies and trust relationships (`GetAccountAuthorizationDetails`) |
| `references/iam-enumeration-privesc.md` | Probing permissions you cannot read (forced-error confirmation, brute force), full IAM privesc catalog; a policy or guard that rests on a tag key |
| `references/iam-sts-abuse.md` | A role that trusts another account, a SaaS or a certificate, a short session given as containment, a key or role just deleted, or no credential at all: confused deputy, role chaining, Roles Anywhere, `GetFederationToken`, console sessions, unauthenticated IAM/STS enum |
| `references/federation.md` | An SSO start page, a Cognito pool ID in an app, the management account, an RCP given as the reason a public policy is safe: Identity Center, Cognito, Organizations (mgmt→member), Directory Services/WorkDocs |
| `references/secrets-kms-persistence.md` | KMS (key-policy/grant manipulation, ransomware, a bucket's `KMSMasterKeyID` that is not an ARN), Secrets Manager (rotation-Lambda hijack, mass exfil), IAM backdoor persistence |
| `references/compute-ec2-access.md` | Code or SSRF on an instance, or `ec2:RunInstances` with `PassRole`: IMDS credential theft, launch, user-data/launch-template injection |
| `references/compute-ec2-data-ssm.md` | Readable EBS/AMI snapshots, an AMI looked up by name with no owner, SSM rights: snapshot looting, ENI/EIP hijack, SSM pivot/persistence |
| `references/managed-deployment.md` | Lightsail, Elastic Beanstalk, AppRunner — managed app-deployment compute |
| `references/serverless-containers.md` | Lambda (env/secret exposure, `PassRole`+code privesc, event-source-mapping hijack, Function URL, layer backdoors) |
| `references/containers-ecs-ecr.md` | ECS, ECR — task-role theft, `ecs:ExecuteCommand`, registry supply-chain |
| `references/containers-eks.md` | EKS cluster access (`aws-auth`, access entries, IRSA trust conditions, Pod Identity associations) |
| `references/build-deploy.md` | CodeBuild, CodePipeline, CodeConnections, CloudFormation — build/deploy pipeline services |
| `references/storage-data.md` | S3 (enum, policy/ACL abuse, ransomware), EFS; a URL with `X-Amz-Signature`, `Key-Pair-Id` or a similar signed query (presigned and signed URLs); a service or CDK bucket that is missing under its guessable name |
| `references/databases.md` | RDS/Aurora, Redshift, DocumentDB, DynamoDB, ElastiCache |
| `references/analytics-ml.md` | SageMaker, Glue/Athena — analytics + ML data access, notebook/role abuse |
| `references/bedrock-agentcore.md` | Open for a role trusting `bedrock-agentcore.amazonaws.com`, an AgentCore grant or resource, a Bedrock grant or an `AWS_BEARER_TOKEN_BEDROCK`: execution-role theft, model access, agent memory and policy |
| `references/messaging-integration.md` | SNS/SQS interception/injection, EventBridge/Scheduler privesc/persistence |
| `references/api-gateway-stepfunctions.md` | An `execute-api` host or a `vpc-lattice-svcs` name: API Gateway authorizer bypass (IAM/Lambda/Cognito), VPC Lattice anonymous access; Step Functions role abuse |
| `references/streaming-mwaa.md` | Kinesis Firehose, MQ, MSK, MWAA/Airflow — streaming + managed-workflow abuse |
| `references/security-detection-logging.md` | CloudTrail, CloudWatch, Config — what each captures and how to disable/blind/evade it. **Consult before anything noisy.** |
| `references/security-detection-guardrails.md` | Control Tower, Firewall Manager, GuardDuty, Inspector — coverage, blind spots, tampering. **Consult before anything noisy.** |
| `references/security-detection-posture-edge.md` | Security Hub, Shield, Trusted Advisor, Cost Explorer, Detective, WAF — coverage and evasion; a resource policy that denies configuration reads |

## General Approach: Read Before You Swing

Every reference here assumes you already hold a credential (leaked key, assumed
role, SSRF'd instance-profile token). Establish **what it can do** cheaply, mostly
without touching anything mutable:

- **Read-only baseline.** For granted testing creds, use `arn:aws:iam::aws:policy/ReadOnlyAccess`
  (`SecurityAudit`/`job-function/ViewOnlyAccess` are alternatives) and spot-check gaps with
  targeted actions rather than assuming absence. Gap list and Access Analyzer permissions →
  `references/baseline-signoff-detail.md`.
- **Whole permission graph in one call.** `iam:GetAccountAuthorizationDetails` dumps every
  user/group/role/policy (attached + inline, with document content) read-only — feed to
  PMapper/Cloudsplaining/Blue-CloudPEASS. Commands in `references/iam-enumeration.md`.
- **Simulate before you mutate.** `iam:SimulatePrincipalPolicy` answers "would X be allowed"
  without doing X. Not authoritative for resource-based or SCP/RCP denies — confirm hop-by-hop.
- **Force a confirming error when you can't read policy** — call the action for real but
  engineered to fail *after* the authz check (bogus resource ID or `DryRun`); resource error =
  granted. **Brute-forcing unknown permissions is last resort** (noisy). Detail →
  `references/baseline-signoff-detail.md`.

Map what a credential reaches (policy read, simulation, confirming error) before spending
a mutating call, its CloudTrail record, and its bill.

## Account, Organization & Federation Basics

Before reading a trust policy, SCP/RCP or permission boundary, open
`references/account-org-federation-basics.md`. Abuse techniques →
`references/iam-enumeration-privesc.md`; SSO/Cognito/Organizations abuse → `references/federation.md`.

## AWS-Specific Engagement Guidance

AWS's main risk is uncontrolled cost and resource sprawl — no single undo.
Flag and get sign-off before running, even in scope:

- **Crypto-mining / long-running compute demos**, **mass resource creation** for
  boundary-probing, **S3 storage-class / Glacier abuse**, **cross-region resource creation** —
  per-item detail → `references/baseline-signoff-detail.md`.
- **Anything from `references/security-detection-logging.md` or `references/security-detection-guardrails.md`
  that disables/blinds logging or detection** — same sign-off category.
- **What deletes, overwrites or locks data** (a bucket emptied to take its name, S3, EBS or KMS ransomware) —
  a `destructive` gate (core.md §2). The permission, the versioning and what still writes there are proof enough.

Rule: **prove reachability with simulation or a forced-error confirmation** wherever
sufficient — cheaper and quieter than creating the key/policy/instance. Use a real,
minimal-footprint proof (smallest instance, shortest lifetime, torn down immediately) only when
simulation can't establish the finding, and say so first. Tag every created resource with the tag the
brief gives, else a random value recorded with the resource for the cleanup (never the engagement's
name), and confirm teardown at close-out — an orphaned resource is itself a finding.

## AWS-Specific Severity Framing

Baseline tiers and marginal-capability caps: `skill_ref('web-methodology', 'severity')`. The AWS delta:

- A demonstrated privesc chain to an admin-equivalent role, or to the account/Organization
  (or a management-account role, or an unscoped cross-account trust) puts the account
  and potentially reachable member accounts **within potential blast radius**, not in scope.
  Confirm explicit authorization before following discovered accounts or assets; request
  the applicable `scope` or `new-host` gate for new destinations (`roles/handler.md` "Gates and new hosts").
- **Reachability, not the raw grant, drives severity.** An over-permissioned policy on a role
  nothing can assume (no valid trust principal, unattached, or blocked by SCP/RCP/boundary) is a
  real finding (least-privilege hygiene) but not Critical — score it Medium. Reserve Critical for
  chains demonstrated reachable (or blocked only by a sign-off-gated last hop).

## Suggested Testing Order

Start with `references/iam-enumeration.md` regardless of starting credential:

1. **`references/iam-enumeration.md`, then `references/iam-enumeration-privesc.md`** — always first (STS/AssumeRole
   abuse in `references/iam-sts-abuse.md`). Build the permission graph, check direct
   IAM/STS/Identity-Center/Cognito privesc, note every role/trust/resource the identity reaches.
2. **Compute found** (EC2/Lightsail/Beanstalk/AppRunner) → `references/compute-ec2-access.md`
   (EBS/ENI/SSM in `references/compute-ec2-data-ssm.md`; Lightsail/
   Beanstalk/AppRunner specifics in `references/managed-deployment.md`). **Lambda or
   CodeBuild/CodePipeline/CloudFormation** → `references/serverless-containers.md` (build
   services in `references/build-deploy.md`). **ECS/ECR** → `references/containers-ecs-ecr.md`;
   **EKS** → `references/containers-eks.md`.
3. **Data stores found** (S3/EFS) → `references/storage-data.md`; **a signed URL** (`X-Amz-Signature` and the
   like), with or without AWS credentials → `references/storage-data.md` § Presigned and signed URLs; **RDS/Aurora/Redshift/
   DocumentDB/DynamoDB/ElastiCache** → `references/databases.md`; **SageMaker/Glue/Athena**
   → `references/analytics-ml.md`; **Bedrock/AgentCore** (grant, role, resource or API key) →
   `references/bedrock-agentcore.md`.
4. **Messaging/event infra found** (SNS/SQS/EventBridge) → `references/messaging-integration.md`;
   **API Gateway/Step Functions/VPC Lattice** → `references/api-gateway-stepfunctions.md`;
   **Kinesis/MQ/MSK/MWAA** → `references/streaming-mwaa.md`.
5. **`references/security-detection-logging.md` *before* anything noisy** (GuardDuty/Inspector in
   `references/security-detection-guardrails.md`, Security Hub/WAF in
   `references/security-detection-posture-edge.md`) — know CloudTrail/GuardDuty/
   Config/Security Hub coverage and blind spots before triggering it, not as a retrospective check.

| What is seen | The lead's question | Open |
|---|---|---|
| A permission that passes, attaches or assumes an identity | which identity above this one does it give | `references/iam-enumeration-privesc.md`, `references/iam-sts-abuse.md` |
| An instance, a function or a build project | what identity runs it, and can this one change what it runs | `references/compute-ec2-access.md`, `references/serverless-containers.md`, `references/build-deploy.md` |
| A bucket, a database or a secret this principal can read | what does it hold that the principal's task does not need | `references/storage-data.md`, `references/databases.md`, `references/secrets-kms-persistence.md` |
| An SSO start page, a Cognito pool ID or a role that trusts an outside provider | who can get a session through it | `references/federation.md` |
