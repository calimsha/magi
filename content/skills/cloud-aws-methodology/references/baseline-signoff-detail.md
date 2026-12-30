
# Cloud AWS Baseline, Permission-Confirmation, Sign-off & Routing Detail

Open when scoping a read-only baseline or deciding whether a proof needs cost/blast-radius sign-off.

## Read-only baseline detail

- **Read-only baseline.** For granted testing creds, use `arn:aws:iam::aws:policy/ReadOnlyAccess`
  (read to nearly every service); `SecurityAudit` and `job-function/ViewOnlyAccess` are
  alternatives. Spot-check gaps with targeted actions (`codebuild:ListProjects`,
  `config:Describe*`, `cloudformation:ListStacks`, `logs:DescribeMetricFilters`,
  `directconnect:DescribeConnections`, `dynamodb:ListTables`) rather than assuming absence.
  `ReadOnlyAccess` includes IAM Access Analyzer reads; on a narrower baseline add
  `access-analyzer:List*`/`Get*` or `IAMAccessAnalyzerReadOnlyAccess`. Tooling that
  provisions its own analyzer (Blue-CloudPEASS) also needs `iam:CreateServiceLinkedRole`
  for `access-analyzer.amazonaws.com` + `access-analyzer:CreateAnalyzer`/`DeleteAnalyzer`.

## Sign-off catalogue (cost / sprawl)

- **Crypto-mining / long-running compute demos** — launching instances/spot fleets/SageMaker/
  Batch/Fargate to *prove* a `RunInstances`/`RequestSpotInstances` privesc bills immediately
  and keeps billing until torn down.
- **Mass resource creation for boundary-probing** — spraying `CreateBucket`/`CreateFunction`/
  `CreateDBInstance` across regions; cheap individually, expensive/noisy in aggregate, can trip
  account service quotas affecting production.
- **S3 storage-class / Glacier abuse** — `RestoreObject` on large Glacier Deep Archive, or bulk
  `PutObject` into expensive classes, generates charges that surface next billing cycle.
- **Cross-region resource creation** — easy to create and forget; outlives engagements.

## Permission confirmation detail (forced error, brute force)

- **Force a confirming error when you can't read policy.** Call the action for real but
  engineered to fail *after* the authz check — a nonexistent resource ID
  (`ec2:TerminateInstances` on a bogus ID) or `DryRun`. `UnauthorizedOperation`/`AccessDenied`
  = no; a resource error (`InvalidInstanceID.NotFound`, `DryRunOperation`) = permission granted.
- **Brute-forcing unknown permissions is last resort** — `bf-aws-permissions`, `enumerate-iam`,
  `weirdAAL`, `CloudSploit`, Steampipe fire many read-only calls watching allow/deny; noisy.

## Compute / containers / build split

`references/compute-ec2-access.md` for EC2/Lightsail/Beanstalk/AppRunner,
`references/serverless-containers.md` for **Lambda only**,
`references/containers-ecs-ecr.md` and `references/containers-eks.md` for **ECS/ECR/EKS**, `references/build-deploy.md` for
**CodeBuild/CodePipeline/CodeConnections/CloudFormation**.
