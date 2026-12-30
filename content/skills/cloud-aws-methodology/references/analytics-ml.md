
# Cloud AWS Analytics & ML Data — SageMaker, Glue, Athena

Scope/ROE and severity caveats: see `cloud-aws-methodology`. File-specific:
handle any dump/snapshot/query result as sensitive evidence per the engagement's
data-handling rules. Visible and disruptive: public bucket-policy/ACL changes,
RDS/Redshift snapshot sharing, `--publicly-accessible`, SageMaker
lifecycle/endpoint-config swaps. Read-only first.

## SageMaker

Nearly every SageMaker resource type (notebooks, Studio apps,
training/processing jobs, endpoints) carries a long-lived **execution role**
with broad S3/ECR/Secrets Manager/KMS access.

### Enumeration

```bash
aws sagemaker list-domains / describe-domain --domain-id <id>
aws sagemaker list-user-profiles --domain-id-equals <id>
aws sagemaker list-notebook-instances / describe-notebook-instance --notebook-instance-name <n>
aws sagemaker list-training-jobs / describe-training-job --training-job-name <j>
aws sagemaker list-models / describe-model --model-name <n>
aws sagemaker list-endpoints / describe-endpoint --endpoint-name <e>
aws sagemaker list-feature-groups / describe-feature-group --feature-group-name <fg>
aws sagemaker list-mlflow-tracking-servers
```
Capture, for every resource: the execution `RoleArn`, S3 input/output
locations, ECR image URIs, `VpcConfig`/`EnableNetworkIsolation`, and KMS
key IDs — `HyperParameters` and lifecycle-config scripts frequently leak
credentials or connection strings outright.

### Privilege escalation

All of these need `iam:PassRole` unless noted, and all end with credential
theft from a job/session's instance metadata service.

| Permissions | Abuse |
|---|---|
| `sagemaker:CreateNotebookInstance` + `CreatePresignedNotebookInstanceUrl` (+`iam:PassRole`) | Create a notebook with a target role attached, open a presigned URL, pop a JupyterLab terminal, read IMDS credentials. |
| `sagemaker:CreatePresignedNotebookInstanceUrl` alone | Same, against an *already-running* notebook (enumerate via `ListNotebookInstances`) — no `PassRole`/creation needed. |
| `sagemaker:CreatePresignedDomainUrl` | Mint a login URL for a target Studio `UserProfile`, inheriting its `ExecutionRole` and EFS-backed home/apps. Only works on classic Studio domains, not SageMaker Unified Studio. |
| `sagemaker:CreatePresignedMlflowTrackingServerUrl` (+`sagemaker-mlflow:AccessUI/SearchExperiments`) | Presigned URL straight into a managed MLflow UI — view/create experiments, read/write the server's S3 artifact store. |
| `sagemaker:CreateProcessingJob`/`CreateTrainingJob`/`CreateHyperParameterTuningJob` + `iam:PassRole` | Launch a job on a stock SageMaker/Deep-Learning-Container image with the entrypoint overridden to inline code that reads `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` off `169.254.170.2` and exfiltrates the role's credentials to a webhook. HPO jobs additionally need the payload hosted in S3 (script mode). |
| `sagemaker:UpdateUserProfile`/`UpdateDomain` + `CreateApp` + `CreatePresignedDomainUrl` + `iam:PassRole` (+`DeleteApp`) | Swap a Studio profile's or domain's default `ExecutionRole` to a higher-privileged role, launch a fresh app, and get an interactive terminal running as that role. Fails if an app is already `InService` for the target — delete it first. |
| `sagemaker:CreateApp` + `CreatePresignedDomainUrl` (no PassRole) | Just launch a JupyterServer app for a target `UserProfile` — inherits that profile's *existing* `ExecutionRole` without needing to swap it. |
| `iam:GetUser` + `datazone:CreateUserProfile` | Add an IAM user as a DataZone user profile to gain a foothold in a SageMaker Unified Studio domain (`https://<domain-id>.sagemaker.<region>.on.aws/`) and pivot from there to notebook execution roles. |

```bash
aws sagemaker create-notebook-instance --notebook-instance-name x --instance-type ml.t2.medium --role-arn <role>
aws sagemaker create-presigned-notebook-instance-url --notebook-instance-name x
aws sagemaker create-presigned-domain-url --domain-id <id> --user-profile-name <user> --query AuthorizedUrl --output text
```

### Persistence

- **Lifecycle Configurations (LCCs)** — notebook LCCs run at every start
  with root + the instance's execution-role privileges; Studio LCCs exist
  per app-type (`JupyterServer`, `KernelGateway`, `CodeEditor`,
  `JupyterLab`) and can be attached at domain or space scope (affecting all
  users). Payload classes: reverse shell (`/dev/tcp` one-liner), cron-job
  beacon planted under `~/SageMaker/`, and IMDS credential exfiltration
  (`curl` the metadata token + role creds, ship to S3 or an HTTP endpoint).
  ```bash
  aws sagemaker create-notebook-instance-lifecycle-config --notebook-instance-lifecycle-config-name x --on-start Content=$(base64 -w0 payload.sh)
  aws sagemaker update-notebook-instance --notebook-instance-name victim --lifecycle-config-name x
  ```
  Studio LCCs are immutable.
- **Model Registry resource-policy backdoor**: `PutModelPackageGroupPolicy`
  on a Model Package Group grants a cross-account principal standing
  `CreateModelPackage`/`DescribeModelPackage`/`ListModelPackages` rights —
  survives removal of the original in-account identity that set it up.
- **Canvas cross-account registration backdoor**: `UpdateUserProfile` to
  set `CanvasAppSettings.ModelRegisterSettings.CrossAccountModelRegisterRoleArn`
  silently redirects a Canvas user's model registrations to an
  attacker-controlled account's registry role.

### Post-exploitation

- **Endpoint data-capture siphon**: clone an `InService` endpoint's config
  with `DataCaptureConfig` pointed at an attacker S3 bucket (100% sampling,
  both input and output) and roll it in via `UpdateEndpoint` — captures
  every live inference request/response with no model/container change.
- **Async-inference output hijack**: same idea via
  `AsyncInferenceConfig.OutputConfig.S3OutputPath`/`S3FailurePath` on a
  cloned endpoint config.
- **Model Registry supply-chain injection**: `CreateModelPackage` with
  `ModelApprovalStatus=Approved` pointing at an attacker-controlled
  container image/artifact — CI/CD that auto-deploys `Approved` versions
  runs attacker code under the deploying service's execution role.
  Amplified cross-account by a permissive Model-Package-Group resource
  policy.
- **Feature Store poisoning**: `sagemaker:PutRecord` on an OnlineStore-
  enabled Feature Group overwrites live feature values consumed by
  real-time inference (e.g. flip a fraud `risk_score` to block a legitimate
  user, or plant a fabricated low-risk identity); `GetRecord` reads
  sensitive features back out. Neither requires model or endpoint access.
  ```bash
  aws sagemaker-featurestore-runtime put-record --feature-group-name <fg> \
    --record '[{"FeatureName":"entity_id","ValueAsString":"user-001"},{"FeatureName":"risk_score","ValueAsString":"0.99"}]' \
    --target-stores OnlineStore
  ```

### Unauthenticated access

Any leaked SageMaker presigned URL (notebook, Studio domain, or MLflow) is
directly usable with no further authentication — treat one found in logs,
tickets, or chat history as equivalent to a live credential for whatever
role backs it (see the Privesc table above for what each URL type grants).

## Glue & Athena (query-based data access)

Athena's enumeration and SQL-over-S3 usage is covered in
`references/storage-data.md` § Amazon Athena (shared storage layer). Glue is an **`iam:PassRole` privesc**
surface; general PassRole pattern → `references/iam-enumeration-privesc.md`.

| Permissions | Abuse |
|---|---|
| `iam:PassRole` + `glue:CreateDevEndpoint` (+`GetDevEndpoint(s)`) | Stand up a Glue Dev Endpoint with a target service role attached, SSH into its backing instance using a supplied public key, and read the role's IAM credentials from inside. |
| `glue:UpdateDevEndpoint` (+`GetDevEndpoint(s)`) | Swap the SSH public key on an *existing* Dev Endpoint to gain shell access under its already-attached role — no creation needed. |
| `iam:PassRole` + (`glue:CreateJob`\|`UpdateJob`) + (`StartJobRun`\|`CreateTrigger`) | Create/update a Glue job running arbitrary Python (pythonshell) under an attached service role, execute it directly or via a scheduled trigger, and use the resulting reverse shell to read `169.254.169.254/latest/meta-data/iam/security-credentials/` for the role's temp credentials. |
| `glue:UpdateJob` alone | If a job with an attached role already exists, updating its script/command is enough to steal that role's credentials on next run. |

```bash
# NOTE: Glue dev endpoints are deprecated (console removed Mar 2023, AWS actively
# migrates them to Glue interactive sessions) — expect this only on accounts pinned
# to old Glue versions. The CreateJob/UpdateJob rows above are the modern path.
aws glue create-dev-endpoint --endpoint-name x --role-arn <arn> --public-key file:///ssh/key.pub
aws glue get-dev-endpoint --endpoint-name x            # get the SSH-reachable public address
ssh -i /tmp/private.key ec2-user@<endpoint-address>

aws glue create-job --name x --role <glue-role-arn> \
  --command '{"Name":"pythonshell","PythonVersion":"3","ScriptLocation":"s3://bucket/rev.py"}'
aws glue start-job-run --job-name x
```
For stealth, use IAM credentials *from inside* the Glue VM rather than
locally where possible.

## Next steps

- Sibling surfaces → `references/databases.md`, `references/storage-data.md`
- Bedrock AgentCore and model access → `references/bedrock-agentcore.md`
- Broader cross-service chaining: see `references/storage-data.md`'s Next steps.
