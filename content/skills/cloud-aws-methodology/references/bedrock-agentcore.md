
# Cloud AWS Bedrock — AgentCore and Model Access

Scope/ROE and severity caveats: see `cloud-aws-methodology`. File-specific: a session on a
runtime, interpreter or browser runs billable compute, and creating one leaves a resource: keep a
proof to one short session and stop it; create only with sign-off. Check an API's current shape
in the AWS docs.

AgentCore is Bedrock's managed agent platform: **Runtime** (per-session microVMs, with a
**Command Shell**), **Gateway** (proxies agent→tool calls), **Identity** (agent roles, OAuth),
**Memory** (short- and long-term), **Code Interpreter**, **Browser**, a Cedar **Policy** engine at
the Gateway, and Evaluations.

## An agent's execution role is reached through the data plane

**Assumption:** the role a runtime, interpreter or browser runs as is reachable only
through the agent, its model and the Gateway policy. A principal allowed to start and invoke a
session runs its own code in the microVM and reads the role from the metadata service
(`169.254.169.254`, token by `PUT /latest/api/token`).

**Signal:** roles trusting `bedrock-agentcore.amazonaws.com`; identity policies granting the
actions below.

**Where:** `aws bedrock-agentcore-control`: `list-code-interpreters`,
`list-agent-runtimes`, `list-browsers`, then each one's `get-…` for its execution role and, for a
runtime, its inbound authorizer.

**Test**, existing resources first: they need no `iam:PassRole`. Rights are
`bedrock-agentcore:` actions.

| Path | Rights | How |
|---|---|---|
| Code Interpreter | `StartCodeInterpreterSession`, `InvokeCodeInterpreter` | boto3 client `bedrock-agentcore`: `start_code_interpreter_session(codeInterpreterIdentifier=ID)`, then `invoke_code_interpreter(codeInterpreterIdentifier=ID, sessionId=…, name='executeCommand', arguments={'command': CMD})` |
| Runtime command | `InvokeAgentRuntimeCommand` | boto3 `invoke_agent_runtime_command(agentRuntimeArn=…, runtimeSessionId=<uuid>, body={'command': …, 'timeout': 30})`; no CLI subcommand |
| Command Shell (runtimes deployed after 5 June 2026) | `InvokeAgentRuntimeCommandShell` | SigV4-signed WebSocket `wss://bedrock-agentcore.<region>.amazonaws.com/runtimes/<url-encoded ARN>/ws/shells` (service name `bedrock-agentcore`); optional header `X-Amzn-Bedrock-AgentCore-Runtime-Session-Id` of 33+ characters; binary frames, a persistent shell |
| Browser | `StartBrowserSession`, `ConnectBrowserAutomationStream` | SigV4-sign the returned automation stream, drive it over CDP, intercept requests to the metadata address to send the `PUT` and the token header |

`CMD`, which lists only the role name:

```bash
T=$(curl -s -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60')
curl -s -H "X-aws-ec2-metadata-token: $T" http://169.254.169.254/latest/meta-data/iam/security-credentials/
```

With `iam:PassRole` and the matching create action (`CreateCodeInterpreter`,
`CreateAgentRuntime`, `CreateBrowser`), any role that trusts the service becomes reachable the
same way, e.g. `create-code-interpreter --name <tag> --network-configuration
'{"networkMode":"SANDBOX"}' --execution-role-arn <role>`.

**Proof:** the role name comes back from inside the microVM. Fetching its keys
(`…/security-credentials/<name>`) and `sts get-caller-identity` with them is the full proof: with
sign-off, since the keys are a live secret.
**Not it:** a role that does not trust the service
cannot be passed; a runtime whose inbound authorizer is a JWT refuses a SigV4 caller on the
command paths and takes its authorizer's bearer token, so IAM rights alone do not reach it.
**Detection:** these calls from principals that are not the application.
**Siblings:** EC2, ECS, EKS and Lambda role theft.

## Model access is a credential's own value

**Assumption:** a leaked key is worth what its IAM listing shows, and
`get-caller-identity` finishes its triage. Stolen keys are tested for Bedrock model access, which
bills the owner.

**Signal:** `AWS_BEARER_TOKEN_BEDROCK` (a Bedrock API key; CLI and SDKs read that variable) in
env files, CI variables or code; a key with `bedrock:*` grants. A long-term API key is an IAM
service-specific credential of its user, apart from the access keys:
`aws iam list-service-specific-credentials --user-name <u> --service-name bedrock.amazonaws.com`.

**Test**, read-only per region: `aws bedrock list-foundation-models`,
`aws bedrock list-inference-profiles`. One completion bills the account, so only with sign-off:

```bash
aws bedrock-runtime converse --region <r> --model-id <id> \
  --messages '[{"role":"user","content":[{"text":"ping"}]}]' --inference-config maxTokens=4
```

`Converse` is authorized by `bedrock:InvokeModel`, plus `bedrock:CallWithBearerToken` when the
caller is an API key.

**Proof:** a completion returns.
**Not it:** a denied listing does not rule out invoking a known model ID; an Anthropic "submit use case
details" 404 is account onboarding, not an IAM denial.
**Detection:** listings across regions then a few-token call from a new network.

## Agent behaviour and policy

- **IAM privesc (intra-org)** — check agent roles and **Identity** configuration for wildcard
  trust or admin-adjacent policies, and whether one agent's execution role reaches resources of
  other agents.
- **Long-term memory poisoning → cross-session persistence** — indirect prompt injection
  manipulates the session **summarization** that writes to long-term memory; what the agent loads
  back then steers later sessions with no further attacker access.
  Shown on Bedrock Agents without a guardrail; on AgentCore, test it.
  The finding is an application that checks neither what it writes nor what it reads back. Test:
  inject, end session, reopen, observe.
- **Code Interpreter egress** — probe what a session can reach. Sandbox mode is documented as
  limited to AWS services such as S3, yet
  public DNS names resolved from it
  when tested: look up one name you own. Memory is sanitized at session termination, so
  live-session extraction is the window.
- **Cedar Policy blind spots** — the Gateway policy layer decides on the caller, the tool and its
  input parameters (a Dogwood policy also on the session's history or a guardrail score), not on
  *why*: a prompt-injected instruction driving a **permitted** call toward an unintended purpose
  (exfil via an allowed search tool, delete via an allowed DB write) passes unless a rule tests for it.
  Pair Gateway policy review with behavioral testing; never report "Cedar policy enforced" as
  covering injection.
- **Prompt-injection surface order** — user input, agent-constructed tool input, tool output, agent
  response. A guardrail set on a `Converse` call reads the first and the last, and
  neither tool arguments nor tool results:
  concentrate injection tests on the third (retrieved web, mail or document content).

## Next steps

- SageMaker and Glue/Athena execution roles → `references/analytics-ml.md`
- PassRole launch catalogue → `references/iam-enumeration-privesc.md` § `iam:PassRole` + service confused-deputy
