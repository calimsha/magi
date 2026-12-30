# Telemetry Past the Sign-In — Graph, AI Applications, Model Calls

Sign-in and control-plane logs record that an identity got in and what it changed in the platform. What it then read
through an API, asked an assistant, or sent to a model is recorded elsewhere, and each of these sources is off,
partial or separately licensed until someone configures it. Read the setting before writing a rule: where it is off the
verdict is `no-telemetry` (`references/attack-telemetry.md` § The coverage matrix). Turning one on changes the client's
tenant or account and is the owner's action.

## Microsoft Graph activity

**Assumption:** Entra sign-in logs show what a stolen token did.
**Signal:** token theft or adversary-in-the-middle where the sign-in looks legitimate and mailbox, SharePoint or Teams
data was read.
**Where:** table `MicrosoftGraphActivityLogs`, present only after a diagnostic setting sends it (Entra ID P1/P2, an
Azure subscription, a security administrator to configure). Fields: `SignInActivityId`, `AppId`,
`ServicePrincipalId`, `IPAddress`, `UserAgent`, `RequestMethod`, `RequestUri`, `ResponseStatusCode`, `Scopes`,
`Roles`.
**Test (read access to the workspace; run it first on one sign-in you know):**

```kusto
let signins = union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs, AADServicePrincipalSignInLogs, AADManagedIdentitySignInLogs
| where TimeGenerated > ago(9d)
| project UniqueTokenIdentifier, SignInIP=IPAddress
| distinct UniqueTokenIdentifier, SignInIP;
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(7d) and isnotempty(SignInActivityId)
| summarize Calls=count(), Agents=make_set(UserAgent, 10) by SignInActivityId, UserId, AppId, IPAddress
| join kind=inner signins on $left.SignInActivityId == $right.UniqueTokenIdentifier
| where IPAddress != SignInIP
```

`SignInActivityId` and `UniqueTokenIdentifier` name the same token: the join gives the sign-in that issued it.
**Proof:** a token used from an address its sign-in did not come from.
**Not it:** a server-side application that calls Graph with its users' tokens (every user then shows the application's
address), an egress pool, dual-stack or a mobile network changing address. Most events arrive within 30 minutes, some
only after up to two hours. Some Microsoft applications' calls have no matching sign-in row, and this join drops them:
count them apart.

## Copilot and AI applications

**Assumption:** what an assistant opened to answer a user leaves no trace in the tenant.
**Signal:** a data-loss alert on assistant output, suspected indirect prompt injection, or a question of who reached a
labelled file.
**Where:** Purview Audit, record types `CopilotInteraction` (Microsoft's own apps), `ConnectedAIAppInteraction`
(custom or third-party agents deployed and registered in the organisation) and `AIAppInteraction` (other third-party
applications). Read `AppHost`, `AppIdentity`,
`AccessedResources[]` (name, site, sensitivity label, `XPIADetected`, `PolicyDetails`), `Messages[]` (`IsPrompt`,
`JailbreakDetected`) and `ModelTransparencyDetails`.
**Test (`Audit Reader` role group):** search by record type, export, and filter offline for labelled resources and the two
detection flags.
**Proof:** an interaction of that user reached that resource, and whether injection or jailbreak was flagged.
**Not it:** an empty result for third-party AI, which is logged only under pay-as-you-go billing (180-day retention), as are
some of the connected agents. The records identify messages without the text of the prompt or the answer: that is asked
for through eDiscovery or Purview's AI activity explorer, by the owner.

## Model invocation (Amazon Bedrock)

**Assumption:** CloudTrail records the model call, so prompts can be recovered.
**Signal:** "who sent what to the model", a suspected stolen key spending tokens, an application handling regulated
data.
**Where:** model invocation logging, disabled by default, to CloudWatch Logs or S3. Records carry `identity.arn`,
`modelId`, `operation`, `requestId` and token counts; large or binary bodies are S3 objects.
**Test (read-only):** `aws bedrock get-model-invocation-logging-configuration --region <r>`, per region in use. Then
find one known call at the destination.
**Proof:** no configuration means Bedrock kept no prompt or response in that Region (the application or a gateway in
front of it may have). With one, check the delivery flags: audio and video are off unless set.
**Not it:** coverage of every endpoint. Only `bedrock-runtime` calls are captured, not `bedrock-mantle`. CloudTrail still
shows who called `InvokeModel` or `Converse`, without content; agent and bidirectional-stream calls are data events, which
a trail records only when told to.

## Completion

Each source relevant to the behaviour has its setting read (on, off, partial), its retention and ingestion delay
written beside the matrix row, and one known event shown at the destination before an absence is read.
