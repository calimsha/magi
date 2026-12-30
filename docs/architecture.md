# MAGI architecture

This is the way into the contracts: what each part of MAGI promises the others, one file per part. A reader who does not
know yet what a run is starts with the [overview](overview.md).

## Reading order

Three files come first, in this order: [packages](architecture/packages.md) for the processes and how the code is
layered, [the ledger](architecture/ledger.md) for how state is kept, and [a run](architecture/run.md) for what happens
from start to exit. The others can be read alone. Each section of a contract ends with the code it describes.

## The parts

**The frame**

| File | Read it for |
|---|---|
| [Packages](architecture/packages.md) | the design's principles, the processes and containers, which package may import which |
| [The ledger](architecture/ledger.md) | events, the write path, folds and replay, versions, who may record what, findings and leads as records |
| [A run](architecture/run.md) | start-up, the passes, how a run ends, close-out, the metrics, the rules of engagement |
| [The engagement directory](architecture/engagement-directory.md) | what an engagement's folder holds, its privacy, archiving and deleting |

**The work on a target**

| File | Read it for |
|---|---|
| [A host's rows and a repository's surfaces](architecture/tracks.md) | how a target is cut into rows, which row goes next, how rows share test accounts |
| [Stages, hand-backs and progress](architecture/stages.md) | steps, the harness's first look, where a stage comes from, what holds or closes a row, dead ends |
| [Sessions](architecture/sessions.md) | a session's life and limits, the context line, fallback along a role's chain, cool-downs, the planner's session, steers |
| [Roles, helpers and tool requests](architecture/roles.md) | what each role may do, helpers, installing a missing tool, the CVE work |
| [Worker tools](architecture/worker-tools.md) | the tool registry, the checks and guards before a call runs, records and proofs, pipelines, skills |
| [Reviews and findings](architecture/reviews.md) | what makes one finding, who reviews it, revision, confirmation, the review of the documents |

**What bounds it**

| File | Read it for |
|---|---|
| [The scope check](architecture/scope.md) | scope entries, what becomes a target, what the check reads, the order it decides in |
| [Gates and modes](architecture/gates.md) | the kinds of gate, who decides them, the modes, how a gate lives and closes |
| [Pods and Docker access](architecture/pods.md) | creating and removing a pod, the settings refused for the host's safety, who may call Docker |
| [The host agent](architecture/host-agent.md) | the service on the host, who reaches it, what it may do |

**What the operator uses**

| File | Read it for |
|---|---|
| [Operator commands and the console](architecture/operator.md) | the one command registry behind the web and the command line, the planner's thread and its cards |
| [The web interface](architecture/web.md) | the client and its API, access, the audit, the terminal and desktop |
| [Host-side tooling](architecture/tooling.md) | the repository's checks, the test sandbox, the tools run by hand, how two groups of runs are compared |

## Elsewhere

| Question | Document |
|---|---|
| What does MAGI's security rest on, and where does it stop? | [security](security.md) |
| How should a run go, and what checks it? | [run properties](run-properties.md) |
| What does a word mean? | [glossary](../GLOSSARY.md) |
| Why was it decided so? | [decisions](adr/) |
| How is it installed? | [README](../README.md) |
| How is it used day to day? | [operating](operating.md), [engagement files](engagement-files.md) |
| How are models and tools set up? | [models](models.md), [provisioning](provisioning.md) |
| What does one run look like? | [walkthrough](walkthrough.md) |
