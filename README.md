# MAGI

MAGI runs AI model sessions against the targets of a security assessment. The person who runs the assessment, the
**operator**, writes down what may be tested and what the result should be. MAGI plans the work, runs the tools, asks
before a risky step, has the findings reviewed, and writes the report.

It is made for security testers who work on their own Linux machine and pay for their own model access. It handles
flag hunts, pentests, external surfaces, red teams, source-code audits, OSINT and bug bounties. It is experimental, and
it serves one operator.

## What it does alone, and what it asks

One assessment is an **engagement**: a directory with its scope, its record and its documents. When the operator starts
a run, MAGI does the following without help:

- For most kinds of work it first scans a host, lists the inputs of its web ports and sends them a few test values. No
  model takes part in that.
- It starts model sessions, called **workers**, that test one target each. Their commands run in the **pod**, a
  container made for this engagement; what was taken from a target is opened beside it, in a container without a network.
- It records every result in the engagement's **ledger**, a log that is only added to. A run that was stopped goes on
  from there.
- It has each finding judged by another model session, of a different model family than the author's. If there is none, it
  asks.
- It writes the documents, and a debrief that also says what was not tested.

It stops at a **gate** when a decision is not its own to take. A gate is a question about one step, such as a change on
the target, the use of a credential it found, or a host outside the scope. How many of them reach the operator depends
on the engagement's **mode**:

| Mode | Who answers the gates |
|---|---|
| `supervised` | the operator, wherever the rules for this kind of target leave the answer open |
| `auto` | nobody: what would wait is mostly denied, and the run pauses at what only the operator can decide |
| `ctf` | the harness approves most of them itself; for disposable labs only |

The operator can steer, hold or stop the work at any time, in the browser or on the command line.

![The Overview of an invented engagement: the run's state, two questions waiting, two sessions at work, the worst findings](docs/images/overview.webp)

## Where it stops being safe

MAGI is for systems the operator is permitted to test. The scope is its only statement of that permission, and nobody
checks that it is true.

Before a worker's command runs, MAGI reads the destinations it names and refuses one the scope excludes; one the scope
does not mention is refused, or put to the operator, unless the settings or the `ctf` mode let it in (OSINT, which is to
contact nothing, has no such check). No model decides a gate. This is **not a firewall**: a destination that is encoded,
or computed while a program runs, is not seen. An engagement can set `pod.gateway: enforce`, and the pod's network then
refuses what the scope does not open; without it nothing filters that network. The checks are built against a
model's mistakes, not against a worker that sets out to get past them. Prompts and tool results go to the model's
provider, with any secret the target gave away in them.

[docs/security.md](docs/security.md) states every guarantee with its limits. Read it before the first engagement that is
not a lab.

## What it needs

- **A Linux machine** on x86-64, with Docker Engine on the machine itself, systemd and
  [`uv`](https://docs.astral.sh/uv/). Docker Desktop does not fit.
- **[Exegol](https://exegol.com)**, whose wrapper creates the pods, with an image installed. MAGI takes the image `free`
  unless `.env` or the engagement names another; the others need an Exegol subscription.
- **Model access**: an API key of Anthropic, OpenAI, Mistral or OpenCode Go, a login made in MAGI's model container, or a
  model server of your own network. Models of two families are needed for the review of findings to work as described,
  and of three for the second review of a high one. [docs/models.md](docs/models.md) covers the choice and the cost.

[docs/install.md](docs/install.md) goes from an empty machine to the web page and a tested model, and says how to update.

## The first engagement

This starts where the installation ends: the web UI is open and a model has passed its test.

**1. Create the engagement.** Open <http://127.0.0.1:8781>. Under **Needs you**, press **New engagement**. Pick **Flag
hunt** and **A lab**, give it a name, and write the scope one entry a line, such as `host 10.10.11.5`. If the lab is
reached through a VPN, add its file under **VPN config** now: it takes effect when the pod is created. **Create
engagement** makes the directory and, unless you untick it, the pod.

A lab runs in `ctf` mode unless you choose another: most gates are approved without you, and private hosts the target
leads to join the scope. Choose `supervised` for anything that is not disposable.

**2. Start it.** Press **Start** on the engagement's page. The **Overview** shows what waits for you, who is at work and
what was found. When the run has closed out, the documents are under **Findings**, **Report**, and in
`engagements/labs/<name>/`.

[docs/walkthrough.md](docs/walkthrough.md) follows a run in `supervised` mode step by step, with the questions it asks.

## Where to read next

| Document | What it answers |
|---|---|
| [docs/install.md](docs/install.md) | what the machine needs, installing, updating, going back, and what goes wrong |
| [docs/overview.md](docs/overview.md) | how a run works, and what the settings do |
| [docs/operating.md](docs/operating.md) | the daily work: commands, gates, reading a run, troubleshooting |
| [docs/engagement-files.md](docs/engagement-files.md) | scope, VPN, test accounts, and where the files are |
| [docs/models.md](docs/models.md) | models, roles, credentials and cost |
| [docs/provisioning.md](docs/provisioning.md) | tools the pod's image lacks |
| [docs/security.md](docs/security.md) | each guarantee and where it stops |
| [docs/architecture.md](docs/architecture.md) | how it is built, for a reader of the code |
| [GLOSSARY.md](GLOSSARY.md) | the terms |

## Status

One person maintains MAGI, without a promise of support. Issues are welcome; open one before a pull request, so that the
change is agreed first. [CONTRIBUTING.md](CONTRIBUTING.md) says what helps, and what may never stand in one. Report a
vulnerability in private, as [SECURITY.md](SECURITY.md) describes. The code is under the [GNU Affero General Public
License, version 3 or later](LICENSE), and [NOTICE](NOTICE) lists the works the method texts refer to.
