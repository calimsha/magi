# A run, start to finish

This page follows one run in `supervised` mode, from the scope to the documents. The target is invented: `backup-box`, a
machine of the operator's own at 192.0.2.10, an address reserved for documentation. It serves a small web site and an SSH
daemon. To follow along, put a machine you may test in its place. What your run finds and asks will differ; the order of
the steps will not.

MAGI must be installed, with models that passed their test ([install.md](install.md)). Every command
is run in the checkout.

## Create the engagement

```bash
uv run magi new backup-box --work flag-hunt --owner own --scope "host 192.0.2.10" --up
```

Two choices are fixed from here on. The **kind of work** is a flag hunt: find the flags on a practice machine. The **target
owner** is `own`, the operator's own machine, which decides how careful MAGI is with it. Its default **mode** is
`supervised`: the operator answers what the run may not decide alone.

The command makes the engagement's directory, `engagements/own/backup-box/`. With `--up` it also creates the **pod**, the
Exegol container in which the commands of the run are executed. If the pod could not be created, the command says why;
correct that and run `uv run magi pod up --eng own/backup-box`.

In the web UI it is the same, as in the [README](../README.md#the-first-engagement), with **Your own** in place of **A
lab**; the pod also gets a desktop unless you untick it.

Two files in the directory are for the operator to edit:

- `engagement.yaml` holds the settings. Its scope now reads:

  ```yaml
  scope:
    in:
    - kind: host
      value: 192.0.2.10
    out: []
  ```

- `brief.md` is a template for the **brief**: what the engagement is about, in prose. Write under *Goals* what the run
  should reach, here "read the flag in /root/flag.txt". Put limits under *Rules of engagement*.

One setting is worth a thought now. Before any model works, MAGI sends test values to inputs of the web site by itself, on
a machine of the operator's own also to forms, with POST. To keep it to inputs that are read with GET:

```bash
uv run magi set roe.scan.probe safe --eng own/backup-box
```

Then check the result:

```bash
uv run magi engagement validate --eng own/backup-box
uv run magi pod status --eng own/backup-box
```

The first prints the settings in force and, on lines that begin with `!`, what would keep a run from starting. The second
shows the pod, or `no pod`.

## Start it

Press **Start** on the engagement's page, or:

```bash
uv run magi start --eng own/backup-box
```

This starts the **coordinator**, the program that drives the run. It is refused while the pod is down, and while another
run of the engagement is live. The run goes on in the background. Follow it on the **Overview** of the engagement's page,
or with `uv run magi status --eng own/backup-box`.

First the **planner**, the model that reads the run as a whole, reads the brief. It draws from it the **goals**, the
results that end the run. The run then stops for the operator: under **Needs you** stands *Confirm the goals*. Read them,
since a wrong goal sends the whole run the wrong way. Confirm them there, or with:

```bash
uv run magi approve coordinator --eng own/backup-box
```

If the planner read a target or a limit that the brief does not write out, a question about that comes first.

Next the pod checks how it reaches the target. A check that fails is put to the operator too. Then the target gets its
**row** in the **coverage**, the list of what the run has to work through. Here it has one row, `192.0.2.10`.

## The first look and the first session

MAGI looks at the host itself, before any model does. It scans the TCP ports and finds 22 and 80. On port 80 it lists the
pages and their inputs, then sends each of them a few test values, up to 200 inputs in all, and notes which answers change.

Then a **handler** starts, the model session that works the row. It reads what the first look left and goes for the flag
by the shortest way it sees. It works in **stages**, each with one objective. A stage ends with a **hand-back**, in which
the handler says what it did and what should come next.

The **Targets** tab shows the row with its state and its open questions. If the handler suspects a weakness that it has not
proved, it records a **lead**, and the lead gets a row of its own with a session of its own.

To tell a session something, press **Steer the session** beside it on the Overview, or:

```bash
uv run magi steer 192.0.2.10 "leave the SSH daemon alone" --eng own/backup-box
```

It reaches the session with its next tool result, and holds for the stage the session is in. `uv run magi order` records an
instruction that lasts.

## The scope check refuses a command

The handler asks the web server for a directory listing:

```bash
curl -si http://192.0.2.10/backup/
```

MAGI reads the destination before the command runs. It is in scope, so the command goes to the pod. The listing links to a
file on another machine, and the handler tries that:

```bash
curl -s http://198.51.100.7/manifest.json
```

Nothing in the scope covers that address. The command does not run, and the handler reads:

```text
REFUSED: out of scope (unknown destination, not declared in scope): 198.51.100.7 …
```

On the operator's own target an undeclared destination is simply refused. For a client's target the same command would
open a question to the operator. [The scope check](architecture/scope.md#decision-order) has the full order, and
[security.md](security.md) says what the check cannot see.

## The operator answers a gate

The handler thinks it needs that file, so it asks. Its request is a **gate**: a question about one step, which waits for a
decision. Other rows go on meanwhile. The card under **Needs you** is titled *Outside the scope*. It shows the target, the
handler's reason and the destination, with a field for a note and the buttons **Allow** and **Refuse**. On the command
line:

```console
$ uv run magi gates --eng own/backup-box
GATE [pending] scope 192.0.2.10 read the update manifest 198.51.100.7 serves, which the admin page links to · waits for the operator
    Destination: 198.51.100.7
$ uv run magi deny 192.0.2.10 "a third party's server, not one of mine" --eng own/backup-box
```

The answer is recorded at once, and the coordinator applies it on its next pass. A refusal lasts: the address goes under
`scope.out` in `engagement.yaml`, and no later command reaches it. **Allow** would have put it under `scope.in`. The
handler is told the decision with the note, and goes on with what it may do.

The other gates work the same way: a change on the target, a password it found, a loud scan. An answer covers what the card
lists and nothing more, with one exception: on the target of a client or a bug bounty program, a yes to a change covers the
handler's other changes there until its stage ends. [Operating MAGI](operating.md#answering-a-gate) names those that always wait for the operator.

## A finding is recorded and reviewed

In `/backup/` the handler finds a database dump that anyone can download, with the password hashes of the site's users.
That is a **finding**: one flaw with one cause. The handler writes a draft in the pod and records the finding with a
severity, here `high`, and a **proof**: which output shows it, and a line in that output. MAGI opens the output and looks
for the line. *Proof checked* in the web UI means that the line is there, not that the handler is right about what it means.

Whether it is right is for a **reviewer**, another session on a model of another family. It reads the draft and the
output. It can accept the finding, send it back for changes, or reject it. This one is accepted. The draft is copied to
`findings/` in the engagement's directory, and the **Findings** tab shows it as *Accepted*.

Because it is rated high, a second reviewer judges it too, from a third model family. The finding then reads *confirmed
by* and the name of that reviewer's binding. Without a model of a third family the finding stays accepted, and the debrief
marks it `unconfirmed`. [models.md](models.md#how-many-model-families) says how to have enough families.

## Stop, or finish

A flag hunt ends by itself once its goals are met. Here the flag is not found by evening, and the operator has seen enough.
There are two ways to end, and they differ:

- **Stop** ends the run and decides nothing else. The sessions are asked to hand back, and those still at work after five
  minutes are cut. The next **Start** goes on from there. On the command line it is
  `uv run magi stop --eng own/backup-box`.
- **Finish** says that the engagement is over as it stands. No new test starts, and MAGI writes the documents. In the
  web UI, type `/finish` into the **Planner** tab. On the command line:

```bash
uv run magi finish --eng own/backup-box --yes
```

With a run live, that run now closes out. With none, start one more; it contacts no target and only writes the documents.

## Read the result

The last part of a run is the **close-out**. A **reporter** session writes each document, and a reviewer of another family
judges it. A flag hunt has two, `analysis.md` and `writeup.md`. A document that no review could judge begins with an
`UNREVIEWED DRAFT` banner. MAGI adds `debrief.md`: how the run ended, what was not tested, what it cost.

Find them under **Findings**, **Report**, or in the engagement's directory. `uv run magi ls` shows how each engagement
stands.

Start with the debrief. [Reading a run afterwards](operating.md#reading-a-run-afterwards) says what its sections mean and
which commands show the rest. When nothing more is needed, `uv run magi archive --eng own/backup-box --yes` puts the
engagement away.

*Read next:* [the overview](overview.md) explains the same run in general, [operating.md](operating.md) covers the daily
work, and [the glossary](../GLOSSARY.md) defines the terms.
