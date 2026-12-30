---
status: accepted
---

# `content/` is bind-mounted into the running containers, not built into the image

The prompts, rules and skills are edited far more often than the code, and often while a run is on. A rebuild
recreates the container the coordinator lives in, which ends its run.

## Decision

`magi-core` and `magi-web` mount the checkout's `content/` read-only, and the image holds none of it. An edited
prompt, rule or skill reaches the next session of a running coordinator with no rebuild.

Two kinds of files are read once per process and take a restart: the profiles of a kind of work or a target owner, and
the pipelines. A kind of work's checklists and facets are read again while the run goes on.

## Considered options

- `content/` built into the image beside the code: a prompt could never run ahead of the code it names, but every edit
  would end a live run.
- A bind mount: chosen.

## Consequences

Content can run ahead of its code. A prompt that names a new tool argument or a new gate, and a pipeline that names a new
program, therefore land in the commit that deploys the code, and stay out of the checkout while a run is live. The tests
hold the content against the checkout's code, not against the image that is running.

An edit may leave a file that no longer reads. The coordinator checks the rules, the role prompts, the checklists and
the tables when it starts and again when one of them changes, and it stops the run on a fault. It does not check
skills and pipelines so.
