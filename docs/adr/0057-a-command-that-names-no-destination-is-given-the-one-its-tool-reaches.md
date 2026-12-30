---
status: accepted
---

# The scope check gives a command that names no destination the one its tool is known to reach

`aws sts get-caller-identity` contacts Amazon, and nothing on the line says so. A check that reads only the
destinations a line names (ADR-0004) would let it pass on any engagement. Cloud credentials found on a host are worked
with exactly such commands.

## Decision

The file of a cloud client (ADR-0050) says which hosts the tool reaches on its own. It also says when that does not
hold: when an option names another endpoint, when the command only works on the machine or when it asks for help. The
check adds those hosts to the command and decides them like any contact.

## Considered options

- A rule for the workers alone: one that forgets it contacts a third party, and nothing sees it.
- No work on cloud identities: the same commands would still be typed.
- A list of cloud clients inside the check: a second place for a fact about a tool.
- The pod's gateway alone (ADR-0065): an engagement may have none, and its refusal comes once the command runs, with no
  question to the operator before it.

## Consequences

The host stands for the provider, not for an account. A scope that declares it covers every account a credential
reaches, so whether an account belongs to the client is left to the worker's instructions.

A command that only counts as reaching the provider is decided all the same, even when it asks nobody. A program that
uses a provider's library names no client and is not seen.
