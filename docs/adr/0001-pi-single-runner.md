# pi is the single runner

A binding, one model at one provider, is driven through a program that runs the model's loop: the *runner*. Each
runner MAGI supports brings an image, a way of naming tools, a sign-in to check and an update to follow.

## Decision

MAGI drives every binding through one runner, upstream pi, over its RPC mode. The coordinator, the skills and the role
prompts hold what MAGI knows. The runner gives a provider client, an agent loop, an MCP client and the persistence of
a session. MAGI adds an extension of its own for what must happen inside the loop, such as refusing a foreign tool.

## Considered options

- Several agent CLIs behind one common protocol: an image, a tool-name shape, a sign-in check and an update recipe for
  each, and a separate way in each to keep the workers to MAGI's tools.
- omp: a large set of features to switch off, and a fast pace of releases.
- pi: chosen, a small client whose built-in tools a launch flag turns off.

## Consequences

An Anthropic binding runs on an API key, or on the operator's Claude subscription through a third-party extension. The
runner image holds the extension only when it was built for it, and sessions load it only when the runner's command
names it. Anthropic may refuse that use of a subscription at any time. A binding on an API key does not depend on the
extension.

Tool isolation rests on three things: pi's launch flags, MAGI's extension, which refuses any tool that is not the
hub's, and a conformance check of the bindings. A binding nobody has checked is still used.
`docs/architecture/worker-tools.md` tells them.
