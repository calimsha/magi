---
status: accepted
---

# The web UI is a client over the registry's API

The operator acts from the web, the console and the command line. Whether an act is available, whether it needs a
confirmation and how it is audited must not depend on which of the three he uses.

## Decision

The web surface is a Vue single-page client over a JSON API of the same FastAPI application. Its reads are JSON
resources. An act on the engagement or on the host is a command of the registry, posted to the API and run through the
same `execute` that the console and the CLI use.

A few acts are no command: the raw editors of `engagement.yaml` and `brief.md`, the harness settings, the planner's
thread and the terminals into a pod or a runner. Each has a route of its own.

Changes arrive on a stream of server-sent events that names what moved, and the client fetches those resources again.

The client is built from source when the image is built, and nothing built is committed.

## Considered options

- Pages rendered by the server and refreshed in fragments: each tab polls on its own, and the page stays a set of
  parts.
- A client with mutation routes of its own: availability and confirmation would have a second home beside `execute`.
- A client over the registry API: chosen.

## Consequences

An act added to the registry needs no route of its own. The security properties of the web are held on the API by
`pytest`, and no test drives a browser. The server renders the sign-in page alone, which has to answer without a
session.

The client uses the operator's words for the ledger's values, held in one file, `src/magi/web/words.json`.

`docs/architecture/web.md` tells the stream, the build and the colour schemes.
