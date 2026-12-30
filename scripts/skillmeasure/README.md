# Skill-attachment measurement

A hand-run read of whether the skill material the harness delivered to a worker was later **opened** or **quoted**
(observations: neither says the guidance was applied, or that a method it names worked). For one engagement
directory it joins the delivery lines of `coordinator.log` with the worker transcripts
(`transcripts/<worker>-<session>.jsonl`) and reports, per delivery: which of the material the session opened (a
`skill_ref`/`skill_load` call of it), which of its headings (the heading lines of its file in the content
directory) the session's own text quoted, and the **next N tool calls** after the first open (or after the
delivery when it was never opened). Plain stdlib, no model, pod or ledger write; it is run by hand only, never from
`scripts/check.sh`, CI, a hook or a schedule. Its unit tests (`tests/test_skillmeasure.py`) drive it over a tiny
fixture engagement of Pi-shaped transcripts.

```bash
export PYTHONPATH=scripts/skillmeasure
uv run python -m skillmeasure engagements/labs/<slug>                 # text report, next 5 calls
uv run python -m skillmeasure engagements/labs/<slug> --next 10 --json  # machine-readable
```

## The delivery line

One line in `coordinator.log` (JSON lines) marks a delivery, written when the material reaches a session:

- `skill attachment delivered: worker:handler-ab12cd on <row>: skill_ref('windows-host-methodology', 'windows-discovery'), …
  (trigger identity=svc_mail) at 2026-12-03T…Z` — a steer's material (`coordinator/inbox.py::_note_delivery`),
  written once it reached the session: a fresh or resumed session's brief when its session is registered
  (`Memory.opened`, through the runtime's `takes_over` call), a live session's tool result when it reads the steer,
  an interrupt only once its prompt was sent (an interrupt that was not sent, or was replaced, logs nothing).

It names the worker id the transcripts are named by, the row, the material's calls, the trigger and the time, so the
join needs nothing else.

## Reading a record

A transcript line is one JSON record of Pi's session file: `{"type": "message", "timestamp": "<ISO stamp>",
"message": {"role", "content": [blocks]}}`, among records of the session itself (header, model changes) that carry
no message. The blocks of an assistant message are `text`, `thinking` and `toolCall` (`name`, `arguments`). A message
counts as later than a delivery when its record's timestamp is at or after the delivery's; when no record carries
one, all of the worker's messages count, in file order. The tool calls of the later messages are read as one ordered
stream, so a `skill_ref` followed by an `exec` in the same assistant message reports the `exec` as the next call. A
tool call opens a piece of material when it is the `skill_ref` or `skill_load` of it (the tools are served as
`mcp__magi__skill_ref` and the like). A heading counts as quoted when a line of the material's file
(`content/skills/<skill>/SKILL.md` or `references/<ref>.md`) appears in the **assistant's text** of a later message:
a tool result that echoes the file, and thinking, are not the session quoting it. `--content` is the content root
the `skills/<skill>/…` files are read under; the default is the repository's own `content/`.

## Catalogue use

Per worker session (one transcript file) the report also counts the `skill_list` and `skill_search` calls the session
made (`mcp__magi__skill_list` and the like, read from the same assistant `toolCall` blocks), with each call's time
(`HH:MM:SS` UTC, `-` when the record has none) and each search's query, then a run-level total
(`catalogue use: N skill_list and M skill_search calls in K sessions`). Sessions that made neither are not listed.
It runs with or without deliveries. With `--json` the output is an object: `deliveries` (the list it used to be),
`sessions` (`worker`, `transcript`, `skill_list` times, `skill_search` `{ts, query}`) and `totals`.

## What it does not show

- Whether the material *changed* what the session did, or a method it names worked — only that it was opened or
  quoted, and what came next.
- Material a session has without a delivery line (its stage's, which its first message carries, or what it opened on
  its own), or a steer a person gave with no material.
- Sessions whose transcript the runner never copied (`transcripts/` holds one file per kept session).

## Files

- `skillmeasure/measure.py`: the delivery-line parser, the transcript reader, the join (`measure`) and the catalogue-use count (`session_use`).
- `skillmeasure/__main__.py`: the command, the report and the exit code.
