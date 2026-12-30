---
status: accepted
---

# A line of the inputs says where a value stands, and what no run sends

The unit of a web test is the input, one line of a table that a listing writes and a probe reads. Some inputs do not fit a
request that is sent again with another value: a file has to be judged by where it lands, and a WebSocket has messages that
no listing holds.

## Decision

**The table takes every kind of input.** There is no second table, no other pipeline and no step of its own for a kind.

**A name says where its value stands.** `cookie:<name>` is a cookie, `header:<name>` a request header, `variables.<name>` an argument of the
GraphQL operation its line asks; any other name stands in the path, the query or the body. A `:` that a target writes in a name is percent-encoded, so the spelling is the
harness's alone.

**Only what the application names is probed.** A cookie is one line, of the first page that set it. A header stands on the
request whose script sends it, unless it carries that request or signs it. The input as it stands is sent with neither, so
the other parameters are probed as they were. An account's cookies are its session and are not probed.

**A GraphQL schema is read as an API description.** Each query and mutation is a line, with the smallest document that asks
it. A query goes by the method that gave the schema. A mutation is sent under `all` alone, whatever names it.

**The schema may be asked by POST.** Where GET gives none, the listing sends one fixed query by POST to that endpoint, once.
It is a usual path or one the listing found, and the policy's `probe` is not `off`. Nothing else the listing sends is a POST.

**A line's `state` says what is sent nothing.** `upload` is a request that carries a file, `socket` a WebSocket. The probe
reads the word and sends neither at any level of the scan policy. Its table then says `not probed` and why, so what a run
leaves is counted under "Not tested".

**No run uploads a file.** A form, a description or a document may name the upload. A session decides what to send.

**A socket is opened and no more.** The listing asks each address a script holds whole for its handshake, with GET, and
writes down the status.

## Considered options

- A list of usual headers sent to each path that refuses: it would find a proxy trusted too far, and be the one test that no
  signal started. The page of the tables gives it to a session.
- The session file's cookie line rewritten for each value: an account's own cookies would be probed, and a pipeline would
  read and copy a session.
- A script's header sent with every request of its line: a value the application does not know can refuse them all, and the
  other parameters of the line would be probed behind that refusal.
- The schema by GET alone: a server that answers POST alone would keep one line for all its operations, and most do.
- Mutations under `forms`, since a page sends them by POST: a run would create and delete records with neutral values.
- One harmless text file under `all`: the table would say `accepted` or `refused` before a session starts, and every run
  would leave files on the target that nothing removes.
- An upload form sent with its fields empty, as any form: it tests nothing and reads as probed.
- One step a web port that asks a session for all such inputs: it costs turns on every port, with or without any of them,
  and "Not tested" would name a port and no input.
- A list of usual socket paths: a handshake at a path no script names has no signal that started it.

## Consequences

Where the schema is refused, the endpoint keeps its one line and a session rebuilds what it can. A large schema fills a
run's 200 inputs, and the rest reads `over the bound`. An argument of a number or an enumeration is refused by its type,
which reads as `differs`.

A cookie is probed on one page alone. A reaction to a header may be to its presence, which the session tells apart.

The fields that stand beside a file are not probed. A socket whose address a script joins of parts is not found, and the
page of the tables sends the session to the scripts.

`docs/architecture/scope.md` tells what the listing and the probe send.
