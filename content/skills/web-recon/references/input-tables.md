# The input tables of a web port

A run leaves two tables for a web port, and each account a run was started as leaves its own. What something other than a
crawl names of the host stands in `known endpoints` tables beside them. Your brief names each with its hash, a run's
with its path too. Read one by column, `artifact_query(artifact="<hash>", q="state=differs")` (a column and the text it
holds; any other `q` is a substring of the line).

## inputs.tsv

One line for each origin, method, path and set of parameter names, however many ways it was seen.

| Column | What it holds |
|---|---|
| `host`, `origin` | where it was seen (`scheme://host[:port]`) |
| `method`, `path`, `params` | the request: its parameter names, comma-joined. A parameter in the path is `{name=value}`: `/orders/{p1=1}` is asked as `/orders/1`, and `p1` is the first expression a script joined into it. `cookie:<name>` is a cookie, `header:<name>` a request header, `variables.<name>` an argument of a GraphQL operation |
| `query`, `data` | the query string and the body as first seen; a form's fields stand in `params` alone. Of a script the names are kept and `1` stands for each value; `{}` is a JSON body whose names it does not show |
| `seen` | every way it was: `link`, `form`, `discovery` (the one path list), `script` (a request a script makes), `string` (a path a script only holds), `browser` (what a page asked, or what a press on it would send, once a browser ran it), `cookie` (a cookie a page set), `socket` (a WebSocket address a script holds or a page opens), or `baseline`: the reply to a path that does not exist |
| `from` | the script a `script`, `string` or `socket` was read in, the page a `browser` line was asked on |
| `status`, `length` | the reply, where one was read; of a socket the handshake's, `101` where it opened for this reader |
| `state` | `listed`; on the line of a form that holds a password field, `login`, and of one that holds a file field, `upload`; of a cookie, `token` where its value read as a signed token and `object` where it read as an object a program built; of a WebSocket, `socket`; on the line of a script the crawl cut, `read in part: a script cut at the byte limit` |

**What a page asks in a browser.** Where the crawl kept a script of the port, the run loads its pages in the pod's browser and
presses what can be pressed. Only reads leave it: a `browser` line with a `status` was sent. One with none was held back, is a
link no page of the run loaded, still waited for its turn when its page was left, or had no answer. `POST /api/orders/7/pay` with `browser` and no status is a function the page offers, with the names of its
body: a lead of the topic its question is of (`role`, `amount`, `operation`) as any input's. A page may ask other hosts of the
scope: their lines stand here under that `host`, and no run as an account sends them, since its session is this host's alone.
Not in the table: what comes after a change went through, what a typed text or a chosen file leads to, and what the pages past
the bounds ask (60 of an origin, three that differ in a number, 15 presses on each kind, `scan.crawl_seconds` in all). `loads-pages.log`
in the run's work directory says how far it came.

The scripts stand as files in the run's work directory: for `/workspace/recon/<run>/inputs.tsv`, in
`/workspace/pipelines/<run>/scripts/`, whose `index.tsv` gives the URL of each. The API descriptions the port served are
in `described/` there, kept the same way. A script written in a page is not read. The host's `scripts` fact counts what the last
run read in them asks of the host, and names the other hosts; `cut` after it says that not all was read, of a script or of the pages:
a bound was met, a request was never sent, or the port answered the browser nothing.

**A script that was cut.** The crawl keeps the first 10 MiB of a script. Ask `q="state=read in part"` before you rest on the
table: each line it gives is a script with more, whose file ends in the middle of the code. The table has what its first part
asks and nothing of the rest, so a request, a path or a key you do not find there may still be in it, and no "the scripts
name none" holds. Fetch it whole to a file under `recon/`, read that with `jsluice urls <file>`, and send what it adds by
hand: no run asks for it.

**A cookie and a header.** A cookie is one line, of the first page that set it. A `header:` name stands on the request whose
script sends it; one that carries or signs the request (`Content-Type`, `Authorization`, a CSRF token) is left out, and so is
one a script sets by `setRequestHeader`, an axios option or a variable. Neither shows a value. A probe sends each value in it
alone, and the input as it stands has neither, so a reaction may be to its presence: send a plain value beside. As an account
no cookie is probed (`not probed: stands in the session`): the account's own cookies (`role`, `cart`) are yours, by hand. A
`token` line is a lead of the topic `session-token`, an `object` line one of `serialized`, whether it reacted or not. No run
sends a header that nobody names (`X-Forwarded-For`, `X-Original-URL`, another `Host`): where a path refuses, a proxy or a
cache stands before the application or a page builds a link from its own name, record an `http-layer` lead and try them there.

**An upload and a socket.** No run sends a file or a message, at any level of the scan policy: the line is a place that is
yours, whatever a table says of it. An `upload` is one lead of the topic `upload`, the fields beside the file named in its
claim, since no run probes these either. A `socket` is one of the topic `socket`: the claim says who it opened for
(`q="state=socket"` in nobody's table and in the account's), and that its messages stand in no table. An address a script
joins of parts (`"wss://" + location.host + "/live"`) is a line only where a page opened it: search the kept scripts for
`WebSocket`, `socket.io` and `signalr` once. A form a script sends as `FormData` reads as any request of a script: look there for the file.

## known endpoints

What a document of the engagement's directory, the audit of the source code (`source/…`) or an API description or GraphQL
schema the port serves (`served/…`, or `served as <account> at /…` for one an account was served) names, one table each. Its columns
are those of `inputs.tsv` up to `from`, then `state`; `seen` is `document`, `source` or `described`. `app-react` and
`app-react-as` send its `known` lines with the listed inputs; one with no `origin` goes to each web port of the host that
answered.

| `state` | Meaning |
|---|---|
| `known` | the probes that start after the table was recorded send it |
| `upload` | its request uploads a file, which no run sends |
| `left out: over the bound` | past the table's 2,000th line |
| `left out: reads as a secret` | its text looked like one: the request is not shown |
| `left out: unreadable` | no request could be made of it, or its file did not open |
| `left out: file too large`, `left out: too many files` | a document over 4 MiB, or past the 64th |

A GraphQL schema gives a line for each query and mutation: `query` or `data` holds the smallest document that asks it,
`params` its arguments. The reactions table names the operation after the path, `/graphql#invoice`. A mutation goes under the
scan policy's `all` alone. A table with a `POST /graphql` and none of its operations served no schema:
`skill_ref('web-api', 'graphql')` says how to rebuild one. No run compares a query between accounts.

A line no reactions table lists was asked by no run: ask it by hand.

## reactions.tsv

One line with `class: base` for every input sent, then one for each value sent in a parameter (`param`). A line of a method
other than GET that reads other than `not probed` was sent, and a POST may have created an object at the target each time, an
order or an account, under `forms` already: name in your hand-back what the run may have left, by its paths.

| Column | What it holds |
|---|---|
| `class` | `base`, `quote`, `traversal`, `template`, `number`, `callback` or `mixed`: the value sent in `param` |
| `base_status`, `base_length`, `status`, `length`, `time` | the input's own reply, and the reply to the value |
| `state` | below |
| `seen` | how the input was: a word of `inputs.tsv`, `document`, `source` or `described` |

| `state` | Meaning |
|---|---|
| `read` | the input as it stands, its `base` line |
| `differs` | another status, a length outside the two readings of the input, or three times their time, and so beside the reply to another value of the parameter; or the first of values all answered alike by a server error (500 or more) that the input itself did not get |
| `echoed` | on a `mixed` line: the reply gives the value back as sent, its markup and quotes whole |
| `same` | silent to that value, or answers every value sent in the parameter so; after a `differs` with a status of 500 or more, the other values the parameter breaks on alike |
| `not probed: …` | not compared: never sent (`over the bound`; `changes state`, a method the scan policy does not send; `uploads a file` and `a socket`, sent at no level; `stands in the session`, a cookie as an account; `ends a session`; `unreadable`), or `no reply` read |
| `blocked`, `logged out` | the target refused the requests, or the session ended: every line after it |

## Judging a `differs`

A GraphQL argument of a number, a flag or an enumeration refuses any text by its type: a `differs` or an `echoed` whose reply
says so (`cannot represent`, `got invalid value`) is no reaction. One of `ID`, `String` or a scalar of the application's own is.

`differs` is arithmetic over status, length and time, and the table holds no body. Send the request again once and read
the reply before a lead. It is a reaction when the value changed what the application did: an error or a stack trace, a
result computed from it (`49` from `template`), content of another record or file, a delay that repeats. It is none
when the path answers so for any value, a server error aside, or when a second send answers as the input did.

A parameter with one `differs` of 500 or more and `same` with that status beside it breaks on every value sent: read the
error, and send a plain value of the kind the parameter holds to learn what it takes. Where the `base` line itself has a
`base_status` of 500 or more the page is broken as it stands, and an error there is no reaction to a value: a site that
answers so to everything has `read` and `same` lines alone, unless the page grows with the value.

An `echoed` line is a signal of its own, of the topic `echoed`, on an error page too, beside what the other values did: the
place gives markup back unescaped. `state=differs` does not list it: ask `state=echoed` too. A value you see come back in a
reply no `mixed` line covers is one as well. A finding or a lead at the place answers its own question alone: a second
signal there is a lead of its own, without `site`, the place in its claim.

`mixed` is a tag, the three quotes, template and format marks and a last backslash in one value, ``<z>"z'z`%}})z${{z\``.
Where it alone differs, send its characters one at a time: the one the input breaks on names the class. A refusal of it
alone is a filter's, and classic ASP.NET answers any `<` before a letter with an error of its own.

## What an input carries

Name the business object types first: each kind of record that a form, a script or a request of the tables makes or changes
(an order, a member, an invitation) and your brief's `ENVIRONMENT` lines lack is a fact of your host, `record_map` with
`object:<type>=named|<path>`. A site that only shows pages has none. The harness opens a step on each type
(`skill_ref('web-business-logic', 'operations')`), which asks who may act on one and what its values, steps and amounts let
through: once your row holds that step, mark an input of the type's routes `object:<type>`, and record for it no lead of the
topic `object-id`, `role`, `amount`, `operation` or `race`. Its reaction and its other topics are leads as any input's.

Mark every other input by the topic of `record_lead` whose question it raises whether or not it reacted: `object-id` (a slug
or an address of a record is one too), `role`, `amount`, `echoed`, `stored-shown`, `model-prompt`, `upload`, `socket`,
`session-token` or `serialized`. A function that a script asks for is in every account's table, whoever may use it: mark one
that reads as a single role's `role`. An input that raises none is marked `none`, which is no topic and records no lead. The
marks stand in a file under `evidence/`, one line an input: its method, path, parameter, its mark, and `reacted` or `silent`
or `not probed`.

## What another user's browser can be made to do

Another site's page may send a request for a signed-in user, show a page of this one in a frame, or read a reply meant for
him. The tables hold no header of a reply, but the crawl does. Print them, counted by origin and without a cookie's value,
from the run as an account where there is one (nobody's pages seldom act):

```bash
jq -r '(.request.endpoint | split("/")[:3] | join("/")) as $at
  | (.response.headers | objects | with_entries(.key |= ascii_downcase)) as $h
  | (select($h["content-type"] // "" | test("html"))
     | "framing: \($h["x-frame-options"] // ($h["content-security-policy"] // "" | scan("frame-ancestors[^;]*")) // "no header")"),
    ($h["set-cookie"] // empty | "cookies: " + gsub("(?<k>^|;)(?! *samesite=) *(?<n>[^;=]+)=[^;]*"; "\(.k) \(.n)"; "i")),
    ($h | to_entries[] | select((.key | startswith("access-control-")) or (.key == "vary" and (.value | test("origin"; "i")))) | "\(.key): \(.value)")
  | "\($at)  \(.)"' /workspace/pipelines/<run>/katana.jsonl | sort | uniq -c
```

| Kind | It is a signal when |
|---|---|
| forged request | a line of `inputs.tsv` acts for the signed-in user (a method that is not GET, or a GET that changes something), its `params` name no token (`csrf`, `xsrf`, `authenticity_token`, `__RequestVerificationToken`) and the script that asks it adds none in a header; and the session stands in a cookie whose `Set-Cookie` has `SameSite=None` or no `SameSite`. The reply to your own login sets that cookie: read its attributes there |
| framing | `framing: no header` on a page that holds such an action. A page that only shows something is none |
| cross-origin read | one GET as the account, with `Origin: https://magi.invalid`, is answered with that origin in `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials: true`. Send it once an application, to a reply that holds the account's data, and only where the crawl gives a reason: an `access-control-` or `vary` line above, or a `script` line of `inputs.tsv` whose `from` stands on another origin than its `origin` |

Each kind that shows its signal is one lead an application, of the topic `client-side`, without `site`: its claim names the
actions or pages, the most harmful first, and `saw` the header and the count. A header missing on every page is that one
lead, never one a page. A finding or a lead at one of the places answers its own question and takes none of this away. With
no signal there is no lead, and nothing is sent to look for one.

The first run as an account is where this section is read.

## access.tsv

`app-access` compares what the accounts read. An account's own requests are the links and forms its pages showed, with what
they asked in a browser, and no other account's or nobody's did. Each is asked with GET as its owner twice, as the other account and as nobody, the
first and the last of a `place`; the run of the second account holds the pair both ways. Another account is asked with
the session its newest listing was made with: a renewed one counts once `app-inputs-as` ran with it. A request some
listing names below a path that answered an account 401 or 403 goes to that account and to nobody, and has no owner.
One line a request and asker:

| Column | What it holds |
|---|---|
| `path`, `query`, `place` | the request, and its kind: `/orders/*` where the lists hold several that differ in one number or code |
| `owner`, `asker` | the session file of each, or `nobody` |
| `owner_status`, `owner_length`, `status`, `length` | the owner's reply and the asker's |

| `state` | The asker's reply |
|---|---|
| `owner's` | the owner's record whole, refused to a reader with no session |
| `anybody's` | the record whole, or the page, which a reader with no session gets too |
| `refused` | no record: another status, or the page this asker gets for a path that does not exist |
| `below a refusal` | a page below a path that refused this asker, itself refused to a reader with no session |
| `differs` | the owner's status and a part of the record or none: not judged |
| `not probed: …` | `changes state` (a function its owner alone is shown, below), `one account` (run it as a second one), `account not in use` (the asker is denied, did not log in or its session is retired: list the host under a session it may use), `owner refused` (its owner does not read it now), or a word of `reactions.tsv` |
| `blocked`, `logged out` | the target refused that account's requests, or its session ended, or the look at its page that tells so got no whole answer, or its listing holds no page a reader with no session is refused |

Read `owner's` and `below a refusal`, then `anybody's`, then `differs`. A place that reads `owner's` is one lead, of the
topic `object-id` where both accounts list the place and `role` where one does, its `saw` the line; none where the brief or
the pages give the asker's role that record. A place `below a refusal` is one of the topic `role`, unless it is the asker's
own part of a list it may not read (`/api/users/me` under `/api/users`). An `anybody's` place is one where the page is
somebody's record. Ask a `differs` line once by hand, as both accounts: a record shown in part stands there. A place whose
every line is `refused` keeps its mark and gets no lead that claims it can be read.

A `not probed: changes state` line, or `uploads a file`, is a function that its `owner`'s pages alone show: nobody else was
asked for it, and no run sends it as another. A place one account lists is one lead of the topic `role`, one that both list
with an id of their own one of `object-id`, its `saw` the line and its claim whose pages show it; none where the brief or
the pages give the other's role that function. The lead's session decides what to send, and as whom.

The table settles reading alone. A change sent to a place that was read keeps its lead, and so does an id no page linked: one
in a form's option, a hidden field or a script's reply. What an account's pages asked in the browser counts as its
own beside its links and forms.

## By hand

Where no run left a table, list the inputs with one crawl and the one list. Send longer lists with a fuzzer or spaced a second
apart: a loop of a hundred unspaced requests opens a `noise` gate, one of ten that each try another password too. Send only
values that read and change nothing.
