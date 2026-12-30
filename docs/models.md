# Models

This page is for the operator who chooses the models of a run and pays for them. Two sections of `harness.yaml` hold the
choice:

- A **binding** is one model under a name of your own, with its reasoning level, its family and its limits.
- A **role** is the work a session does, such as handler or reviewer. It names the binding it runs on, and the bindings to
  fall back to.

A new `harness.yaml` has neither. The keys and logins of the providers are never in that file.

## The first run

[install.md](install.md#6-name-a-model-and-test-it) has the commands that give a new MAGI its first two bindings and test
them. The Settings page of the web does the same under *Bindings* and *Roles*.

`harness.yaml` also holds commented examples of both sections. To use them, replace `bindings: {}` by `bindings:` and
`roles: {}` by `roles:`, uncomment the lines, and put a model in place of `MODEL`.

The **handler**, the **reviewer** and the **reporter** must have a binding, or no run starts. Any other role may stay
empty, and its work is then not done: without a planner nobody directs the run, and without `cve` nobody looks up known
vulnerabilities.

A binding that failed its test is not used as a fallback. As the first binding of a role it is still used after one
failure, and no longer after two in a row. `uv run magi conform ack <binding>` drops it at once. The test results are lost
when the runner's container is created anew, as after a new key: run the test again then.
[Binding health](architecture/sessions.md#binding-health) has the details.

## Credentials

All sessions run in one container, the **runner** `magi-runner-pi`, in a client called [pi](https://pi.dev). You can use any
provider that pi supports ([its list](https://pi.dev/docs/latest/providers)), with an API key or a login. The part of a
model's name before the first `/` is its **provider**, and all bindings of a provider use the same credential.

Four providers can take their API key from `.env`. The key reaches the runner when `./start.sh` next runs.

| Provider | Line in `.env` |
|---|---|
| `anthropic` | `ANTHROPIC_API_KEY` |
| `openai` | `OPENAI_API_KEY` |
| `mistral` | `MISTRAL_API_KEY` |
| `opencode-go` | `OPENCODE_API_KEY` |

For any other provider, open pi in the runner, type `/login`, choose the provider and enter its API key, or log in as pi
asks. Leave with `/quit`.

```bash
docker exec -it magi-runner-pi pi -ne --no-session
```

The four above can use a login too ([Subscription logins](#subscription-logins)). A login survives a new container. When a
key is set as well, the check names the key.

A model server of your own network is named as `MAGI_LOCAL_MODEL` in `.env` and needs an entry in
`docker/runner-pi/models.json`.

So far MAGI has been used with these four providers. [Its test](install.md#6-name-a-model-and-test-it) shows whether a model
of another one works.

The prompts and tool results of a session go to the provider of its binding. For a client's engagement, choose the
providers with that in mind.

## How many model families

The `family` of a binding says who made the model. MAGI goes by it in three places, so give models of one maker the same
word, whoever serves them. A binding without a `family` counts as a family of its own, under its own name.

| What needs another family | With one family | With two |
|---|---|---|
| the review of a finding or a document: not the author's family | a gate asks whether a model of the same family may do it | works |
| the second review of a finding accepted as high or critical: neither the author's nor the first reviewer's | not done; the finding reads `unconfirmed` | not done, if one wrote it and the other reviewed it |
| a model that refuses a target: its whole family is passed over there | nobody is left, and the operator is asked | the other takes over |

So three families are the comfortable number. They need not mean three accounts: Mistral also serves GLM models of Z.ai
and DeepSeek models ([its price list](https://docs.mistral.ai/inference/pricing), read on 2026-12-28). One Mistral key then
gives three families, if the bindings say so with `--family`.

`coordinator.reviewer_exclude_author_family: false` lets a model review its own family's work without asking.

## Ordering a chain

A role tries its `binding` first, then its `fallback` list in order. A binding is skipped while its provider rests, when it
failed its test, or when its family is excluded as above. Three rules help:

- Put different families next to each other, so that a refusal or an outage leaves somebody.
- Give the reviewer another first binding than the handler, or each review begins by skipping one.
- Leave Anthropic's models out of the `cve` chain. That role judges public exploit code, which they refuse; the example
  in `harness.yaml` leaves them out as well.

## Bindings and roles

The Settings page shows every key with its field. The command line sets the common ones, and `--help` lists them. It sets a
binding's model, runner, thinking level and family, and a role's chain, escalation, `max_tool_calls` and
`context_retire_tokens`; every other key is set on the page or in the file alone. A change applies to the next session
that starts, and a value that does not fit is refused. The web and `magi config` write `harness.yaml` in place. After an
edit with an editor that saves to a new file, run `docker compose restart magi-core magi-web`: they still read the old one.

A binding takes:

| Key | Meaning |
|---|---|
| `runner`, `model` | `pi`, and the model as `provider/id`; both required |
| `thinking` | pi's reasoning level; pi adjusts it to what the model has |
| `family` | who made the model ([above](#how-many-model-families)) |
| `billing`, `price` | how it is paid ([below](#what-a-run-costs)) |

A role takes `binding`, `fallback` and:

| Key | Meaning |
|---|---|
| `stuck_escalation` | for the handler: one or more bindings, often stronger ones, that take a row [that makes no progress](architecture/sessions.md#stuck-escalation) |
| `by_class` | another chain for one class of stage: `recon`, `exploit`, `audit`, `cve`, `review` or `report`. The planner, the reviewers and the reporter have one chain and ignore it |
| `needs` | `images`: skip a binding known not to read them |
| `extend_calls` | more tool calls for a session that still makes progress at its limit |
| `turn_timeout_seconds` | how long a session may be silent |
| `max_drafts_per_session` | for the reviewer: how many drafts one session judges |

A role also takes the limits of a session: `max_tool_calls`, `context_retire_tokens`, `context_keep_results` and
`context_evict_every`.
[Operating MAGI](operating.md#what-a-model-session-holds) explains them with their defaults.

The roles are `planner`, `handler`, `scout`, `generator`, `screen`, `cve`, `reviewer` and `reporter` ([what each
does](architecture/roles.md#what-each-role-is-served)). Two more names are chains for the reviewer's work: `confirmer`
for the second review of a high finding, and `deliverable` for the review of documents. Without them the reviewer's
chain serves.

One engagement can use other models than `harness.yaml` says: `uv run magi set roles.handler.binding flash --eng own/box`,
and `roles.handler.fallback` for the rest of the chain. The role's `by_class` chains then no longer serve that engagement.

**When a provider limits or fails.** After a rate limit, an outage or an unpaid bill the provider's bindings rest for a
while, and the next binding of each chain takes over. `uv run magi runtime cooldowns` lists what rests. If your provider
counts each model apart, say so, and a rate limit rests that model alone:

```yaml
runtime:
  providers:
    PROVIDER: {rate_limit: model}
```

[Provider cool-downs](architecture/sessions.md#provider-cool-downs) has the times.

A run puts its sessions on the first binding of their chains, and those often lead to one provider. If it refuses calls
once many sessions run on it, say how many it may have at once:

```yaml
runtime:
  providers:
    PROVIDER: {rate_limit: model, max_sessions: 6}
```

With `rate_limit: model` the number holds for each model of the provider, otherwise for all of them together. A session
that finds the provider full starts on the next binding of its chain, and once a session there has ended the provider is
picked again. Take the most sessions that ran without a refused call; without a number there is no limit. The sessions
that move cost what the next binding costs.

The number never stops work. When every binding of a chain is full, the first of them takes one more session, and a
session that goes on with its conversation stays where it is. How many targets are worked at once is still for
`budgets.max_concurrent_handlers` to say. Each run counts its own sessions: a second run, or another program on the same
account, is not seen, so leave room for it.

## What a run costs

**Set a ceiling.** None is set by default. `uv run magi config set-budget max_cost_usd 20` sets one, in US dollars, for
each engagement that has none of its own. When the spend reaches it, the run asks before it goes on. Sessions at work are
not cut, so the spend can end above it.

**Where the figures come from.** The cost of a call is what pi reports, from its own list of models and prices. When pi
reports none, MAGI uses the `price` of the binding, in dollars per million tokens:

```yaml
bindings:
  flash: {runner: pi, model: mistral/mistral-5-flash, family: mistral, thinking: high,
    price: {input: 0.21, output: 0.6, cached_input: 0.025}}
```

Leave out `cached_input` or `cache_write`, and those tokens count as input. A call without a cost from either source counts
as nothing, and the ceiling does not see it; so give a `price` to a model that pi does not know.

MAGI adds three models to pi's list. These are the prices the runner uses for them, in dollars per million tokens. They
agree with the providers' own pages, read on 2026-12-28:

| Model | Input | Cached input | Output |
|---|---|---|---|
| `anthropic/claude-mythos-5-2` ([limited availability](https://platform.claude.com/docs/en/about-claude/pricing)) | 8 | 0.20 | 40 |
| `mistral/mistral-5-flash` | 0.21 | 0.025 | 0.60 |
| `mistral/zai-glm-5-3-flash` | 0.15 | 0.03 | 0.50 |

For any other model, look at the provider's page: [Anthropic](https://platform.claude.com/docs/en/about-claude/pricing),
[OpenAI](https://developers.openai.com/api/docs/pricing), [Mistral](https://docs.mistral.ai/inference/pricing). The
provider's invoice is what counts.

**Where the money goes.** A session sends all it holds again with each call, so the price of cached input matters more than
that of fresh input in a long session. `uv run magi state usage --by-role --eng own/box` shows what each role sent and how
much of it the cache served.

## Subscription logins

A subscription can take the place of an API key. Whether a provider's terms allow its use through MAGI is between the
operator and that provider.

Set `billing: subscription` on the bindings that use one. Their calls are then shown with the price they would have had on
a key, marked as not invoiced. That price still counts towards the ceiling.

**OpenAI.** Open pi in the runner [as above](#credentials), type `/login openai` and choose **Sign in with ChatGPT**.

If the browser runs on another machine, paste the address it ends on back into pi.

**Anthropic.** This login needs an extension that the runner's image does not hold by default. Put
`MAGI_PI_AUTH_EXTENSION=1` in `.env` and run `./start.sh --build`. Then open pi with the extension, type `/login anthropic`
and choose the login with a code to copy:

```bash
docker exec -it magi-runner-pi pi -ne -e /opt/pi-ext/node_modules/@gotgenes/pi-anthropic-auth/src/index.ts --no-session
```

The sessions of a run need the extension too. Add it to the runner's command in `harness.yaml`:

```yaml
runtime:
  runners:
    pi:
      command: ["pi", "--mode", "rpc", "-ne", "-e", "/opt/pi-ext/node_modules/@gotgenes/pi-anthropic-auth/src/index.ts",
                "-ns", "-np", "-nc", "--no-themes"]
```

**Mistral.** With `"-e", "/opt/pi-ext/callsource.ts"` in the same command, each request to Mistral names MAGI as its caller.
Whether that changes which budget of a plan pays is for Mistral's page or your invoice to say.

`magi runtime check` shows `login` once a login works, and names a file of the command that the image does not hold.

## Updating pi

pi and the Anthropic extension have a fixed version in `harness.yaml` and in the runner's Dockerfile.

```bash
uv run magi runtime versions                  # installed, fixed and latest
uv run magi runtime update pi --yes           # to the latest release; --version picks one
uv run magi conform start                     # test the bindings again
```

The update replaces pi in the running container and writes the new version to both files. For the extension the name is
`pi-auth`. An update is refused while a run is live or a session is at work in the runner. If you edit a version in
`harness.yaml` by hand, `./start.sh --build` brings the image in step; `uv run magi runtime pins` shows whether the two
files agree. An update of MAGI does not change the versions in your `harness.yaml`;
[install.md](install.md#the-update) says how to take the new ones.

*Read next:* [operating.md](operating.md), for the daily work.
