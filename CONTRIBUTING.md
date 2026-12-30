# Contributing to MAGI

**Nothing of a client's goes into this repository.** MAGI holds what its operators find out about other people's systems:
names, addresses, findings, credentials. None of it may stand in an issue, a pull request, a log, a screenshot, a commit
or a test, not even shortened or half masked, because what was once public stays public. Show a problem on an engagement
made up for it. Its addresses come from `192.0.2.0/24`, `198.51.100.0/24` or `203.0.113.0/24`, its names from
`example.com` or `.test`, and its secrets are invented. A problem that shows only on a real engagement is described in
words.

## What helps

One person maintains MAGI, and a change costs him more time to judge than to write. These help most:

- a fault, reported with the commit, the command and what came of it, so that it can be seen again;
- a sentence of the documents that is not true of the code;
- a command line of ordinary work that the scope check reads wrongly;
- a correction of a method text under `content/skills/`, with the source it rests on.

Open an issue before a pull request, so that the change is agreed first. A large change that nobody asked for, a change
of style alone, a second way to do what MAGI already does, and support for another agent program or pod image are likely
to be declined.

A weakness of MAGI's own security is not reported in an issue. [SECURITY.md](SECURITY.md) says how it is done in private.

## Setting up a checkout

The checks need neither Docker nor Exegol nor a model. They need Linux, [`uv`](https://docs.astral.sh/uv/), Node 26 and
bubblewrap (`bwrap`), in which the tests run:

```bash
uv sync                                     # Python 3.14 and the packages, into .venv
(cd src/magi/web/client && npm ci)          # the packages of the web client
```

Ubuntu 24.04 keeps bubblewrap from working until
`sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` is given. To run MAGI itself, follow
[docs/install.md](docs/install.md).

## Checking a change

```bash
scripts/check.sh
```

This is the one command, and a pull request is checked by the same one. It runs the linter, the unit tests, the types, the
count of work on a large ledger, the pinned versions and the web client's build, and names at the end what failed.
`scripts/check.sh --fast` leaves out the two slow steps. For one test file while you work:

```bash
scripts/sandbox.sh .venv/bin/pytest -q tests/test_scope.py
```

The tests run in that sandbox and refuse to start outside it. Some of them hand a worker's command line to a real shell,
and one that a check lets through by mistake would act on your files. Run a script of your own that imports MAGI there too.

## Working on the web client

The client is a Vue app in `src/magi/web/client/`. The image build compiles it, so running MAGI needs no Node. To see a
change as you make it:

```bash
cd src/magi/web/client
npm ci                                    # once, and again when package-lock.json changes
MAGI_API=http://127.0.0.1:8781 npm run dev
```

The client is then at <http://127.0.0.1:5173/app/> and reloads as you edit, with the real engagements of the web at
`MAGI_API`. Sign in on that address: a login at port 8781 does not count there. `npm run lint`, `npm run typecheck` and
`npm run build` check it, and `scripts/check.sh` runs all three. To see it in the real web, run `./start.sh --build`
while no run is live.

## Making a change

A change does one thing, and does it everywhere: the code, the texts the models read, the documents and the tests go
together. Whoever reads the documents afterwards finds nothing there that is no longer true.

- **Look for what is there first.** Each decision is taken in one place, which every other place asks.
  [AGENTS.md](AGENTS.md) says how to find it and what to do when it stands in the wrong layer.
- **Prefer the smaller change.** Take code away, or change the general rule, before you add a case for one situation.
  Leave nothing behind for the sake of the old behaviour. Say what the change removes.
- **Keep the guarantees.** [docs/security.md](docs/security.md) states what MAGI's security rests on. A change that weakens
  one of its properties says so in the first lines of the pull request, and is decided there.
- **State changes are events.** The ledger is only added to. A new field of an event is optional, and a worker records
  through its typed tools alone.
- **A tool's option is tried, not looked up.** What a flag of `nmap` or `httpx` does is taken from the tool in the version
  that the pod's image has.
- **Write plainly.** A comment says what the code cannot, in a line or two. A document says what holds now, without the
  history of how it came about.

A test is there to catch a fault that a user of MAGI would notice. It is written from what the change is meant to do, it
goes through the same door as the real caller, and it fails without the change. Extend a test that exists before you add
one. No test pins the wording of a text, repeats a setting or only shows that a function was called. A test marked
`@pytest.mark.security` guards a property of `docs/security.md`: it may gain an assertion, and is not changed to make a
change pass.

A commit's subject says what holds after it, in one sentence. By sending a change you agree that it is published under the
[licence of MAGI](LICENSE), the GNU Affero General Public License, version 3 or later.

## Finding your way

| Question | Where |
|---|---|
| How does a run go? | [docs/overview.md](docs/overview.md) |
| How is MAGI built, part by part? | [docs/architecture.md](docs/architecture.md) |
| Which package may import which? | [docs/architecture/packages.md](docs/architecture/packages.md) |
| Why was something decided so? | [docs/adr/](docs/adr/README.md) |
| What does a word mean? | [GLOSSARY.md](GLOSSARY.md) |
| What do the scripts do? | [docs/architecture/tooling.md](docs/architecture/tooling.md) |
| Did a change make MAGI better? | [docs/architecture/tooling.md](docs/architecture/tooling.md#comparing-groups-of-runs) |
