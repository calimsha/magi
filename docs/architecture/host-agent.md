# The host agent

The host agent is a small HTTP service on the operator's machine, started with `magi agent`. It does what the containers cannot do for themselves: it creates and removes pods through the Exegol wrapper, runs `docker compose`, lists the stack's services, upgrades the wrapper, and installs tools for the pods. Without it the web UI cannot do these things, and names the pod command to run on the host by hand.

## The service

The agent runs as a systemd user service. `start.sh` writes the unit from `deploy/magi-agent.service`, enables it, and restarts it when it was asked to build or the unit is not active. The unit runs `uv run magi agent` in the checkout and reads the checkout's `.env`, so the tokens and the allowlist come from that file. `start.sh` fills in fresh tokens when it creates the file. `./start.sh --down` removes the unit with the stack.

A user service starts at login and not at boot, unless the user has lingering enabled. `start.sh` warns when that is off.

The agent refuses to start in these cases:

- It has no shared token, or its install token is the same as the shared one.
- Its source allowlist holds something that is no CIDR, or a range that covers loopback.
- `--host` names an address that is not the gateway of the stack's network.
- The path of its unix socket is too long, holds a file that is no socket, or is already answered by another agent.

*In the code:* `agent.py` (`run`, `unix_listener`, `bind_hosts`, `allowed_networks`), `cli/host_cmd.py` (`agent`), `deploy/magi-agent.service`, `start.sh`.

## Reach

The agent listens in two places, and serves the same endpoints on both.

Callers on the host, which are the operator's `magi` and `start.sh`, use a unix socket at `.magi/agent.sock` in the checkout. Only the user who runs the agent can open it. A pod cannot, even one that shares the host's network, because it has a filesystem of its own.

magi-web and magi-core call over TCP, on port 8790 of the gateway of the stack's network. The agent binds that address and no other, because pods can reach loopback, a wildcard or a LAN address. The network can be recreated with another address, so the agent looks at it every ten seconds and moves its listener and its allowlist along. With `--host` the listener stays where it was put.

Over TCP a request is first judged by where it comes from, before its token is read. Any source that is not allowed gets a 403.

| Source | Reaches |
|---|---|
| magi-web's address, or the CIDRs of `MAGI_AGENT_ALLOW` in its place | every endpoint |
| magi-core's address, also when those CIDRs hold it | `/pod/install` only |
| loopback and the host's own addresses, which is how a pod on the host's network shows | nothing |
| any other, such as a runner or a pod | nothing |

What the harness's security rests on here is stated in [`../security.md`](../security.md).

*In the code:* `agent.py` (`Reach`, `SourceGate`, `source_allowed`, `host_address`, `WATCH_SECONDS`, `default_agent_url`, `AgentClient`).

## Tokens and endpoints

Every request carries a token in the `X-Magi-Token` header. The shared token, `MAGI_AGENT_TOKEN`, reaches every endpoint. magi-web and `start.sh` hold it, and so does each `magi` command on the host whose environment sets it. The install token, `MAGI_AGENT_INSTALL_TOKEN`, is the one magi-core holds, and it reaches `/pod/install` only.

A missing or wrong token gets a 401. Failures are throttled by source as at the web's sign-in ([`web.md`](web.md#access)).

| Endpoint | What it does |
|---|---|
| `POST /pod/up` | runs `magi pod up` for an engagement as a job, by default without waiting for the container to be ready; it makes the pod's gateway and its side container too and sets its memory limit, and is how magi-web starts a pod that has either of the two or whose limit changes |
| `POST /pod/remove` | runs `magi pod remove` as a job; with a `reason` the forced form, `magi pod remove!` |
| `POST /compose` | runs `docker compose` as a job, with `build`, `up`, `restart`, `pull` or `down` and names of services |
| `GET /compose/ps` | lists the stack's containers, stopped ones included |
| `POST /wrapper/upgrade` | runs `pipx upgrade exegol` as a job |
| `POST /tool/install` | installs one entry of the tool manifest and answers when the install has ended |
| `POST /pod/install` | installs packages or a project's requirements in a running pod and answers when the install has ended |
| `GET /health` | gives the checkout, the versions of the wrapper, Docker and compose, and how many jobs run |
| `GET /jobs` | lists the newest thirty jobs with the end of their output |

A **job** is a command that runs in the background in the checkout, for an hour at most. The endpoint that starts it answers at once with its id. Jobs live in the agent's memory and are gone when it restarts.

A request names an engagement by its absolute path. The agent resolves it, links followed, and refuses anything that is not an engagement directory of this checkout. `/pod/up` and `/pod/install` also refuse a pod whose settings would reach the host ([`pods.md`](pods.md#host-safety)). `/pod/remove` does not look at the settings, so such a pod can still be removed.

A compose `build` first writes the versions that `harness.yaml` pins for the runner into the runner's Dockerfile. If that fails, nothing is built.

*In the code:* `agent.py` (`create_app`, `token_check`, `INSTALL_ONLY`, `Job`, `pod_routes`, `compose_routes`, `engagement_dir`, `pod_engagement`), `throttle.py` (`FailureThrottle`), `runtime/updates.py` (`sync_arg_pins`).

## Installs

What can be installed, and how a pod comes to have it, is told in [`pods.md`](pods.md#provisioning). This section tells what the agent does with an approved install.

`/tool/install` takes the id of an entry of `content/tools.yaml` and nothing else. It runs `scripts/provision-tools.sh` for that one entry, which installs into My-Resources, the directory every pod mounts.

`/pod/install` works in the running pod of one engagement and answers 409 when the pod does not run. It takes one of three forms:

- **Debian packages by name**, 20 at most.
- **An `apt` entry of the manifest by its id**, which stands for the packages it lists.
- **A code audit's project**: the path of a requirements file in the pod, with the requirements the coordinator read from it. The agent does not open the file. It checks that each requirement is a PyPI package by name, and installs them with pip into a virtual environment of the checkout, `/workspace/venv-<checkout>`, from PyPI only.

Packages that were installed are also queued in My-Resources, so that new pods get them. A container that mounts that directory writable can write there as root, so the agent follows no link when it writes the queue.

The agent runs one install at a time. All of them take one lock, which `magi pod up` shares and `scripts/provision-tools.sh` run by hand does not, and an install that waits half an hour for it is refused with a 409. An install may itself take half an hour for a manifest entry, ten minutes for packages and twenty for a project. Past that it is killed. Its commands run without a shell and without MAGI's tokens in their environment, and each install leaves one line in the audit log.

Who sends the request depends on who approved it. When the operator approves in magi-web, magi-web asks the agent first and records the decision with its outcome afterwards. An approval by the gate policy or from the command line is installed by the run's coordinator. A coordinator in magi-core has only the install token. It can install packages and projects, but not an entry that goes into My-Resources: the session is then told that the install did not happen and which command the operator runs by hand.

*In the code:* `agent.py` (`install_routes`, `install_in_pod`, `PodInstallReq`, `queue_packages`, `POD_INSTALL_TIMEOUT`, `PROJECT_INSTALL_TIMEOUT`), `pods/provisioning.py` (`install`, `install_tools`, `apt_names`, `INSTALL_TIMEOUT`), `pods/requirements.py` (`project_venv`, `project_commands`), `commands/ops.py` (`_approve_tool`), `coordinator/installs.py` (`run_install`).

## Stack guards

Restarting a runner or recreating magi-core kills the sessions in it. One module therefore decides whether such an action may run now. The host commands, the System page and the agent's `/compose` all ask it.

| Action | Refused while |
|---|---|
| updating a runner's component in place | a run is live, or that runner has a session |
| updating every outdated component | a run is live, or any runner has a session |
| restarting or stopping a runner | a run is live, or that runner has a session |
| starting the model test of the bindings as a job (`conform start`); `magi runtime conform` has no guard | a run is live |
| deleting old runner sessions (`runtime prune`), which has no forced form | a run is live |
| compose `up`, `restart` or `down` | a run is live |

A process in magi-core that answers the operator while no run does counts as work in all of these, and the refusal names it by its command line. When it cannot be read whether a run is live, the guard refuses as if one were. The operator goes past a guard with the forced form of the command, such as `magi runtime restart!`, which takes a reason and writes it to the audit log. A request to `/compose` goes past it with `force`. Compose `build` and `pull`, starting a runner and upgrading the wrapper stop nothing and have no guard.

An in-place update that succeeded is written to `harness.yaml` as the component's new pin unless `--no-pin` was given, and to the runner's Dockerfile, so that the next image is built with it. magi-web cannot write the Dockerfile. It says so, and the next `build` through the agent brings the file in step.

A caller tells two failures apart. An agent that refused is quoted in its own words. An agent that did not answer, or whose answer is not its own, is reported as unavailable. magi-web then offers neither creating nor removing a pod until the agent has answered a call again.

*In the code:* `runtime/maintenance.py` (`Stack`, `ConformJobs`, `COMPOSE_STOPS_RUNS`, `AgentError`), `commands/host.py`, `runtime/updates.py` (`live_runs`, `runner_sessions`, `record_pin`), `agent.py` (`answered`), `web/pods.py` (`agent_call`, `agent_down`).

*Read next:* [`pods.md`](pods.md), [`run.md`](run.md).
