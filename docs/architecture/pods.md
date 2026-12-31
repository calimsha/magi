# Pods and Docker access

A pod is the engagement's Exegol container. The workers' commands execute in it, and their files, jobs and terminals live in it, but for what touches files taken from a target: that runs in a second container beside it ([The side container](#the-side-container)). A pod is created and removed on the host, never from inside the stack. The parts of the stack that talk to Docker do so through proxies, each of which lets its consumer do only what it needs.

What a command may contact is decided before it runs, by the scope check on its text ([`scope.md`](scope.md)). The network does not confine a pod, unless the engagement sets `pod.gateway`: then everything the pod sends leaves through a gateway, which notes what the scope would refuse under `record` and refuses it under `enforce`, and which with a VPN lets nothing reach a private address but by the tunnel ([Behind a gateway](#behind-a-gateway)).

![The containers of MAGI and the networks they share](../images/networks.svg)

## The pod's container

The Exegol wrapper on the host makes the container for MAGI, so it is an ordinary Exegol container and `exegol start` opens it. `pod.mode` of `engagement.yaml` says so and takes `wrapper` alone; a file may leave it out.

The container is called `exegol-<slug>`. A runner's name begins with `magi-runner-`, so one is never taken for the other.

A pod is created by `magi pod up`, by `magi new --up`, or by the host agent when the web UI asks for one ([`host-agent.md`](host-agent.md)). All three do the same:

1. Check that a run could start on the engagement, by its file and the bindings of `harness.yaml`, and that no pod setting reaches the host ([Host safety](#host-safety)).
2. Install the tools that the kind of work declares and My-Resources lacks ([Provisioning](#provisioning)). If that fails, no container is made.
3. Create the container, or start the one that is there, behind its gateway where the engagement asks for one.
4. Set a new container up from My-Resources, and make [the side container](#the-side-container) where the kind of work has one.
5. Wait until the container reports that it is ready, unless `--no-wait` was given.
6. Write the name of the engagement's browser into the pod ([Jobs and sessions](#jobs-and-sessions)).

No run starts between the second step and the last, although Docker calls the container `running` well before it is ready. The creation holds the lock a run takes, so Start and the other commands on the pod are refused meanwhile with the reason and are available again when it ends, even in a failure. Beside a live run, which has that lock already, `magi pod up` goes on without it, so that a run whose pod is gone gets it back; a run started after that one ended may then find the pod still being made.

The image is `pod.image`, else the host's `MAGI_EXEGOL_IMAGE`, else `free`. Settings of the pod such as the network, the image or the VPN file are read when the container is created and change nothing in one that exists. There are two exceptions: a gateway follows a change of the VPN's files, and `magi pod up` brings the memory limit of a pod that stands up to `pod.memory`.

`pod.memory` is the most memory all processes of the pod take together, and unset, as it is by default, nothing limits them. The Exegol wrapper has no such option, so `magi pod up` has Docker change the container once it is made and set up. Swap counts within the limit, so the host does not swap for the pod instead. Past the limit the kernel ends the process of the pod that holds most. Docker keeps the limit over a restart of the container, and nothing is asked of it while the container is as the setting says. Docker has no way to take a limit off a running container, so a setting that was taken away raises it past what any machine has. The gateway and the side container are containers of their own and are not under it.

Neither Docker proxy lets such a change through ([Docker access](#docker-access)). magi-web therefore sends the start of a stopped pod to the host agent when its limit is not the setting's.

Two directories of the host are shared by all pods. **My-Resources** holds the tools and settings the operator provides and is mounted at `/opt/my-resources`. The **Exegol resources** are the tools a session uploads to targets, at `/opt/resources`. The wrapper would mount both writable. MAGI tells it to leave them out and mounts them read-only instead, so that a pod cannot plant a tool that another engagement runs. `--no-my-resources` or `--no-exegol-resources`, in the pod's `pod.wrapper_args` or the harness's `pods.wrapper_default_args`, leaves one out.

The image runs its own setup from My-Resources, which installs the queued Debian packages, only when the wrapper made the mount. MAGI therefore runs that setup itself, once, in the container it has just created. A setup that fails is reported in the output of `magi pod up` and leaves the pod usable. It is not tried again in that container.

*In the code:* `pods/manager.py` (`PodManager.create`, `wrapper_command`, `shared_directories`, `_limit_memory`), `commands/pods.py` (`HostPods.up`), `web/pods.py` (`AgentPods`), `engagement/models.py` (`Pod`, `pod_container`, `memory_bytes`), `config/containers.py`, `config/exegol.py`.

## Behind a gateway

With `pod.gateway` set, a pod has a container of its own to leave by, `magi-gw-<slug>`, and shares a network with that container alone. The VPN and the published ports are the gateway's, so the pod is created without them. It keeps the network capability and the tunnel device a VPN would have brought, which a tunnel of a worker's own needs. The gateway follows the rules that magi-core writes ([`scope.md`](scope.md#the-gateways-rules)).

An engagement is created with the `gateway` its owner's file names, `enforce` for a client and a program, where its kind of work contacts a remote target and its pod is not on the host's network ([ADR-0077](../adr/0077-a-new-engagement-stands-behind-a-gateway-where-its-owner-asks-for-one.md)). The value is written into `engagement.yaml`, so a later change of the owner's file moves no engagement. `off` there says that none is wanted, and a file that says nothing has none either.

The gateway also answers the pod's DNS, whichever server a command names, but for one that stands in scope itself. Without a VPN the servers of the operator's machine answer for everything. With one, the name decides ([ADR-0071](../adr/0071-behind-a-gateway-with-a-vpn-the-name-decides-whose-server-is-asked.md)). A name of the inside goes to the DNS server the VPN brings and to nobody else. That is one under a domain known to be the client's inside, one under a suffix no public name has, a name of one label and the reverse of a private address. A known domain that the world has too, such as a Windows domain named like the client's site, is asked there first and at Cloudflare and Google once that server says that it has no such name. Every other name goes to Cloudflare and Google first, and to the client's server where they do not have it, refuse, fail or stay silent. An answer that is empty still says that the name exists, so nobody else is asked.

The first server has two seconds and the second one, and a name of the inside has three. Where the public ones stay silent and the client's has no such name, the pod gets no answer rather than a wrong "no such name". The address of an answer is open in the gateway's filter before the pod has it. While the VPN is down, or when it names no DNS server, a name of the inside is refused. A VPN that takes the default route does not take the questions to Cloudflare and Google, which keep a route of their own.

With a VPN set, a private address (10/8, 172.16/12, 192.168/16, 100.64/10) is reached by a tunnel or not at all, under `record` as under `enforce`. The gateway asks the kernel for the way of each packet the pod sends to one, so it goes by the routes as they are at that moment, whether the VPN brought a few networks, took the default route, or set a table and a policy rule of its own as WireGuard's script does. Where the way is the outer interface, since the tunnel is down or the VPN does not lead there, the packet is refused as one outside the scope is under `enforce`, and noted as `no way but the VPN`. A connection open since before the tunnel fell is held in the same way: it falls silent and does not go on by the other way. The proxy's own connections, which start in the gateway and are not the pod's, are held as they leave. A tunnel whose interface stands while its far end is silent still is the way: its packets are lost and nothing is noted. What has to go outside goes on: the VPN's own packets, the questions to the resolvers, and every public address. The price is that such a run reaches no target on the operator's own network, and that a published port answers no caller with a private address there, Docker's own bridge among them.

`magi pod up` makes the two networks first. The inner one, `magi-in-<slug>`, is the first free /29 of 198.18.0.0/15: an internal macvlan, which the host is not on and whose packets pass no filter of the host. The outer one, `magi-out-<slug>`, is an ordinary bridge the gateway alone is on, so that no gateway reaches another. The gateway is then started, and has up to 30 seconds to say that it is ready on the rules magi-core writes. The output names what still keeps it from carrying the pod's traffic after that, with what helps. The creation goes on under `record`; under `enforce` it fails there, since every download of the first setup would be refused, unless the VPN alone is not up. Last the wrapper creates the pod, which is moved from the wrapper's network to the inner one and *settled*: it gets its route, its resolver and the gateway's certificate. Only then is it set up from My-Resources, so that these downloads pass the gateway.

Docker takes a pod's route and resolver away whenever the container starts. Every start of such a pod is therefore `magi pod up`, which on an existing pod makes sure of the gateway, checks that the pod stands behind it, and settles it. magi-web cannot do that and sends its start to the host agent. A pod started in any other way, with `exegol start` for example, has no route and reaches nothing. Whether a pod has a gateway is settled when it is created: one made without the gateway its engagement asks for, or with one it no longer asks for, is refused and has to be removed and created again. The gateway itself is replaced at the next `magi pod up` after its image, `pod.ports` or `pod.desktop` changed. The operator stops a running pod first, since `magi pod up` is refused while the pod runs and lacks nothing.

Where a pod's traffic leaves is told by `magi pod up`, `magi pod status` and the web: `not filtered`, `behind its gateway, recording` or `enforcing`, `not behind its gateway` when the engagement asks for one and the pod has another network, or the first thing that keeps the gateway from carrying the traffic as the settings ask, with what helps. `no route` means that the pod was not settled since it last started, and `gateway down` that the gateway has written no state for ten seconds.

`magi pod up` mends `no route` and `gateway down`, and is offered for a running pod in either. It is offered too for one whose memory limit is not that of `pod.memory`, and on the host for one whose [side container](#the-side-container) is missing or not apart. On any other running pod it is refused.

The desktop of such a pod is reached through the gateway too ([ADR-0079](../adr/0079-the-desktop-of-a-pod-behind-a-gateway-is-reached-through-it-from-the-host-alone.md)). Docker publishes one port of the gateway on 127.0.0.1 of the host, and the gateway forwards it to the pod's noVNC when it comes in by the outer interface and from the host's own address there. Anything else that would reach noVNC's port is refused, under `record` as under `enforce`: a tunnel, another container, and a port of `pod.ports` or a booked listener that leads to it. It lets nothing out, since the pod only answers on a connection that came in. Rules that are old let it through and missing ones do not, as with a published port. The gateway's record notes a try from a tunnel as it does any other port nobody booked, so under `record` the line says `would refuse` although it was refused.

The port follows from the pod's inner network, of which each pod has its own: 16384 for the first /29 of the range, one more for each next, up to 32767. That is below the ports a system hands out by itself, and nothing has to remember it. A gateway that is made again keeps the link, and a pod that is made again has that of its new network. Where another program of the host holds the port, the gateway does not start and Docker's message names it.

noVNC listens on one address, by default the one the pod had on the wrapper's network. The pod is therefore told its inner address when it is created, and its desktop is started once more after the move. Every later start of the container finds the address there. A pod that was made without that has no link, and the web says that a pod gets one when it is made. The port that `exegol info` names for the desktop is the one of the wrapper's network and leads nowhere.

Neither Docker proxy knows the name of a gateway. Only `magi pod up` makes one and only a removal takes it away, and stopping the pod leaves it running.

*In the code:* `pods/gateway.py` (`Gateway`, `way_out`, `settled`, `desktop_port`, `desktop_url`), `pods/manager.py` (`PodManager.create`, `start`), `exec/gateway.py` (`faults`, `behind`), `docker/gateway/keeper.py` (`whom`, `Keeper.answer`, `ruleset`), `exec/dockerapi.py` (`bridge`), `web/pods.py` (`AgentPods`).

## The side container

An engagement whose kind of work contacts a target has a second container, `magi-side-<slug>`, where a target's code runs. It has the tools of the pod's Exegol image, a loopback and one directory of the engagement, the *taken tree* `/workspace/taken`, which it shares with the pod. It has no network, no capability and no other file of the engagement: no credential, no evidence, no loot, none of the pod's terminals, processes or displays. A code audit and an OSINT engagement have none, and no setting turns it on or off.

`magi pod up` makes it after the pod and once the pod is set up. It is never given a network, not even to be set up itself. It is made from the Exegol image the pod was made from, and the two directories pods share are mounted read-only, so the tools of both are there. What was installed into the pod itself is not: the packages the setup from My-Resources installs, and those installed during a run, are in the pod alone.

The pod can write in its workspace and could put a link where the taken tree stands, which Docker would follow on the host. The directory is therefore compared, each time, with the one the container was given, and the container is dropped when they differ. For the same reason Docker never restarts it: one that has stopped, after a reboot for example, is made anew by the next `magi pod up`, and what it held outside the taken tree is gone. Its jobs and its terminals' logs lie in the tree, under `taken/jobs/` and `taken/transcripts/`, by links inside the container.

`magi pod up` and `magi pod status` show its state: `apart`, `no side container`, or `not apart` with what is wrong. `magi pod up` says `not made` and why when it could not make it. The state is read from Docker's own account of the container: its network, its mounts, its capabilities, its process limit. A run's preflight asks for it, and so does every command that would run there. The web cannot show it, because its proxy names no such container, and offers no Pod up on a running pod for it: Pod down and then Pod up, which the host agent carries out, makes it as well. The operator's own shell in it is `docker exec -it magi-side-<slug> bash`.

A command is placed by its text. One that names a path under the taken tree runs in the side container, and so does one whose working directory lies there. Two uses stay in the pod: a path that is only written, by a download or a move, and a path that is only copied from, as far as the rows of the commands say so. A doubt runs apart, where it costs a failed lookup. Nothing is refused for its place, but for a line typed into a terminal of the pod, which cannot move: the worker opens a terminal under the tree instead. A package manager (`pip`, `pipx`, `npm`, `pnpm`, `yarn`, `gem`, `cargo`, `composer`) whose source is a host in scope is refused in the pod with the two steps to take, a download into the tree and an install from there, because it runs what it fetches and no path shows it. When the side container is missing or not apart, a command that belongs there is refused and never runs in the pod.

A command that runs apart passes the checks of its own text like any other: the testing window, the scope, the gates. What a target's program names in its files is not read, since nothing it runs as leaves the container. A job and a terminal are looked for where they were started, which the index of calls holds as their path. A worker's work is ended and handed over in both containers. The output of a job that ran apart is not read into the ledger, and a proof that cites such a job is only `claimed`.

*In the code:* `pods/side.py` (`Side`), `exec/side.py` (`why_not_apart`, `state`, `in_both`), `mcp/place.py` (`names_taken`, `of_line`, `of_job`, `of_terminal`, `check_typed`), `mcp/worker.py` (`make_aside`), `coordinator/preflight.py`.

## Host safety

Some values of a pod's settings would let the container reach the host. One check refuses them. It runs when a setting is changed, before `magi pod up` creates anything, and in the host agent before it creates a pod or installs into one. The security property is stated in [`../security.md`](../security.md).

| Setting | What it may be |
|---|---|
| `pod.wrapper_args` | flags of a fixed list, which holds none that mounts a volume, adds a device or grants privileges |
| `pod.caps` | the network capabilities and `SYS_PTRACE` |
| `pod.ports` | a well-formed port mapping that names no address to listen on |
| `pod.workspace` | `<engagement>/workspace` or a directory below it, no part of it beginning with a dot |
| `pod.vpn`, `pod.vpn_auth` | a relative path to a file under `<engagement>/vpn/` |
| `pod.image` | the name of an image |

Paths are judged by where they lead once links are followed. The same list of flags holds for `pods.wrapper_default_args` of `harness.yaml`, which go to every pod. Those may also add one of the permitted capabilities with `--cap`.

*In the code:* `pods/hostsafe.py` (`refusals`), `wrapperflags.py`, `engagement/settings.py`.

## Removing a pod

`magi pod down` stops the container and keeps it. `magi pod remove` deletes it with the wrapper's own `exegol remove`, and the pod's data goes with it: the evidence, the jobs and the logs in the wrapper's private workspace. A directory named by `pod.workspace` is the operator's and stays. The side container goes before the pod, the gateway and its two networks once the pod is gone. If the wrapper is missing or fails, the removal fails. MAGI does not fall back to `docker rm`, which would leave the network and the workspace behind.

Both commands are refused while a run is live on the engagement and while its pod is being made, and no run can start while they act. The forced forms, `pod down!` and `pod remove!`, go past a live run and record the reason they are given in the audit log. Deleting an engagement removes its pod first, unless `--no-remove-pod` is given or, for an archived one, a live engagement uses the same pod ([`engagement-directory.md`](engagement-directory.md)).

*In the code:* `pods/manager.py` (`PodManager.stop`, `remove`, `purge`), `commands/pods.py` (`no_run_starts`), `commands/ops.py` (`_pod_guarded`, `_pod_forced`), `commands/lifecycle.py` (`purge_pod`).

## Provisioning

A pod has the tools of its Exegol image and what the operator put into My-Resources. The **tool manifest**, `content/tools.yaml`, lists the tools and libraries that the skills name and the image lacks. An entry says how the tool is installed, at which version, and which hosts the install contacts. `scripts/provision-tools.sh` installs exactly these entries. For each it leaves a record of the version it installed, so an entry that is already there at that version is skipped.

| Method | What is installed | How a pod finds it |
|---|---|---|
| `release` | a download checked against its digest | a command on the PATH |
| `source` | something built or fetched from its pinned source, such as a repository or a package | a command on the PATH |
| `pip` | a Python application in an environment of its own | a command on the PATH |
| `venv` | a shared Python environment of libraries | the `python` of that environment, by its full path |
| `apt` | Debian packages, queued in My-Resources | installed when a new container is set up |

There are three ways a tool reaches a pod:

- **With the pod.** A kind of work lists the entries every pod of it needs, and `magi pod up` installs those that are missing.
- **On a worker's request.** A handler asks with `tool_request`, and the host agent installs what was approved ([`roles.md`](roles.md#tool-requests)).
- **For a repository's languages.** An entry named `toolchain-<lang>` holds the compiler and build tools of a language and lists the names a map may give that language. On a code audit the coordinator asks for those a repository's map calls for ([`roles.md`](roles.md#tool-requests)).

A running pod sees a new command or environment at once, because My-Resources is mounted. Packages are the exception: an approved request installs them in the running pod and also queues them for later ones.

`magi runtime tools` lists the entries whose maker has released a newer stable version, and with `--bump` moves one entry to it. That changes the manifest and installs nothing. The manifest, its entries and the rules of a bump are described in [`../provisioning.md`](../provisioning.md).

A handler, a scout and a generator are told at the start what their pod has. The list is read from the pod and kept for a day. An install that a request brought drops it, but one by `magi pod up` does not.

*In the code:* `pods/provisioning.py` (`manifest`, `ToolSpec`, `unprovisioned`, `held_in_pod`), `commands/pods.py` (`HostPods._provision`), `coordinator/stages.py` (`ask_toolchains`), `coordinator/installs.py` (`toolchains`), `pods/pins/`, `exec/inventory.py`.

## Egress

Some hosts are no targets, but commands need them: a package mirror, or a service that catches callbacks. The scope check accepts them beside the engagement's scope. This section tells where the list comes from, and [`scope.md`](scope.md#decision-order) how a destination is decided.

- `pod.extra_allow` adds hosts and networks for one engagement, and `scope.login_only` the hosts its accounts log in through.
- `pods.incidental_hosts` of `harness.yaml` holds the callback services, for every engagement.
- The target owner's file names an **egress profile**, an entry of `pods.egress_profiles`. A profile lists sets of hosts from `pods.egress_extras`. As shipped, every owner's profile has the package mirrors and the package registries. Those of a client and a bug bounty program also have the read-only sources a scout looks names and networks up in, such as `crt.sh`, and a few public resolvers.
- `pods.advisory_hosts` are the advisory and code-hosting sites that the commands of a cve helper may reach. `pods.advisory_read_hosts` are vendor sites that only its `advisory_fetch` reads.

An exclusion of the scope or a deny rule of the operator goes before all of these.

*In the code:* `engagement/profile.py` (`tooling_hosts`), `exec/scope.py` (`ScopeCheck.from_engagement`), `config/defaults.py` (`PODS`), `harness.default.yaml`.

## Jobs and sessions

The exec service is the only way into a pod for a worker. It runs every command as a **job**: a process of its own that goes on when the call that started it has returned. Its output, its errors and its exit code land in files under `/workspace/jobs/`, named by the job's id. A call that runs a command waits for its job up to `exec.soft_limit_seconds`, or the time the call names, and never past the end of the turn. After that it returns the id and what the job has written so far, and the job runs on.

The `<id>.sh` file beside these is only a copy of the command, for a reader. The job does not run it and the harness does not read it, so rewriting it changes nothing. What the harness takes a job to have run comes from its own index ([`ledger.md`](ledger.md#the-run-tables)).

A **session** is a terminal, a tmux session named `magi-<name>` that runs a shell and is logged under `/workspace/transcripts/`. It needs tmux 3.0 or newer.

### Whose work it is

Each job and each session has a marker that names the worker who started it. Only that worker and the operator can change it, for example kill the job or type into the session. Any worker can read it, because a reviewer checks a handler's evidence. The markers are files in the pod, so they outlast a restart of the coordinator. Only the coordinator hands work from one worker to another. When it does so, and when it ends what is left, is told in [`sessions.md`](sessions.md#pod-work).

To end a job is to end every process of its session. When one survives, the job keeps counting as running, and nothing is recorded as its end.

### Files

A worker's file tools stay under `/workspace`. A file is read or written only when no part of its path is a link. A search, a listing and the directory a command starts in follow links, and are refused when they lead outside. A write replaces the whole file at once, so a write that fails leaves the old one.

### The browser's name

The web requests of an engagement's pod carry the name of one browser, so that they look like one client. The operator sets it as `roe.scan.user_agent`. Without that, one is picked from `content/browsers.yaml` and stays the same for the engagement. The harness writes it into the configuration files of curl, wget, httpx, nuclei, katana, ffuf and feroxbuster in the pod's home, before the first command in a container and again when the name or a header changes. If the files cannot be written, the command does not start. Any other tool finds the name in the variable `UA`.

The same files give these tools the headers that identify the tester (`roe.scan.headers`), as a bounty programme asks for them. The harness's own steps that name the browser themselves and a scout's requests pass both. A header can name the client or his programme, so what the harness asks of a third party goes by the name alone: the fetches of advisories, the web archives and Microsoft's sign-in service; only NVD, with the operator's key set, is asked by magi-core under the harness's own name, `magi`. A tool that a worker starts cannot tell a third party from a target and sends the header to every host it asks, the target of a redirect too, so it holds no secret. nmap's scripts can send the name and no header. Nothing refuses a line that lacks one.

The same files have httpx, katana, tlsx, nuclei, dnsx and naabu, which would ask public resolvers of their own, ask the pod's. They name `/etc/magi-resolvers`, which holds the nameservers of the pod's `/etc/resolv.conf`, or the loopback where there is none. Each command, job, session, line typed into one and call on the display writes it anew as it starts, so a VPN that came up meanwhile is followed, and does not start where it cannot. A tool's own `-r` goes before the file. All of these but nuclei are also told there not to ask their maker for a newer version at each start. nuclei's daily refresh of its templates would then do nothing, so the harness's own nuclei lines pass `-duc` instead, as do those of subfinder and alterx, which get no such file.

*In the code:* `exec/service.py` (`ExecService`, `job_start`, `job_wait`, `take_over`, `_reap`, `_check_owner`, `show_browser`), `engagement/browsers.py`, [ADR-0014](../adr/0014-a-pod-path-is-trusted-by-its-roots-own-policy.md).

## Docker access

magi-core and magi-web each reach Docker through a proxy of their own. A proxy has no network. It listens on a unix socket in a volume that only it and its consumer mount, so a runner or a pod that was taken over finds no address at which to reach Docker.

| Consumer | On | It may |
|---|---|---|
| magi-core | pods, side containers, runners | inspect, run a command, copy an archive in |
| magi-web | pods | inspect, run a command, start, stop |
| | runners | inspect, run a command, copy an archive in, list processes, start, stop, restart |
| | magi-core | inspect, run a command, list processes |

Everything else is denied. In particular no container can be created, deleted or listed, which is why pods are made on the host and why the System page asks the host agent for the list of services.

The proxies know a container only by its name and refuse an id. docker-py's own container object calls by id, so code reaches a container through `by_name`.

*In the code:* `docker/docker-proxy/core.cfg`, `docker/docker-proxy/web.cfg`, `compose.yaml`, `exec/dockerapi.py` (`by_name`, `NamedContainer`).

*Read next:* [`host-agent.md`](host-agent.md), [`scope.md`](scope.md).
