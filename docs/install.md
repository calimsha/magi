# Installing and updating MAGI

MAGI runs on your own Linux machine. A small stack of Docker containers holds the program, its web page and the client
that talks to the models. A service of your user, the **host agent**, creates the **pods**: one Exegol container for each
engagement, in which its commands run, with one or two helper containers beside it. Everything else is in one directory,
the checkout you clone.

Follow [What the machine needs](#what-the-machine-needs) and [Install](#install) from top to bottom. At the end the web page
is open and a model has passed its test.

## What the machine needs

| What | Which | Why |
|---|---|---|
| Linux on x86-64, with systemd | any distribution; the commands below are for Debian and Ubuntu | the build of MAGI's image downloads a program for x86-64, and the host agent is a systemd user service |
| Docker Engine, with its compose and buildx plugins | the current release, from [Docker's own packages](https://docs.docker.com/engine/install/). MAGI checks no version; the Docker client in its image is 29.10.2 | it runs the stack and the pods |
| [Exegol](https://docs.exegol.com/workstation/install) | the wrapper, and one image | it makes the pods |
| `git`, `curl`, `openssl`, `pipx`, [`uv`](https://docs.astral.sh/uv/) | any recent version; `uv` downloads a Python of 3.14 or newer if you have none | they fetch and start MAGI |
| Disk | [200 GB, as Exegol recommends](https://docs.exegol.com/workstation/install); one image can take [up to 50 GB](https://docs.exegol.com/wrapper/cli/update) | images, and the evidence of your engagements |
| Memory | MAGI names no minimum, and sets no limit for a pod | the tools you run in a pod decide |
| An account with a model provider | any [provider that pi supports](https://pi.dev/docs/latest/providers), with an API key or a login; pi is the client the sessions run in | the sessions of a run |

Docker has to run on the machine itself. Docker Desktop puts it in a virtual machine, where the host agent cannot be
reached, and Exegol does not support Docker's rootless mode. Port 8781 on 127.0.0.1 must be free.

**Windows.** WSL2 should work. It is tested with the WSL kernel, but not on Windows itself and not with an Exegol container.
Take an Ubuntu with [systemd switched on](https://learn.microsoft.com/en-us/windows/wsl/systemd) and install Docker Engine
inside it. Exegol [allows this, but does not guarantee it](https://docs.exegol.com/faq). Clone MAGI into the home directory
of that Ubuntu and not under `/mnt/c`, because a run's database is not safe in a shared folder. Keep a WSL window open
during a run, because services alone do not keep WSL running.

**macOS.** MAGI does not run on a Mac itself. Docker lives in a virtual machine there, as with Docker Desktop, and a run's
database would lie in a folder shared with it. An x86-64 Linux virtual machine should work, but that is untested.

## Install

Work as your own user. Only the commands that begin with `sudo` need root.

### 1. Prepare the machine

```bash
sudo apt update
sudo apt install -y git curl openssl pipx
pipx ensurepath
curl -LsSf https://astral.sh/uv/install.sh | sh
```

Install Docker Engine as [its page for your distribution](https://docs.docker.com/engine/install/) says. Then start it, let
your user use it, and let your user's services start at boot:

```bash
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
sudo loginctl enable-linger "$USER"
```

A member of the group `docker` can do anything on the machine that root can. MAGI needs this, because it runs Docker and
Exegol without `sudo`.

Reboot, so that your new group holds everywhere. Log in as yourself, on the console or over ssh, and check:

```bash
docker run --rm hello-world
docker compose version
docker buildx version
uv --version
```

The first prints `Hello from Docker!`, the others a version each.

### 2. Install Exegol

```bash
pipx install exegol
exegol install free
```

The wrapper first gives the address of its licence and asks whether you accept it. Read it now, because MAGI accepts it for
you each time it makes a pod, and answer `y`; Enter alone ends the wrapper. Then it downloads the image `free`, which is
large. If it offers the Exegol resources, tools to put on a target, you may take them. `free` is the image of Exegol's
Community edition; for professional work Exegol [asks for a subscription](https://docs.exegol.com/wrapper/cli/activate),
which also brings the other images.

Exegol's own guide suggests an alias that runs it with `sudo`. Leave that out.

Start one container by hand, leave it, and remove it:

```bash
exegol start first free
exit
exegol remove first
```

Answer `y` where the wrapper asks whether the configuration is right, and `y` again where it asks whether to delete the
container, since Enter alone keeps it.

This shows that Exegol works. It also makes the directory `~/.exegol/my-resources`, where MAGI installs the tools that the
image lacks. MAGI's own pods do not make it, and without it most pods are refused. Check that it is there:

```bash
ls -d ~/.exegol/my-resources
```

### 3. Get MAGI

Choose a directory that can stay where it is, because the host agent's service holds its path and your engagements are
stored in it.

```bash
git clone https://github.com/calimsha/magi.git
cd magi
```

Every command from here on is run in this directory.

### 4. Start it

```bash
./start.sh --build
```

The first call only prepares. It names what the machine still lacks, or creates two files and stops with
`.env created from .env.example`. Open `.env` in an editor. Find the line of your model provider, take the `#` away and
put your key behind the `=`:

```bash
MISTRAL_API_KEY=your-key
```

Write nothing else on that line, no comment either. If your provider has no line there, or if you will use a subscription
login in place of a key, leave the file as it is: you log in at step 6. Then give the same command again:

```bash
./start.sh --build
```

It builds the images, starts the containers and installs the host agent. The first build downloads a good deal. The end
of the output is a status, which `./start.sh --status` shows again at any time. It is good when:

- each container of the *compose project* is `Up`;
- the *host agent* line reads `enabled / active`, with a line `health:` below it;
- *web UI* shows an address.

A line that begins with `!` is a warning and says what to do. [What goes wrong](#what-goes-wrong) has the common ones.

### 5. Open the web page

Print the token that protects the page:

```bash
grep ^MAGI_WEB_TOKEN= .env
```

Open <http://127.0.0.1:8781> in a browser on the same machine and paste what stands behind the `=`. The page **Needs you**
opens, and it is still empty.

The page answers on this machine alone. To use it from another one, open a tunnel there with
`ssh -L 8781:127.0.0.1:8781 you@machine`, and the same address works on that side.

### 6. Name a model and test it

A fresh MAGI knows no model. You name each one in a **binding**, and give each **role** of a run a binding. This lists the
models your key can use:

```bash
docker exec magi-runner-pi pi --list-models
```

If your provider has no line in `.env`, [log in](models.md#credentials) first. The same goes for a
[subscription login](models.md#subscription-logins) in place of a key.

Two bindings are a good start, of models by two different makers, because MAGI has a finding judged by another family of
models than the one that wrote it. One Mistral key gives both:

```bash
uv run magi config set-binding first --runner pi --model mistral/mistral-5-flash --family mistral
uv run magi config set-binding second --runner pi --model mistral/zai-glm-5-3-flash --family zai
uv run magi config set-role planner --binding first --fallback second
uv run magi config set-role handler --binding first --fallback second
uv run magi config set-role reviewer --binding second --fallback first
uv run magi config set-role reporter --binding first --fallback second
```

With another provider, put its name and the model's into `--model`, as `PROVIDER/MODEL`, and the maker of the model into
`--family`. These four roles are enough for a run. [models.md](models.md) helps to choose, and says what is not done
without the other roles.

No limit on the spend is set. This one makes a run ask at 20 dollars:

```bash
uv run magi config set-budget max_cost_usd 20
```

See whether each provider you named has a credential:

```bash
uv run magi runtime check
```

The line of the runner `pi` gives each provider with `key`, `login` or `none`. For a `none`, look at the key in `.env` and run
`./start.sh` again.

Now test the models. Each gets a few harmless prompts, which cost a little:

```bash
uv run magi runtime conform
```

A table comes back, with a line for each binding. The binding works when its column `ok` shows ✅. If not, the end of its
line says why.

MAGI is installed. The [README](../README.md#the-first-engagement) goes on with the first engagement.

## What the installation holds

| Where | What |
|---|---|
| `.env` | the keys of your model providers, the tokens and the settings of this machine; each has a comment in `.env.example`. After a change of a key run `./start.sh`, after any other `./start.sh --build` |
| `harness.yaml` | bindings, roles, limits; the Settings page and `magi config` write it |
| `engagements/` | your engagements |
| the Docker volume `magi_pi-home` | the logins made in the runner |
| `~/.config/systemd/user/magi-agent.service` | the host agent, written by `start.sh` |
| `~/.exegol/` | Exegol's settings, My-Resources and the pods' workspaces |

Git ignores the first three, so an update leaves them alone. `.env` has three tokens, which `start.sh` makes:

| Token | What it opens |
|---|---|
| `MAGI_WEB_TOKEN` | the sign-in to the web page |
| `MAGI_AGENT_TOKEN` | every operation of the host agent |
| `MAGI_AGENT_INSTALL_TOKEN` | for a run started from the web, installs into a running pod alone ([provisioning.md](provisioning.md#installs-a-worker-asks-for)) |

An older `.env` may lack the last one. Add it as a line of its own, with the output of `openssl rand -hex 24`, and run
`./start.sh --build`.

The other settings of `.env` can stay as they are on most machines.

## Updating

MAGI has no numbered releases: the branch `main` is the current version. An update is a pull and `./start.sh --build`, made
while no run is live.

### See whether there is something newer

```bash
git fetch
git log --oneline HEAD..origin/main
```

Each line is a change you do not have. No line means that you are up to date. This changes nothing, and you may do it
during a run.

### What an update does to a live run

Stop your runs before the pull and not only before the build. The containers read the method texts in `content/` straight
from the checkout, so a pull changes them under a run that still has the older program.

| Command | During a live run |
|---|---|
| `git pull` | nothing stops it, and the run goes on with texts that do not fit its program: do not |
| `./start.sh --build`, `./start.sh`, `./start.sh --down` | refused, and the run is named. With `--force` the run dies with its container |
| `uv run magi runtime update pi` | refused, also while a session is at work in the runner |
| `uv run magi runtime conform` | **not** refused. It shares the runner with the run, and its results change which models the run picks: wait. `uv run magi conform start` makes the same test and is refused |
| `uv run magi pod up` | harmless, but for a `pod.memory` lowered below what the pod holds, which ends processes of it. For a pod that runs and lacks nothing it answers `the pod is running`, and it never touches another engagement's |

### Before the update

End what is at work. A stopped run goes on from its ledger at the next start:

```bash
uv run magi runtime live                        # one line for each live run; nothing when there is none
uv run magi stop --eng labs/box1                # for each of them; its sessions get up to 300 seconds to hand back
```

Let a pod that is just being created or a tool that is being installed come to its end as well: the update restarts the
host agent, which does that work.

Then note the version you have, and copy your engagements and settings:

```bash
git rev-parse --short HEAD
mkdir -m 700 ~/magi-before && cp -a engagements harness.yaml .env ~/magi-before/
```

If this says `File exists`, the copy of an earlier update is still there and nothing was copied: delete or rename that one,
and repeat the line.

Without this copy there may be no way back. The first thing a newer MAGI writes into an engagement turns its ledger into
the newer form, and an older MAGI refuses that ledger from then on. A run writes, and so does an answer or a command of
yours. Looking at an engagement does not. The copy holds client data and your keys, so delete it when you no longer need
it. The files in the pods are not in it, and the update does not touch them.

### The update

```bash
git checkout -- docker/runner-pi/Dockerfile
git pull --ff-only
uv run magi config show
./start.sh --build
```

The first line drops a version number that MAGI itself may have written into that file; the last line writes it again from
`harness.yaml`. If you changed other files of the checkout, put them aside with `git stash` before the pull and take them back
with `git stash pop` after it.

The third line reads your `harness.yaml` with the new program. A setting that no longer exists is named with
`this MAGI reads no such setting: delete the line`. Delete those lines and repeat the command until it prints your roles.

The last line rebuilds the images of MAGI, of the runner and of the runner's proxy, replaces the two Docker proxies and
each other container whose image or settings changed, and restarts the host agent.

If it warns that `harness.yaml` names other versions of the runner's programs, the update brought a newer pi, and your file
still holds the older one. Compare the two:

```bash
grep -nE 'cli_version|extension_version' harness.default.yaml harness.yaml
```

Copy the versions of `harness.default.yaml` into `harness.yaml` and run `./start.sh --build` again, unless you chose yours on
purpose.

### What follows by itself, and what does not

**Logins and settings** stay: they are in a volume and in files Git ignores.

**Model tests** are lost when the runner's container was replaced. Run `uv run magi runtime conform` again.

**Engagements** whose ledger the new version still reads are carried over one by one, each when it is first written to.
There is nothing to run. A new version may read no ledger of an older one, so deliver from an engagement before the
update; one that is not read any more needs the version that wrote it ([Going back](#going-back)).

**Pods** go on running as they were made. To bring the gateway of a pod and the tools of its kind of work to the new version,
stop and start it:

```bash
uv run magi pod down --eng labs/box1
uv run magi pod up --eng labs/box1
```

Never use `pod remove` for this: it deletes the evidence in the pod. A gateway that enforces the scope lets nothing new out
once the stack [has been away for a minute](engagement-files.md#pods-vpn-and-tools), and opens again by itself.

### Check that it worked

```bash
git log -1 --oneline
./start.sh --status
uv run magi runtime conform
uv run magi state verify --eng labs/box1        # reads the ledger and changes nothing
```

The status looks as it did after the installation, each model shows ✅ under `ok`, and the last command prints
`snapshot == replay`. An engagement too old for the new version is named on **Needs you** as one whose ledger does not read;
[operating.md](operating.md#troubleshooting) says what to do with it.

### Going back

Stop the runs, then return to the version you noted:

```bash
git checkout -- docker/runner-pi/Dockerfile
git switch --detach VERSION
cp -a ~/magi-before/harness.yaml ~/magi-before/.env .
./start.sh --build
```

An engagement that the newer version has not written to opens as before. For any other the older MAGI says that a version in
`magi.db` is `newer than this MAGI's`. Put the copy in its place, always the whole directory and never
`magi.db` alone:

```bash
mv engagements/labs/box1 ~/box1-newer
cp -a ~/magi-before/engagements/labs/box1 engagements/labs/
```

What was recorded since the copy is then missing from the ledger, though the files in the pod are still there. Without a copy
there is no way back for that engagement: open it with the newer version. `git switch main` and
`./start.sh --build` bring you forward again.

### The parts with versions of their own

| Part | How to update it |
|---|---|
| pi, the client in the runner | [models.md](models.md#updating-pi) |
| the Exegol wrapper | `pipx upgrade exegol`, or the button on the **System** page |
| the Exegol image | `exegol update -i free`. New pods take it; one that exists keeps the image it was made from |
| the tools in My-Resources | [provisioning.md](provisioning.md) |

## What goes wrong

The messages of `start.sh` say what to do. These need a word more, or come from somewhere else:

| What you see | What to do |
|---|---|
| `Docker does not answer this user`, although you added your user to the group | reboot. Your user's services start at boot and keep the groups they started with, so logging out is not enough |
| `no systemd user session here` | you became this user with `su` or `sudo`. Log in as the user itself |
| `live run(s): …` | stop each with `uv run magi stop --eng …`. An entry with a `host pid` is a process that outlived its run or answers a message of yours: wait for its end, or end it with `kill` and that number |
| `port is already allocated` | another program uses port 8781. `sudo ss -ltnp 'sport = :8781'` names it |
| `agent not answering on .magi/agent.sock` | read `journalctl --user -u magi-agent.service -n 30`. In `.env`, an empty `MAGI_AGENT_TOKEN` stops it, and so does a `MAGI_AGENT_INSTALL_TOKEN` of the same value |
| the status shows the agent's `health`, but the **System** page says it is unreachable | a firewall of the machine blocks the containers. Allow TCP port 8790 from MAGI's network, whose range `docker network inspect magi_magi` shows as `Subnet`; with ufw: `sudo ufw allow from SUBNET to any port 8790 proto tcp` |
| `Exegol wrapper not found` | install it as in [step 2](#2-install-exegol), or name its place as `MAGI_EXEGOL_WRAPPER` in `.env`, and run `./start.sh --build` |
| `My-Resources directory not found` | start one container by hand, as in [step 2](#2-install-exegol) |
| `image … is not present locally` | `exegol install free`, or the image that `MAGI_EXEGOL_IMAGE` in `.env` names |
| `VPN tunnels cannot be created` | reboot when the message speaks of the kernel: an update of the system replaced it. Otherwise load the module with `sudo modprobe tun` |
| `Your local changes to the following files would be overwritten by merge` | for `docker/runner-pi/Dockerfile`, the first line of [the update](#the-update). For a file you changed, `git stash` |
| `DockerException: Error while fetching server API version` | Docker is not running, or your user may not use it |
