---
status: accepted
---

# A target's code runs in a container of its own

A worker opens what it took from a target with the program it was made for: a dumped repository with git, a build with
make, a model with pickle. That is enough for the target's code to run. In the pod it would run as root beside the
credentials, the evidence and the terminals that stand on a client's hosts, and no gateway bounds that: the server it came
from is in scope.

## Decision

**A second container without a network.** It has the image's tools and one directory, the taken tree. A command that names a
path there runs in it. Nothing is refused for its place: the command runs, elsewhere, and its result says so.

**The place is read from the path.** The reader that tells what a command writes and copies from tells the two uses that
stay in the pod. A doubt runs apart.

**It never has a network, not even to be set up.** It is made from the Exegol image the pod was made from, which holds
nothing of an engagement, so it stands within seconds. What My-Resources or a run installs is in the pod alone.

**Docker never starts it by itself.** The taken tree lies in the workspace, which the pod writes, so it is compared with what
the container was given each time one is made. Its jobs lie in the tree through a link inside the container: a second mount
from a directory that a target's code can replace would hand it a directory of the host at the next start.

**Every engagement that contacts a target has one.** There is no setting, so no client engagement is without it by oversight.

## Considered options

- A user of its own in the pod, with a mount namespace: smaller, but the namespace needs a right the pod should not get, and
  a plain user shares the pod's network, its process list and nearly every file.
- A mark on each file by where it came from: every response is the target's, and the pod's files are the worker's, so the
  mark would say too much and hold nothing.
- A fresh container for each command: a build, its test and a debugger need the state it throws away, and something would
  have to create a container at each call.
- An image of the pod, written by `docker commit` once its setup has ended: the packages of My-Resources are then in both.
  Docker freezes the pod for as long as it walks the whole image, 53 GB with its base, to find the 92 MB the setup wrote:
  over three minutes for 13 packages.
- The image's first setup run in the side container on a network that is then taken away: it installs packages, which takes
  the capabilities the container is not to have, and it is a way out for as long as it lasts.
- The pod's tool directories mounted read-only: the toolchains are Debian packages, spread over the whole file system.
- The package indexes let through for a build: every language would build as usual, and taken code would have a way out.
