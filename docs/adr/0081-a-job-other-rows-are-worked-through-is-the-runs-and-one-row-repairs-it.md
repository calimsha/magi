---
status: accepted
---

# A job that other rows are worked through is the run's, and one row repairs it

What a session starts in the pod belongs to its row and ends with it. A tunnel's proxy is such a job, and every host behind the
tunnel is worked through it. A row that closes would end it under the others, and a session whose target falls silent cannot
tell a dead host from a dead path.

## Decision

**A job that carries a network has a record of its own.** A *support* is a job of the pod that holds an interface by which the pod
routes a network. The rule names no tool, so a tunnel's proxy and a layer-3 SSH tunnel to a bastion fall under it alike. The record
holds the job, each of its networks as up or down, its ports, the hosts it stands on and the row that answers for it.

**The pod says who uses it.** One look at the pod's jobs, interfaces, routes and sockets makes the record and changes it. Who works
through a support follows from it: the open rows whose host lies in one of its networks, and the scans started there. No session
declares a support, a use or an end.

**It lasts while it is used.** While the row that made it is open, its sessions own the job. Once that row gives its pod work up, the
job goes to the harness, and it ends when nothing works through it. A port goes back by the same look, when nothing listens on it. The
operator ends a support for good by its id, and his cancel of the row that made it ends that row's own work alone. The closed window
ends the job and keeps the record.

**Nothing starts behind a path that is down.** A hand-back that states no verdict, or that timeouts stopped it, says nothing about the
target then. The harness records it as waiting for the support, and the row's stage runs again once the path is up. A clean verdict
and a finding count as always, since a session can reach them from the records.

**One row repairs it.** The row that answers for the support owes the repair, closed or not, for it holds the tunnel's configuration, its
notes and the way onto the host. The repair is a stage aside that starts before every other row's stage, and its session takes the job
over. Where that row is held, set aside or parked, the oldest waiting row that can takes its place. What a repair came to is read from a
look at the pod that began after it ended, and the next one starts only then.

**Two repairs are all.** When a network is still down after the second, the support lets go of it. The rows behind it go on as rows with no
route do, each told to build a way of its own.

## Considered options

- The row stays open for its neighbours, by its session's word or the planner's order: no session can know who works through its tunnel,
  and the row is started again and again with nothing to do.
- Everything a row starts belongs to its host: the rows that need a tunnel are on other hosts.
- No pod work ends before the run does: scans and listeners of closed rows would go on against a target with no session to answer for
  them.
- A support that a session declares, with users that name themselves: a booking of a port is such a word, and ports stay held by it that
  nobody listens on.
- A row behind a lost path never closes: a lead that the records answer would stay open for nothing.
- Each row behind the path repairs it: as many sessions as rows look for one fault, and each ends what the other started.
- The operator is asked when a path is lost: what he could answer is what the repair tries first.
- A network that nobody repairs holds its rows until the operator comes: an unattended run would stand still.
- The repair decided from the session's word that the path is up again: a word is no observation, and the look costs less than a second.

## Consequences

Work behind a lost path stands still for up to two repairs. A support that was given up leaves each of its rows to build its own way, and
several may do so at once.

The loss is known from the next look on, 30 seconds after it at most. A hand-back before that look counts as it always does.

Down is told by the job, its interface, its routes and its outside peer. A tunnel whose agent is connected and passes nothing reads as
up, and the rows behind it find out in a session.

A proxy that gives the pod no route, a SOCKS proxy or a single forwarded port, is no support. It ends with its row.

Scouts and the harness's scans do not wait for a support.

`docs/architecture/sessions.md` tells the record and the repair, `docs/architecture/stages.md` the wait.
