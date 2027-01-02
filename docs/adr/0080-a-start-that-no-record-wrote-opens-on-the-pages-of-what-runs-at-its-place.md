---
status: accepted
---

# A start that no record wrote opens on the pages of what runs at its place

A session works from the skill pages in its first message. Where a hand-back, the planner or the operator named a skill, the
choice is theirs. Nobody names one for the first stage of a row, and what the row is says little about what to read: a host may
serve a shop, a database or a build server.

## Decision

**What runs there chooses the page.** One table names the page for a service or a product, and a second one for ports that are
open together (`SERVICE_REFS` and `PORT_REFS` in `state/triggers.py`). The steers that bring a page to a session at work read
them, and so does a start for which no record named a skill, by the same reading of the map. They hold for every kind of work: a
Jenkins on an external surface, a kubelet in a cluster and a database behind a web application are rows of one table.

**On a host the pages are joined.** A host runs many services, and the table is silent on most, a plain web server among them.
Its pages come first, each once and in the map's order. The skill and the references of the kind of work follow, up to as many
as a stage holds, and stand alone where the table names nothing. The objective and the stop condition stay the kind of work's, or
those of `harness.yaml`.

**On a lead the page of its service replaces the topic's.** A lead is about one place. Where its `site` names an open port of its host
by the number, the page is that of the service there, and the topic's pages stand where the table has none or the site names no
port. Whether a topic asks the table is a key of its row in `content/leads.yaml`; `service` and `login` do. The site is a worker's
word: it chooses among the ports the map holds open, so it picks a page and never a target.

**The map is read as each stage is made and the choice is stored nowhere else.** The start's record carries the skill and the
references it came to. A stage that a hand-back left is made in the pass after it, so a service first seen while it waits reaches
its session by the steer. A service that one session maps is in the material of the next stage for which nobody names a skill.

**A page reaches a session once.** A steer of the harness carries no page that its session began the stage with: the line that says
what was seen still comes, alone. A session that took a stage up from another began with the stage's skill and without its
references, so the steer brings it the page. What the operator or the planner attaches is always sent.

**A bare reference goes with the skills in the material.** A hand-back may name references and no skill. They are read as those of
the first page's skill, else of a skill that follows it, so a page of the kind of work's own skill opens whatever comes first.

## Considered options

- The kind of work's skill first and the service's page after it: a host that serves a database alone would still begin on the web.
- The steer alone, as for a session at work: it reaches a row once, and the next stage starts without the page.
- A page for each service in each kind of work: the same table once for each.
- A lead's pages joined to its service's, as on a host: the login of a database would bring the web's ways past a login along.
- The service read from a lead's claim: a sentence names services that it compares, excludes or came by.
- No steer for a service whose page a stage began with: a session that takes the stage up would have neither.
- The choice recorded on the row: it would be out of date with the next port.

## Consequences

A host with nothing on its map, or with services the table does not know, starts on its kind of work's material. The page then
comes by a steer, once the map names the service.

A lead finds its service's page only where its author wrote the port. The ledger refuses a second lead at one site, so a second one
on the same port leaves the site out and has its topic's pages.

The class of a stage, which can choose its model, follows its first page's skill. The first stage of a host that serves a database
is of class `exploit`, where the same stage on the web's pages is of class `recon`.

A row that stands for a range opens on the pages of all the hosts the map holds for it, up to what a stage holds. With many of them
the kind of work's material no longer fits.

`docs/architecture/stages.md` tells how a row's next stage is made.
